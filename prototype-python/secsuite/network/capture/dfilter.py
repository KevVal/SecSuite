"""Filtres d'affichage — sous-ensemble de la syntaxe Wireshark.

Exemples :
    tcp                                  dns && !mdns
    ip.addr == 192.168.1.0/24            tcp.port == 443 or udp.port == 443
    tls.handshake.extensions_server_name contains "google"
    http.request.method == "POST"        frame.len > 1000
    process == "chrome.exe"              dir == up
    tcp.flags.syn == 1 and tcp.flags.ack == 0
    frame contains "password"            ip.src != 10.0.0.1

Opérateurs : == != > < >= <= (ou eq ne gt lt ge le), contains, matches (ou ~, expression
régulière), in {a b c} ; logique : and/&&, or/||, not/!, parenthèses.
Un champ seul est vrai s'il est présent (ex. « dns », « tcp.analysis » absent → faux).
Champ à plusieurs valeurs (ip.addr, tcp.port…) : == vrai si UNE valeur correspond,
!= vrai si AUCUNE ne correspond (comme Wireshark ≥ 3.6).
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Callable

from ...i18n import tr

# Alias pratiques → champ(s) réel(s)
ALIASES = {
    "port": ["tcp.port", "udp.port"],
    "host": ["ip.addr", "ipv6.addr"],
    "addr": ["ip.addr", "ipv6.addr"],
    "ip.host": ["ip.addr"],
    "tls.sni": ["tls.handshake.extensions_server_name"],
    "sni": ["tls.handshake.extensions_server_name"],
    "ssl": ["tls"],
    "proc": ["process"],
    "pid": ["process.pid"],
    "len": ["frame.len"],
    "dns.name": ["dns.qry.name"],
    "src": ["ip.src", "ipv6.src"],
    "dst": ["ip.dst", "ipv6.dst"],
}
OPS = {"==": "==", "eq": "==", "!=": "!=", "ne": "!=", ">": ">", "gt": ">", "<": "<", "lt": "<", ">=": ">=",
       "ge": ">=", "<=": "<=", "le": "<=", "contains": "contains", "matches": "matches", "~": "matches", "in": "in"}
_TOKEN = re.compile(r"""\s*(?:
    (?P<str>"(?:[^"\\]|\\.)*")
  | (?P<op>==|!=|>=|<=|&&|\|\||[()!<>~{}])
  | (?P<word>[^\s()!<>=~"{}&|]+)
)""", re.X)


class FilterError(ValueError):
    pass


Resolver = Callable[[str], Any]  # nom de champ → valeur, liste de valeurs, ou None (absent)


def _tokens(text: str) -> list[tuple[str, str]]:
    out, pos = [], 0
    text = text.strip()
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if not m or m.end() == pos:
            raise FilterError(tr("Caractère inattendu : « {c} »", c=text[pos]))
        kind = m.lastgroup
        val = m.group(kind)
        if kind == "str":
            val = re.sub(r"\\(.)", r"\1", val[1:-1])
        out.append((kind, val))
        pos = m.end()
    return out


class _Parser:
    def __init__(self, toks):
        self.t, self.i = toks, 0

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else (None, None)

    def take(self):
        tok = self.peek()
        self.i += 1
        return tok

    def word_is(self, *words):
        k, v = self.peek()
        return (k == "word" and v.lower() in words) or (k == "op" and v in words)

    def parse(self):
        if not self.t:
            return lambda r: True
        node = self.expr()
        if self.i != len(self.t):
            raise FilterError(tr("Texte inattendu : « {v} »", v=self.peek()[1]))
        return node

    def expr(self):
        left = self.term()
        while self.word_is("or", "||"):
            self.take()
            right = self.term()
            left = (lambda a, b: lambda r: a(r) or b(r))(left, right)
        return left

    def term(self):
        left = self.factor()
        while self.word_is("and", "&&"):
            self.take()
            right = self.factor()
            left = (lambda a, b: lambda r: a(r) and b(r))(left, right)
        return left

    def factor(self):
        if self.word_is("not", "!"):
            self.take()
            inner = self.factor()
            return lambda r: not inner(r)
        k, v = self.peek()
        if k == "op" and v == "(":
            self.take()
            node = self.expr()
            if self.take() != ("op", ")"):
                raise FilterError(tr("Parenthèse fermante manquante."))
            return node
        if k != "word":
            raise FilterError(tr("Champ attendu."))
        self.take()
        fieldname = v.lower()
        k2, v2 = self.peek()
        op = OPS.get(v2.lower() if k2 == "word" else v2) if k2 in ("op", "word") else None
        if not op:
            return _present(fieldname)
        self.take()
        if op == "in":
            if self.take() != ("op", "{"):
                raise FilterError(tr("« in » attend une liste entre accolades."))
            values = []
            while self.peek() != ("op", "}"):
                kind, val = self.take()
                if kind is None:
                    raise FilterError(tr("Accolade fermante manquante."))
                values.append(val)
            self.take()
            tests = [_compare(fieldname, "==", val) for val in values]
            return lambda r: any(t(r) for t in tests)
        kind, val = self.take()
        if kind not in ("word", "str"):
            raise FilterError(tr("Valeur attendue après « {op} ».", op=v2))
        return _compare(fieldname, op, val, quoted=kind == "str")


def _values(r: Resolver, name: str) -> list:
    out = []
    for f in ALIASES.get(name, [name]):
        v = r(f)
        if v is None or v is False:
            continue
        out.extend(v if isinstance(v, (list, tuple)) else [v])
    return out


def _present(name: str):
    return lambda r: bool(_values(r, name))


def _convert(raw: str, quoted: bool):
    """Valeur de comparaison : réseau IP, nombre, booléen ou texte."""
    if not quoted:
        low = raw.lower()
        if low in ("true", "false"):
            return 1 if low == "true" else 0
        try:
            return int(raw, 0)
        except ValueError:
            pass
        try:
            return float(raw)
        except ValueError:
            pass
        try:
            return ipaddress.ip_network(raw, strict=False)
        except ValueError:
            pass
    return raw


def _eq(v, want) -> bool:
    if isinstance(want, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
        try:
            return ipaddress.ip_address(str(v)) in want
        except ValueError:
            return False
    if isinstance(want, (int, float)) and not isinstance(v, str):
        return v == want
    return str(v).lower() == str(want).lower()


def _order(v, want, op) -> bool:
    try:
        a, b = float(v), float(want)
    except (TypeError, ValueError):
        return False
    return {"<": a < b, ">": a > b, "<=": a <= b, ">=": a >= b}[op]


def _compare(name: str, op: str, raw: str, quoted: bool = False):
    want = _convert(raw, quoted)
    if op == "contains":
        needle = str(raw).lower()
        needle_b = str(raw).encode("utf-8", "replace")

        def contains(r):
            for v in _values(r, name):
                if isinstance(v, (bytes, bytearray)):
                    if needle_b in v or needle_b.lower() in bytes(v).lower():
                        return True
                elif needle in str(v).lower():
                    return True
            return False
        return contains
    if op == "matches":
        try:
            rx = re.compile(str(raw), re.I)
        except re.error as exc:
            raise FilterError(tr("Expression régulière invalide : {exc}", exc=exc))

        def matches(r):
            for v in _values(r, name):
                s = v.decode("latin-1") if isinstance(v, (bytes, bytearray)) else str(v)
                if rx.search(s):
                    return True
            return False
        return matches
    if op == "==":
        return lambda r: any(_eq(v, want) for v in _values(r, name))
    if op == "!=":
        return lambda r: bool(_values(r, name)) and not any(_eq(v, want) for v in _values(r, name))
    return lambda r: any(_order(v, want, op) for v in _values(r, name))


def compile_filter(text: str) -> Callable[[Resolver], bool]:
    """Compile un filtre ; lève FilterError avec un message lisible si la syntaxe est invalide."""
    return _Parser(_tokens(text or "")).parse()


def is_valid(text: str) -> bool:
    try:
        compile_filter(text)
        return True
    except FilterError:
        return False
