"""Sinkhole DNS : un petit résolveur local (127.0.0.1:53) qui RÉPOND « ce domaine n'existe pas » (NXDOMAIN)
pour les domaines malveillants et les traceurs, et transmet les autres requêtes à un résolveur amont.

Même esprit que le proxy SOCKS de la suite : écoute UNIQUEMENT sur la boucle locale, ne modifie rien par
lui-même. L'activation (changer le DNS de la carte vers 127.0.0.1) est séparée (`DnsConfigurator`), sauvegarde
l'ancienne configuration et la restaure. Le résolveur amont est l'ancien DNS, capturé AVANT la bascule : les
requêtes autorisées suivent donc le même chemin qu'avant (via le tunnel si un VPN est actif).

Le décodage DNS est volontairement minimal (en-tête + 1re question) et borné : une trame douteuse est
transmise telle quelle à l'amont, jamais exécutée ni « réparée ».
"""

from __future__ import annotations

import json
import os
import socket
import struct
import subprocess
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from ..config import network_dir
from ..i18n import tr

LOCAL_V4, LOCAL_V6 = "127.0.0.1", "::1"
DNS_PORT = 53
MAX_MSG = 4096
QTYPE = {1: "A", 28: "AAAA", 5: "CNAME", 15: "MX", 16: "TXT", 33: "SRV", 65: "HTTPS", 64: "SVCB"}


# ------------------------------------------------------------------------------ décodage DNS minimal
@dataclass
class Query:
    id: int
    rd: bool          # « recursion desired » du client (recopié dans la réponse)
    qname: str        # domaine demandé (minuscules, sans point final)
    qtype: int
    single: bool      # exactement une question (sinon on ne bloque pas, on transmet)


def parse_query(data: bytes) -> Query | None:
    """En-tête + première question. None si la trame est trop courte ou malformée."""
    if len(data) < 12:
        return None
    ident, flags, qd = struct.unpack(">HHH", data[:6])
    rd = bool(flags & 0x0100)
    if qd < 1:
        return Query(ident, rd, "", 0, False)
    labels, i = [], 12
    for _ in range(128):                 # borne : jamais de boucle infinie sur une trame piégée
        if i >= len(data):
            return None
        n = data[i]
        if n == 0:
            i += 1
            break
        if n & 0xC0:                      # pointeur de compression interdit dans une question
            return None
        if i + 1 + n > len(data):
            return None
        # Labels gardés en ASCII (punycode pour les domaines internationaux) : c'est la forme des listes de blocage
        labels.append(data[i + 1:i + 1 + n].decode("ascii", "replace"))
        i += 1 + n
    else:
        return None
    if i + 4 > len(data):
        return None
    qtype, _ = struct.unpack(">HH", data[i:i + 4])
    return Query(ident, rd, ".".join(labels).rstrip(".").lower(), qtype, qd == 1)


def build_nxdomain(data: bytes, query: Query) -> bytes:
    """Réponse « domaine inexistant » : en-tête du client + sa question recopiée, aucune réponse."""
    # Question = octets d'origine après l'en-tête jusqu'à la fin de la 1re question
    qsection = data[12:_question_end(data)]
    flags = 0x8000 | (0x0100 if query.rd else 0) | 0x0080 | 0x0003   # QR, RD?, RA, RCODE=NXDOMAIN
    return struct.pack(">HHHHHH", query.id, flags, 1, 0, 0, 0) + qsection


def _question_end(data: bytes) -> int:
    i = 12
    while i < len(data) and data[i] != 0:
        if data[i] & 0xC0:
            break
        i += 1 + data[i]
    return min(i + 1 + 4, len(data))   # octet 0 + QTYPE(2) + QCLASS(2)


# ------------------------------------------------------------------------------ liste de blocage
@dataclass
class Decision:
    blocked: bool
    category: str = ""      # malware | phishing | scam | tracker | manuel
    reason: str = ""


class SinkBlocklist:
    """Décision de blocage pour un domaine. L'allow-list de l'utilisateur gagne toujours."""

    def __init__(self, category_of: Callable[[str], str | None] | None = None,
                 enabled: set[str] | None = None, allow: set[str] | None = None, deny: set[str] | None = None):
        # category_of : en général SiteLists.sinkhole_category (déjà chargé en mémoire, correspondance parent incluse)
        self.category_of = category_of or (lambda h: None)
        self.enabled = enabled if enabled is not None else {"malware", "phishing", "scam", "tracker"}
        self.allow = {d.strip(".").lower() for d in (allow or set())}
        self.deny = {d.strip(".").lower() for d in (deny or set())}

    @staticmethod
    def _parents(host: str):
        parts = [p for p in host.split(".") if p]
        return [".".join(parts[i:]) for i in range(len(parts))]

    def decide(self, qname: str) -> Decision:
        host = qname.strip(".").lower()
        if not host:
            return Decision(False)
        parents = self._parents(host)
        if any(p in self.allow for p in parents):
            return Decision(False)
        if any(p in self.deny for p in parents):
            return Decision(True, "manuel", tr("liste personnelle"))
        cat = self.category_of(host)
        if cat and cat in self.enabled:
            return Decision(True, cat, cat)
        return Decision(False)


# ------------------------------------------------------------------------------ serveur
@dataclass
class SinkStats:
    queries: int = 0
    blocked: int = 0
    forwarded: int = 0
    errors: int = 0
    by_category: dict = field(default_factory=dict)
    top_blocked: dict = field(default_factory=dict)

    def snapshot(self) -> dict:
        return {"queries": self.queries, "blocked": self.blocked, "forwarded": self.forwarded,
                "errors": self.errors, "by_category": dict(self.by_category),
                "top_blocked": sorted(self.top_blocked.items(), key=lambda kv: -kv[1])[:20]}


class DnsSink:
    """Résolveur local. `upstream` = liste d'IP de résolveurs amont (l'ancien DNS). `resolver` est injectable
    pour les tests (requête brute → réponse brute)."""

    def __init__(self, blocklist: SinkBlocklist, upstream: list[str] | None = None, host: str = LOCAL_V4,
                 port: int = DNS_PORT, resolver: Callable[[bytes], bytes] | None = None, timeout: float = 4.0):
        self.blocklist = blocklist
        self.upstream = [u for u in (upstream or []) if u]
        self.host, self.port = host, port
        self.timeout = timeout
        self._resolver = resolver or self._forward_udp
        self.stats = SinkStats()
        self.events: deque = deque(maxlen=400)
        self._lock = threading.Lock()
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self.last_error = ""

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    @property
    def bound_port(self) -> int:
        return self._sock.getsockname()[1] if self._sock else self.port

    def start(self) -> None:
        if self.running:
            return
        fam = socket.AF_INET6 if ":" in self.host else socket.AF_INET
        sock = socket.socket(fam, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self.port))
        sock.settimeout(0.5)
        self._sock = sock
        self._stop.clear()
        self._thread = threading.Thread(target=self._serve, name="dns-sink", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2)
        if self._sock:
            self._sock.close()
            self._sock = None

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                data, client = self._sock.recvfrom(MAX_MSG)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                reply = self.handle(data)
            except Exception:  # un paquet piégé ne doit jamais arrêter le service
                reply = None
            if reply:
                try:
                    self._sock.sendto(reply, client)
                except OSError:
                    pass

    def handle(self, data: bytes) -> bytes | None:
        """Décide, répond NXDOMAIN si bloqué, sinon transmet à l'amont. Fonction pure côté décision (testable)."""
        query = parse_query(data)
        with self._lock:
            self.stats.queries += 1
        if query is None or not query.single or not query.qname:
            return self._forward(data, query)
        decision = self.blocklist.decide(query.qname)
        if decision.blocked:
            self._record(query, "blocked", decision.category)
            return build_nxdomain(data, query)
        return self._forward(data, query)

    def _forward(self, data: bytes, query: Query | None) -> bytes | None:
        try:
            reply = self._resolver(data)
            self._record(query, "forwarded", "")
            return reply
        except Exception as exc:
            with self._lock:
                self.stats.errors += 1
            self.last_error = str(exc)
            self._record(query, "error", "")
            return _servfail(data) if query else None

    def _forward_udp(self, data: bytes) -> bytes:
        if not self.upstream:
            raise OSError("aucun résolveur amont configuré")
        last: Exception = OSError("amont injoignable")
        for ip in self.upstream:
            fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
            with socket.socket(fam, socket.SOCK_DGRAM) as s:
                s.settimeout(self.timeout)
                try:
                    s.sendto(data, (ip, 53))
                    reply, _ = s.recvfrom(MAX_MSG)
                    return reply
                except OSError as exc:
                    last = exc
        raise last

    def _record(self, query: Query | None, action: str, category: str) -> None:
        with self._lock:
            if action == "blocked":
                self.stats.blocked += 1
                if category:
                    self.stats.by_category[category] = self.stats.by_category.get(category, 0) + 1
                if query:
                    self.stats.top_blocked[query.qname] = self.stats.top_blocked.get(query.qname, 0) + 1
            elif action == "forwarded":
                self.stats.forwarded += 1
            if query is not None:
                self.events.appendleft((time.time(), query.qname, QTYPE.get(query.qtype, str(query.qtype)),
                                        action, category))

    def recent(self, limit: int = 100) -> list[tuple]:
        with self._lock:
            return list(self.events)[:limit]


def _servfail(data: bytes) -> bytes:
    ident = data[:2] if len(data) >= 2 else b"\0\0"
    q = parse_query(data)
    qsection = data[12:_question_end(data)] if q and q.single else b""
    flags = struct.pack(">H", 0x8182)   # QR + RA + RCODE=SERVFAIL
    return ident + flags + struct.pack(">HHHH", 1 if qsection else 0, 0, 0, 0) + qsection


# ------------------------------------------------------------------------------ bascule du DNS système (netsh)
# Changer le DNS d'une carte exige l'administrateur → tâche élevée. La configuration d'origine est sauvegardée
# (dans un témoin) AVANT la bascule et restaurée à la désactivation ; le serveur sinkhole, lui, tourne SANS
# privilège (écouter 127.0.0.1:53 n'exige pas de droits sous Windows).
_NO_WINDOW = 0x08000000 if os.name == "nt" else 0
Runner = Callable[[list[str]], tuple[int, str]]


def system_runner(args: list[str]) -> tuple[int, str]:
    r = subprocess.run(args, capture_output=True, text=True, creationflags=_NO_WINDOW, timeout=60,
                       encoding="utf-8", errors="replace")
    return r.returncode, (r.stdout + r.stderr).strip()


def _powershell(script: str) -> list[str]:
    return ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
            "[Console]::OutputEncoding=[Text.Encoding]::UTF8; " + script]


READ_DNS = _powershell(
    "Get-DnsClientServerAddress | Where-Object { $_.ServerAddresses } | "
    "Select-Object InterfaceAlias,AddressFamily,ServerAddresses | ConvertTo-Json -Depth 4")


def parse_dns_config(text: str) -> dict:
    """Sortie de Get-DnsClientServerAddress → {alias: {"4":[...], "6":[...]}} (hors boucle locale)."""
    try:
        data = json.loads(text or "null")
    except ValueError:
        return {}
    if isinstance(data, dict):
        data = [data]
    out: dict[str, dict[str, list[str]]] = {}
    for row in data or []:
        alias = str(row.get("InterfaceAlias") or "")
        fam = "6" if row.get("AddressFamily") == 23 else "4"   # 2 = AF_INET, 23 = AF_INET6
        servers = row.get("ServerAddresses") or []
        if isinstance(servers, str):
            servers = [servers]
        servers = [s for s in servers if s not in (LOCAL_V4, LOCAL_V6)]
        if alias and servers:
            out.setdefault(alias, {}).setdefault(fam, []).extend(servers)
    return out


def upstream_from_config(config: dict) -> list[str]:
    """Résolveurs amont = DNS d'origine de toutes les cartes (IPv4 d'abord), sans doublon."""
    out: list[str] = []
    for fam in ("4", "6"):
        for servers in config.values():
            for s in servers.get(fam, []):
                if s not in out:
                    out.append(s)
    return out


class DnsConfigurator:
    """Bascule le DNS des cartes vers 127.0.0.1 / ::1 et le restaure. Commandes via un runner injectable."""

    def __init__(self, runner: Runner = system_runner, state_dir: Path | None = None):
        self.run = runner
        self.dir = Path(state_dir) if state_dir else network_dir()
        self.marker = self.dir / "dns-sink.json"

    def active(self) -> dict | None:
        try:
            return json.loads(self.marker.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def capture(self) -> dict:
        code, out = self.run(READ_DNS)
        return parse_dns_config(out) if code == 0 else {}

    def plan(self, config: dict) -> list[list[str]]:
        """Commandes netsh pour pointer chaque carte vers le sinkhole local."""
        cmds: list[list[str]] = []
        for alias, fams in config.items():
            if fams.get("4"):
                cmds.append(["netsh", "interface", "ipv4", "set", "dnsservers", f"name={alias}", "static",
                             LOCAL_V4, "primary", "no"])
            if fams.get("6"):
                cmds.append(["netsh", "interface", "ipv6", "set", "dnsservers", f"name={alias}", "static",
                             LOCAL_V6, "primary", "no"])
        return cmds

    def enable(self) -> list[str]:
        """Sauvegarde la config DNS, bascule les cartes vers le local. Renvoie les résolveurs amont capturés."""
        config = self.capture()
        if not config:
            raise OSError(tr("Aucune carte réseau avec un DNS configuré : sinkhole impossible."))
        self.dir.mkdir(parents=True, exist_ok=True)
        upstream = upstream_from_config(config)
        self.marker.write_text(json.dumps({"config": config, "upstream": upstream, "ts": time.time()}),
                               encoding="utf-8")
        errors = []
        for cmd in self.plan(config):
            code, out = self.run(cmd)
            if code != 0:
                errors.append(out.splitlines()[0] if out else " ".join(cmd[:5]))
        if errors and len(errors) == len(self.plan(config)):
            self.disable()                       # rien n'a pris : on restaure et on signale
            raise OSError("; ".join(errors[:3]))
        return upstream

    def disable(self) -> None:
        """Rend à chaque carte les résolveurs DNS qu'elle avait avant la bascule (réécrits en statique).
        Limite connue : une carte qui était en DHCP se retrouve avec ces mêmes serveurs en statique — la
        résolution reste identique, mais ne suivra plus un changement d'adresse du routeur."""
        marker = self.active() or {}
        config = marker.get("config", {})
        for alias, fams in config.items():
            for fam, netfam in (("4", "ipv4"), ("6", "ipv6")):
                servers = fams.get(fam)
                if not servers:
                    continue
                self.run(["netsh", "interface", netfam, "set", "dnsservers", f"name={alias}", "static",
                          servers[0], "primary", "no"])
                for extra in servers[1:]:
                    self.run(["netsh", "interface", netfam, "add", "dnsservers", f"name={alias}", extra, "index=2"])
        # Cartes qui étaient en DHCP n'apparaissent pas dans `config` : rien à faire (elles n'ont pas été touchées)
        self.marker.unlink(missing_ok=True)
