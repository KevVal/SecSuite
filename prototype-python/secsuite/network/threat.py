"""Menaces actives : détection d'attaques réseau en temps réel et riposte.

Détections (trafic ENTRANT non sollicité, fenêtres glissantes) :
  - SYN flood (simple ou distribué / DDoS)         - inondation UDP non sollicitée
  - inondation ICMP (ping flood)                   - attaque par amplification (réflexion DNS, NTP, SSDP…)
  - scan de ports                                   - force brute (RDP, SMB, SSH… : connexions répétées)
  - usurpation ARP de la passerelle (homme du milieu, réseaux publics / locaux)
« Non sollicité » : on retient les couples (adresse, port) que CE PC a contactés ; une réponse à nos propres
requêtes (vidéo, téléchargement, jeu) n'est jamais comptée comme attaque.

Riposte (pare-feu Windows, règles préfixées « SecuritySuiteAIO Threat », configuration exportée avant) :
blocage temporaire des IP sources, blocage d'un port, mode bouclier (tout entrant refusé, y compris les
applications autorisées), entrée ARP statique pour la passerelle. Limite physique : un DDoS volumétrique
qui sature la connexion se règle en amont (box, opérateur, IP masquée par un VPN), pas sur le PC.

Sans Tk. Le détecteur est pur (horloge injectable) ; le moniteur s'appuie sur les sources de capture.
"""

from __future__ import annotations

import ipaddress
import json
import queue
import struct
import threading
import time
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from ..config import network_dir
from ..i18n import tr

PREFIX = "SecuritySuiteAIO Threat"
SIM_SOURCES = {f"198.51.100.{i}" for i in range(1, 41)} | {"203.0.113.66"}  # adresses de la simulation (RFC 5737)
SERVICE_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 139: "NetBIOS", 445: "SMB", 1433: "SQL Server", 3306: "MySQL",
                 3389: "RDP (Bureau à distance)", 5900: "VNC", 5985: "WinRM", 5986: "WinRM"}
REFLECT_PORTS = {53: "DNS", 123: "NTP", 1900: "SSDP", 11211: "Memcached", 19: "Chargen", 389: "CLDAP", 161: "SNMP",
                 3702: "WS-Discovery", 17: "QOTD", 27015: "Steam/Source", 3283: "ARD"}


# ================================================================================ analyse rapide des en-têtes
@dataclass(slots=True)
class Pkt:
    src: str
    dst: str
    proto: str               # tcp | udp | icmp | icmp6 | arp | other
    size: int
    sport: int = 0
    dport: int = 0
    flags: int = 0           # TCP
    icmp_type: int = -1
    arp_op: int = 0
    arp_mac: str = ""        # ARP : MAC de l'émetteur (sender)


def quick_parse(data: bytes, linktype: int) -> Pkt | None:
    """Analyse minimale et rapide (pas de dissection complète) : de quoi compter les attaques."""
    try:
        if linktype == 1:                       # Ethernet
            et, off = struct.unpack_from(">H", data, 12)[0], 14
            while et == 0x8100:
                et, off = struct.unpack_from(">H", data, off + 2)[0], off + 4
            if et == 0x0806:
                op = struct.unpack_from(">H", data, off + 6)[0]
                mac = ":".join(f"{b:02x}" for b in data[off + 8:off + 14])
                sip = ".".join(str(b) for b in data[off + 14:off + 18])
                tip = ".".join(str(b) for b in data[off + 24:off + 28])
                return Pkt(sip, tip, "arp", len(data), arp_op=op, arp_mac=mac)
            if et not in (0x0800, 0x86DD):
                return None
            data = data[off:]
        elif linktype in (0, 108):
            data = data[4:]
        v = data[0] >> 4
        if v == 4:
            ihl = (data[0] & 0x0F) * 4
            total = struct.unpack_from(">H", data, 2)[0] or len(data)
            proto = data[9]
            src, dst = ".".join(str(b) for b in data[12:16]), ".".join(str(b) for b in data[16:20])
            body = data[ihl:]
            if (struct.unpack_from(">H", data, 6)[0] & 0x1FFF) and proto in (6, 17):  # fragment non initial
                return Pkt(src, dst, "other", total)
        elif v == 6:
            proto, total = data[6], 40 + struct.unpack_from(">H", data, 4)[0]
            src = str(ipaddress.IPv6Address(bytes(data[8:24])))
            dst = str(ipaddress.IPv6Address(bytes(data[24:40])))
            body = data[40:]
        else:
            return None
        if proto == 6 and len(body) >= 14:
            sp, dp = struct.unpack_from(">HH", body, 0)
            return Pkt(src, dst, "tcp", total, sp, dp, body[13])
        if proto == 17 and len(body) >= 4:
            sp, dp = struct.unpack_from(">HH", body, 0)
            return Pkt(src, dst, "udp", total, sp, dp)
        if proto in (1, 58) and body:
            return Pkt(src, dst, "icmp" if proto == 1 else "icmp6", total, icmp_type=body[0])
        return Pkt(src, dst, "other", total)
    except (IndexError, struct.error, ValueError):
        return None


# ================================================================================ détecteur
@dataclass
class Thresholds:
    syn_per_s: float = 120          # SYN entrants / s (un PC derrière une box n'en reçoit presque jamais)
    distributed_sources: int = 25   # au-delà : attaque distribuée (DDoS)
    udp_unsolicited_per_s: float = 800
    icmp_echo_per_s: float = 60
    reflect_per_s: float = 80
    scan_ports: int = 15            # ports distincts touchés par une même source en 10 s
    brute_attempts: int = 20        # tentatives sur un même service en 60 s
    window: int = 3                 # secondes de moyenne pour les débits
    end_after: float = 10.0         # sans activité depuis… → attaque terminée


@dataclass
class Threat:
    id: int
    kind: str
    severity: str                   # medium | high | critical
    title: str
    explanation: str
    advice: str
    first: float
    last: float
    sources: Counter = field(default_factory=Counter)
    ports: Counter = field(default_factory=Counter)
    peak_pps: float = 0.0
    peak_bps: float = 0.0
    active: bool = True
    gateway: str = ""               # ARP : IP de la passerelle et MAC légitime
    good_mac: str = ""
    bad_mac: str = ""
    responses: list[str] = field(default_factory=list)

    @property
    def distributed(self) -> bool:
        return len(self.sources) >= Thresholds.distributed_sources


TEXTS = {
    "syn_flood": ("SYN flood", "high",
                  "Des milliers de demandes de connexion TCP (SYN) arrivent sans jamais aboutir : le but est d'épuiser les "
                  "ressources du PC ou d'un service.",
                  "Bloquez les IP sources. Si elles sont très nombreuses (attaque distribuée), activez le mode bouclier : "
                  "plus aucune connexion entrante n'est acceptée."),
    "ddos_syn": ("DDoS (SYN flood distribué)", "critical",
                 "Un grand nombre de machines différentes envoient en même temps des demandes de connexion : attaque par "
                 "déni de service distribuée.",
                 "Activez le mode bouclier. Si la connexion Internet reste saturée, la protection doit se faire en amont : "
                 "redémarrez la box (nouvelle IP si elle est dynamique), contactez votre opérateur, et masquez votre IP "
                 "avec un VPN (jeux en ligne, streaming)."),
    "udp_flood": ("Inondation UDP", "high",
                  "Un flot de paquets UDP que ce PC n'a jamais demandés arrive en continu (DDoS volumétrique).",
                  "Bloquez les IP sources. Un flot qui sature la connexion ne peut être arrêté que par la box ou l'opérateur ; "
                  "un VPN masque votre vraie IP pour éviter la récidive."),
    "icmp_flood": ("Inondation ICMP (ping flood)", "medium",
                   "Le PC reçoit un très grand nombre de requêtes « ping ».",
                   "Bloquez les IP sources ; le mode bouclier refuse aussi les pings entrants."),
    "reflection": ("Attaque par amplification", "critical",
                   "Des serveurs {svc} vous envoient de grosses réponses à des requêtes que vous n'avez jamais faites : "
                   "l'attaquant a usurpé votre adresse pour les faire « rebondir » sur vous (attaque par réflexion).",
                   "Bloquez les sources (ce sont des serveurs détournés, pas l'attaquant). Si la connexion est saturée, "
                   "seul l'opérateur peut filtrer ; un VPN masque votre IP."),
    "port_scan": ("Scan de ports", "medium",
                  "Une machine teste méthodiquement les ports de ce PC pour trouver un service vulnérable : c'est la "
                  "reconnaissance qui précède une attaque.",
                  "Bloquez cette IP. Sur un réseau public, utilisez un VPN et vérifiez qu'aucun partage n'est ouvert."),
    "brute_force": ("Force brute sur {svc}", "high",
                    "Des tentatives de connexion répétées visent le service {svc} : quelqu'un essaie de deviner un mot de passe.",
                    "Bloquez l'IP et le port. Désactivez ce service s'il n'est pas utile (Bureau à distance, partage)."),
    "arp_spoof": ("Usurpation ARP de la passerelle", "critical",
                  "Une autre machine du réseau se fait passer pour la box/routeur ({gw}) : tout votre trafic peut être "
                  "intercepté (attaque de l'homme du milieu), typique des Wi-Fi publics.",
                  "Activez le VPN immédiatement (le trafic sera chiffré), puis fixez l'adresse réelle de la passerelle "
                  "(ARP statique) ou quittez ce réseau."),
}


class ThreatDetector:
    def __init__(self, local: set[str], gateways: dict[str, str] | None = None, th: Thresholds | None = None,
                 clock: Callable[[], float] = time.time):
        self.local = set(local)
        self.th = th or Thresholds()
        self.clock = clock
        self.gateways = dict(gateways or {})          # IP passerelle → MAC légitime connue
        self.threats: list[Threat] = []
        self._next = 1
        self._sec = int(clock())
        self._buckets: deque = deque(maxlen=60)       # par seconde : compteurs
        self._new_bucket()
        self._contacted: dict[tuple, float] = {}      # (ip distante, port distant) contactés par ce PC → horodatage
        self._contacted_hosts: dict[str, float] = {}
        self._scan: dict[str, dict[int, float]] = defaultdict(dict)   # source → port local → dernière vue
        self._brute: dict[tuple, deque] = defaultdict(deque)          # (source, port) → horodatages des SYN
        self.history: deque = deque(maxlen=120)       # (seconde, paquets entrants, octets entrants)
        self._new_threats: list[Threat] = []

    def _new_bucket(self):
        self._b = {"syn": Counter(), "udp": Counter(), "udp_ports": Counter(), "icmp": Counter(), "refl": Counter(),
                   "refl_svc": Counter(), "pkts": 0, "bytes": 0, "syn_ports": Counter()}
        self._buckets.append((self._sec, self._b))

    # ---------------------------------------------------------------- observation
    def observe(self, p: Pkt) -> None:
        now = self.clock()
        sec = int(now)
        if sec != self._sec:
            self._sec = sec
            self._new_bucket()
        if p.proto == "arp":
            return self._arp(p, now)
        inbound = p.dst in self.local and p.src not in self.local
        if not inbound:
            if p.src in self.local and p.proto in ("udp", "tcp"):
                self._contacted[(p.dst, p.dport)] = now
                self._contacted_hosts[p.dst] = now
            elif p.src in self.local and p.proto in ("icmp", "icmp6"):
                self._contacted_hosts[p.dst] = now
            return
        b = self._b
        b["pkts"] += 1
        b["bytes"] += p.size
        if p.proto == "tcp" and p.flags & 0x02 and not p.flags & 0x10:      # SYN sans ACK : nouvelle connexion entrante
            b["syn"][p.src] += 1
            b["syn_ports"][p.dport] += 1
            self._scan[p.src][p.dport] = now
            if p.dport in SERVICE_PORTS:
                dq = self._brute[(p.src, p.dport)]
                dq.append(now)
                while dq and now - dq[0] > 60:
                    dq.popleft()
        elif p.proto == "udp":
            solicited = (p.src, p.sport) in self._contacted
            if not solicited:
                b["udp"][p.src] += 1
                b["udp_ports"][p.dport] += 1
                if p.sport in REFLECT_PORTS and p.size >= 300 and p.src not in self._contacted_hosts:
                    b["refl"][p.src] += 1
                    b["refl_svc"][p.sport] += 1
                if p.dport not in (5353, 5355, 137, 138, 1900, 3702, 67, 68):  # bruit local habituel
                    self._scan[p.src][p.dport] = now
        elif p.proto in ("icmp", "icmp6") and p.icmp_type in (8, 128):
            b["icmp"][p.src] += 1

    def _arp(self, p: Pkt, now: float) -> None:
        if p.arp_op != 2 or p.src not in self.gateways:
            return
        good = self.gateways[p.src]
        if not good:
            self.gateways[p.src] = p.arp_mac
            return
        if p.arp_mac != good:
            t = self._open("arp_spoof", now, key=p.src)
            t.gateway, t.good_mac, t.bad_mac = p.src, good, p.arp_mac
            t.sources[p.arp_mac] += 1

    # ---------------------------------------------------------------- évaluation (1 fois / s)
    def _sum(self, key: str, seconds: int) -> Counter:
        out = Counter()
        cutoff = self._sec - seconds
        for sec, b in self._buckets:
            if sec > cutoff:
                out.update(b[key])
        return out

    def _open(self, kind: str, now: float, key: str = "", **fmt) -> Threat:
        for t in self.threats:
            if t.active and t.kind == kind and getattr(t, "_key", "") == key:
                t.last = now
                return t
        title, sev, expl, advice = TEXTS[kind]
        t = Threat(self._next, kind, sev, tr(title, **fmt) if fmt else tr(title), tr(expl, **fmt) if fmt else tr(expl),
                   tr(advice, **fmt) if fmt else tr(advice), now, now)
        t._key = key  # type: ignore[attr-defined]
        self._next += 1
        self.threats.append(t)
        self._new_threats.append(t)
        return t

    def tick(self) -> list[Threat]:
        """Évalue les règles ; renvoie les menaces APPARUES depuis le dernier appel."""
        now = self.clock()
        if int(now) != self._sec:  # la fenêtre avance même quand plus aucun paquet n'arrive (fin d'attaque)
            self._sec = int(now)
            self._new_bucket()
        w, th = self.th.window, self.th
        cur = [b for s, b in self._buckets if s > int(now) - w]
        pkts = sum(b["pkts"] for b in cur) / w
        bps = sum(b["bytes"] for b in cur) * 8 / w
        self.history.append((int(now), pkts, bps))

        syn = self._sum("syn", w)
        syn_rate = sum(syn.values()) / w
        if syn_rate >= th.syn_per_s:
            kind = "ddos_syn" if len(syn) >= th.distributed_sources else "syn_flood"
            t = self._open(kind, now)
            t.sources.update(syn)
            t.ports.update(self._sum("syn_ports", w))
            t.peak_pps = max(t.peak_pps, syn_rate)
        udp = self._sum("udp", w)
        udp_rate = sum(udp.values()) / w
        refl = self._sum("refl", w)
        refl_rate = sum(refl.values()) / w
        if refl_rate >= th.reflect_per_s:
            svc = self._sum("refl_svc", w).most_common(1)[0][0]
            t = self._open("reflection", now, svc=REFLECT_PORTS.get(svc, str(svc)))
            t.sources.update(refl)
            t.ports[svc] += int(refl_rate)
            t.peak_pps = max(t.peak_pps, refl_rate)
            t.peak_bps = max(t.peak_bps, bps)
        elif udp_rate >= th.udp_unsolicited_per_s:
            t = self._open("udp_flood", now)
            t.sources.update(udp)
            t.ports.update(self._sum("udp_ports", w))
            t.peak_pps = max(t.peak_pps, udp_rate)
            t.peak_bps = max(t.peak_bps, bps)
        icmp = self._sum("icmp", w)
        if sum(icmp.values()) / w >= th.icmp_echo_per_s:
            t = self._open("icmp_flood", now)
            t.sources.update(icmp)
            t.peak_pps = max(t.peak_pps, sum(icmp.values()) / w)
        # Scan de ports : ports distincts touchés par une source en 10 s
        for src, ports in list(self._scan.items()):
            recent = {p for p, ts in ports.items() if now - ts <= 10}
            if not recent:
                del self._scan[src]
                continue
            self._scan[src] = {p: ports[p] for p in recent}
            if len(recent) >= th.scan_ports:
                t = self._open("port_scan", now, key=src)
                t.sources[src] = len(recent)
                t.ports.update({p: 1 for p in recent})
        # Force brute : tentatives répétées sur un même service en 60 s
        for (src, port), dq in list(self._brute.items()):
            while dq and now - dq[0] > 60:
                dq.popleft()
            if not dq:
                del self._brute[(src, port)]
                continue
            if len(dq) >= th.brute_attempts:
                t = self._open("brute_force", now, key=f"{src}:{port}", svc=SERVICE_PORTS[port])
                t.sources[src] = len(dq)
                t.ports[port] = len(dq)
        for t in self.threats:
            if t.active and now - t.last > th.end_after:
                t.active = False
        # Oubli des contacts anciens (mémoire bornée)
        if len(self._contacted) > 50000 or int(now) % 30 == 0:
            self._contacted = {k: v for k, v in self._contacted.items() if now - v < 300}
            self._contacted_hosts = {k: v for k, v in self._contacted_hosts.items() if now - v < 300}
        new, self._new_threats = self._new_threats, []
        return new

    @property
    def active(self) -> list[Threat]:
        return [t for t in self.threats if t.active]


# ================================================================================ riposte (pare-feu)
def _valid_ip(ip: str) -> str:
    return str(ipaddress.ip_address(ip.strip()))


class ThreatResponder:
    """Règles de blocage temporaires ; configuration du pare-feu exportée avant la première modification."""

    def __init__(self, runner=None, state_dir: Path | None = None, clock: Callable[[], float] = time.time):
        from .firewall import system_runner
        self.run = runner or system_runner
        self.dir = Path(state_dir) if state_dir else network_dir()
        self.state = self.dir / "threat-blocks.json"
        self.backup = self.dir / "firewall-backup-threat.wfw"
        self.clock = clock

    def _exec(self, cmd: list[str]) -> str:
        from .firewall import FirewallError, short_error
        code, out = self.run(cmd)
        if code != 0:
            raise FirewallError(short_error(cmd, out))
        return out

    def _ensure_backup(self) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        if not self.backup.exists():
            self._exec(["netsh", "advfirewall", "export", str(self.backup)])

    def _load(self) -> dict:
        try:
            return json.loads(self.state.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {"blocks": {}, "shield": None, "arp": []}

    def _save(self, st: dict) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        self.state.write_text(json.dumps(st, indent=1), encoding="utf-8")

    def blocks(self) -> dict:
        return self._load()["blocks"]

    def block_ips(self, ips: list[str], minutes: int = 30, reason: str = "") -> list[str]:
        ips = sorted({_valid_ip(i) for i in ips})[:1000]
        if not ips:
            return []
        self._ensure_backup()
        st = self._load()
        expires = self.clock() + minutes * 60 if minutes else 0
        for i in range(0, len(ips), 200):  # netsh accepte une liste d'adresses par règle
            chunk = ips[i:i + 200]
            name = f"{PREFIX} {chunk[0]}" + (f" +{len(chunk) - 1}" if len(chunk) > 1 else "")
            for d in ("in", "out"):
                self._exec(["netsh", "advfirewall", "firewall", "add", "rule", f"name={name}", f"dir={d}",
                            "action=block", f"remoteip={','.join(chunk)}"])
            st["blocks"][name] = {"ips": chunk, "expires": expires, "reason": reason, "since": self.clock()}
        self._save(st)
        return ips

    def unblock(self, name: str) -> None:
        if not name.startswith(PREFIX):
            raise ValueError(name)
        self.run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"])
        st = self._load()
        st["blocks"].pop(name, None)
        self._save(st)

    def expire(self) -> list[str]:
        """Retire les blocages arrivés à échéance (et le mode bouclier temporaire)."""
        now = self.clock()
        st = self._load()
        done = [n for n, b in st["blocks"].items() if b.get("expires") and b["expires"] <= now]
        for n in done:
            self.unblock(n)
        sh = st.get("shield")
        if sh and sh.get("expires") and sh["expires"] <= now:
            self.shield(False)
            done.append("shield")
        return done

    def block_port(self, port: int, proto: str = "TCP") -> str:
        port, proto = int(port), proto.upper()
        if not 0 < port < 65536 or proto not in ("TCP", "UDP"):
            raise ValueError(port)
        self._ensure_backup()
        name = f"{PREFIX} port {proto} {port}"
        self._exec(["netsh", "advfirewall", "firewall", "add", "rule", f"name={name}", "dir=in", "action=block",
                    f"protocol={proto}", f"localport={port}"])
        st = self._load()
        st["blocks"][name] = {"ips": [], "port": port, "proto": proto, "expires": 0, "reason": "port", "since": self.clock()}
        self._save(st)
        return name

    def _policies(self) -> dict[str, str]:
        code, out = self.run(["netsh", "advfirewall", "show", "allprofiles", "firewallpolicy"])
        pols, prof = {}, None
        for line in out.splitlines():
            low = line.lower()
            if "profil" in low and ("paramètres" in low or "settings" in low or low.rstrip().endswith(":")):
                prof = ("domain" if "domain" in low else "private" if ("privé" in low or "private" in low)
                        else "public" if "public" in low else None)
            elif prof and "inbound" in low and line.split():
                pols[prof] = line.split()[-1].lower()
                prof = None
        return pols

    def shield(self, on: bool, minutes: int = 0) -> None:
        """Mode bouclier : tout trafic entrant refusé (même les applications autorisées), sortant inchangé."""
        st = self._load()
        if on:
            self._ensure_backup()
            previous = st.get("shield", {}) and st["shield"].get("previous") or self._policies()
            for prof, pol in (previous or {"domain": "", "private": "", "public": ""}).items():
                outbound = pol.split(",")[-1] if "," in pol else "allowoutbound"
                self._exec(["netsh", "advfirewall", "set", f"{prof}profile", "firewallpolicy", f"blockinboundalways,{outbound}"])
            st["shield"] = {"previous": previous, "expires": self.clock() + minutes * 60 if minutes else 0}
        else:
            prev = (st.get("shield") or {}).get("previous") or {}
            for prof in ("domain", "private", "public"):
                pol = prev.get(prof) or "blockinbound,allowoutbound"
                self._exec(["netsh", "advfirewall", "set", f"{prof}profile", "firewallpolicy", pol])
            st["shield"] = None
        self._save(st)

    def shield_active(self) -> bool:
        return bool(self._load().get("shield"))

    def pin_gateway(self, interface: str, ip: str, mac: str) -> None:
        """Entrée ARP statique : la vraie MAC de la passerelle ne peut plus être usurpée."""
        ip = _valid_ip(ip)
        mac = mac.replace(":", "-").lower()
        if not all(len(x) == 2 and all(c in "0123456789abcdef" for c in x) for x in mac.split("-")) or mac.count("-") != 5:
            raise ValueError(mac)
        self._exec(["netsh", "interface", "ipv4", "add", "neighbors", interface, ip, mac])
        st = self._load()
        st["arp"] = [a for a in st.get("arp", []) if a["ip"] != ip] + [{"interface": interface, "ip": ip, "mac": mac}]
        self._save(st)

    def unpin_gateway(self, interface: str, ip: str) -> None:
        self.run(["netsh", "interface", "ipv4", "delete", "neighbors", interface, _valid_ip(ip)])
        st = self._load()
        st["arp"] = [a for a in st.get("arp", []) if a["ip"] != ip]
        self._save(st)


# ================================================================================ moniteur (temps réel)
def default_gateways() -> dict[str, str]:
    """IP des passerelles par défaut → MAC connue (table ARP), lecture seule."""
    import subprocess
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                            "Get-NetRoute -DestinationPrefix 0.0.0.0/0 | ForEach-Object { $n = Get-NetNeighbor "
                            "-IPAddress $_.NextHop -ErrorAction SilentlyContinue | Select-Object -First 1; "
                            "\"$($_.NextHop) $($n.LinkLayerAddress) $($_.InterfaceAlias)\" }"],
                           capture_output=True, text=True, creationflags=0x08000000, timeout=20, errors="replace")
    except (OSError, subprocess.SubprocessError):
        return {}
    out = {}
    for line in r.stdout.splitlines():
        parts = line.split(" ", 2)
        if parts and parts[0] and parts[0] != "0.0.0.0":
            mac = parts[1].replace("-", ":").lower() if len(parts) > 1 and parts[1] else ""
            out[parts[0]] = mac
    return out


class ThreatMonitor:
    def __init__(self, responder: ThreatResponder | None = None, auto: bool = False,
                 can_respond: Callable[[], bool] = lambda: False):
        self.responder = responder or ThreatResponder()
        self.auto = auto
        self.can_respond = can_respond          # riposte automatique seulement si l'application est administrateur
        self.detector: ThreatDetector | None = None
        self.sources = []
        self.running = False
        self.error = ""
        self.events: "queue.Queue[tuple[str, Threat | str]]" = queue.Queue()
        self.log: list[tuple[float, str]] = []
        self._in: "queue.Queue" = queue.Queue(maxsize=100000)
        self._stop = threading.Event()
        self.dropped = 0

    def start(self) -> None:
        from .capture.sources import available_interfaces, local_addresses, make_source
        engine, ifaces = available_interfaces()
        ifaces = [i for i in ifaces if i.addresses and not i.name.lower().startswith("loopback")]
        self.detector = ThreatDetector(local_addresses(), default_gateways())
        self.sources, errors = [], []
        for i in ifaces:
            src = make_source(engine, i, snaplen=128)  # en-têtes seulement : léger
            try:
                src.start(self._feed)
                self.sources.append(src)
            except OSError as exc:
                errors.append(f"{i.name}: {exc}")
        if not self.sources:
            self.error = "; ".join(errors) or tr("Aucune interface capturable (Npcap absent et droits administrateur manquants).")
            raise OSError(self.error)
        self.engine = engine
        self.running = True
        self._stop.clear()
        threading.Thread(target=self._run, daemon=True).start()
        self._log(tr("Surveillance démarrée ({n} interface(s), moteur {e})", n=len(self.sources), e=engine))

    def stop(self) -> None:
        self._stop.set()
        for s in self.sources:
            s.stop()
        self.sources = []
        self.running = False
        self._log(tr("Surveillance arrêtée"))

    def _feed(self, frame) -> None:
        try:
            self._in.put_nowait(frame)
        except queue.Full:
            self.dropped += 1

    def _log(self, text: str) -> None:
        self.log.append((time.time(), text))
        del self.log[:-500]

    def _run(self) -> None:
        last = time.monotonic()
        last_expire = 0.0
        while not self._stop.is_set():
            try:
                frame = self._in.get(timeout=0.5)
                p = quick_parse(frame.data, frame.linktype)
                if p:
                    self.detector.observe(p)
            except queue.Empty:
                pass
            if time.monotonic() - last >= 1.0:
                last = time.monotonic()
                for t in self.detector.tick():
                    simulated = getattr(self, "_simulating", False) and set(t.sources) <= SIM_SOURCES
                    if simulated:
                        t.title = tr("[Test] {t}", t=t.title)
                        t.simulated = True  # type: ignore[attr-defined]
                    self._log("⚠ " + tr("Attaque détectée : {t}", t=t.title))
                    self.events.put(("new", t))
                    if self.auto and self.can_respond() and not simulated:
                        self.respond_auto(t)
                if time.monotonic() - last_expire > 30:
                    last_expire = time.monotonic()
                    try:
                        for n in self.responder.expire():
                            self._log(tr("Blocage expiré : {n}", n=n))
                    except Exception:
                        pass

    def simulate(self, kind: str = "syn_flood") -> None:
        """Test de la détection : injecte une fausse attaque dans le détecteur (aucun paquet réel, aucune riposte).
        Adresses de documentation (RFC 5737), jamais routées sur Internet."""
        if not self.detector:
            return
        local = next(iter(self.detector.local), "192.0.2.1")
        self._simulating = True
        for i in range(1500):
            src = f"198.51.100.{i % 40 + 1}" if kind == "ddos_syn" else "203.0.113.66"
            self.detector.observe(Pkt(src, local, "tcp", 60, 40000 + i % 1000, 80, 0x02))
        self._log(tr("Simulation d'attaque injectée (test de la détection)"))

    def respond_auto(self, t: Threat) -> None:
        """Riposte automatique proportionnée (appelée seulement si l'application est administrateur)."""
        try:
            if t.kind == "arp_spoof":
                self._log(tr("Usurpation ARP : activez le VPN et fixez la passerelle (action manuelle conseillée)."))
                return
            if t.distributed or t.kind == "ddos_syn":
                self.responder.shield(True, minutes=10)
                t.responses.append(tr("Mode bouclier activé automatiquement pour 10 min"))
            else:
                ips = [ip for ip, _ in t.sources.most_common(200)]
                self.responder.block_ips(ips, minutes=30, reason=t.kind)
                t.responses.append(tr("{n} IP bloquée(s) automatiquement pour 30 min", n=len(ips)))
            self._log(tr("Riposte automatique : {t} → {r}", t=t.title, r=t.responses[-1]))
            self.events.put(("response", t))
        except Exception as exc:
            self._log(tr("Riposte automatique impossible : {e}", e=exc))
