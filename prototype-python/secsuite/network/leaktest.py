"""Test d'étanchéité du kill switch : le trafic peut-il sortir SANS passer par le tunnel ?

Principe : Windows applique le modèle « strong host » en émission. Une socket liée à l'adresse de la
carte physique (Wi-Fi / Ethernet) sort donc par cette carte, hors VPN. Si une connexion TCP vers
Internet ou une requête DNS aboutit depuis cette adresse, il y a une FUITE.
Chaque adresse est testée vers des cibles de SA famille (IPv4 → cibles IPv4, IPv6 → cibles IPv6) : une
IPv6 publique de la box est une fuite aussi grave qu'une IPv4, et souvent oubliée par les VPN.
Le test est non destructif : quelques connexions sortantes, aucune modification du système.
"""

from __future__ import annotations

import ipaddress
import socket
import struct
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Callable

from ..i18n import tr

TARGETS_V4 = [("1.1.1.1", 443), ("9.9.9.9", 443)]
TARGETS_V6 = [("2606:4700:4700::1111", 443), ("2620:fe::fe", 443)]
TARGETS = TARGETS_V4   # compatibilité
DNS_SERVER = "1.1.1.1"
DNS_SERVER_V6 = "2606:4700:4700::1111"
TUNNEL_HINTS = ("wireguard", "wintun", "tap-windows", "openvpn", "data channel offload", "wg-", "tun")
# Tunnels de TRANSITION IPv6 (pas des VPN) : ils sortent par la carte physique → à tester, jamais à autoriser
TRANSITION_HINTS = ("teredo", "isatap", "6to4", "ip-https", "iphttps")
TEREDO = ipaddress.ip_network("2001::/32")


@dataclass
class Probe:
    source: str          # adresse locale utilisée ("" = route par défaut)
    target: str
    reached: bool
    detail: str = ""

    @property
    def family(self) -> int:
        host = self.target.split(" ")[-1].rsplit(":", 1)[0]
        return 6 if ":" in (self.source or host) else 4


@dataclass
class LeakReport:
    physical: list[Probe] = field(default_factory=list)   # doit être vide de succès
    default_route: list[Probe] = field(default_factory=list)  # via la route par défaut (VPN si connecté)

    @property
    def leaks(self) -> list[Probe]:
        return [p for p in self.physical if p.reached]

    @property
    def internet_ok(self) -> bool:
        return any(p.reached for p in self.default_route)

    @property
    def leak_families(self) -> list[int]:
        return sorted({p.family for p in self.leaks})

    def tested_families(self) -> list[int]:
        return sorted({p.family for p in self.physical})

    def verdict(self) -> tuple[str, str]:
        """(état, message) — état : ok | warn | danger."""
        if self.leaks:
            srcs = ", ".join(sorted({p.source for p in self.leaks}))
            fams = " + ".join(f"IPv{f}" for f in self.leak_families)
            return "danger", tr("FUITE ({fams}) : du trafic sort directement par la carte réseau ({srcs}), hors VPN/Tor.",
                                fams=fams, srcs=srcs)
        if not self.physical:
            return "warn", tr("Aucune carte réseau physique active à tester.")
        if self.internet_ok:
            return "ok", tr("Étanche : rien ne sort par la carte physique ; Internet reste accessible par le tunnel.")
        return "ok", tr("Étanche : tout le trafic hors tunnel est bloqué (le tunnel n'est pas connecté ou ne répond pas).")


def is_transition_interface(name: str) -> bool:
    n = name.lower()
    return any(h in n for h in TRANSITION_HINTS)


def is_tunnel_interface(name: str) -> bool:
    """Carte de tunnel VPN (WireGuard, Wintun, TAP…). Teredo / ISATAP / 6to4 n'en sont PAS (« tun » dans le nom)."""
    n = name.lower()
    return not is_transition_interface(n) and any(h in n for h in TUNNEL_HINTS)


def _testable(ip: str) -> bool:
    """Adresse capable d'atteindre Internet : IPv4 hors boucle / lien local ; IPv6 GLOBALE uniquement
    (une ULA fd00::/8 ne sort jamais : la tester ne ferait qu'attendre des délais)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.is_loopback or addr.is_link_local or addr.is_unspecified or addr.is_multicast:
        return False
    return addr.version == 4 or addr.is_global or addr in TEREDO   # Teredo n'est pas « global » pour Python


def physical_addresses(exclude: list[str] | None = None) -> list[str]:
    """Adresses des cartes actives hors boucle locale, lien local et interfaces de tunnel VPN."""
    import psutil
    exclude = set(exclude or [])
    stats = psutil.net_if_stats()
    out = []
    for name, addrs in psutil.net_if_addrs().items():
        st = stats.get(name)
        if not st or not st.isup or is_tunnel_interface(name):
            continue
        for a in addrs:
            if a.family not in (socket.AF_INET, socket.AF_INET6):
                continue
            ip = a.address.split("%")[0]
            if ip in exclude or not _testable(ip):
                continue
            out.append(ip)
    return out


def tcp_probe(source: str, host: str, port: int, timeout: float = 3.0) -> tuple[bool, str]:
    fam = socket.AF_INET6 if ":" in (source or host) else socket.AF_INET
    if (fam == socket.AF_INET6) != (":" in host):
        return False, "IPv4" if fam == socket.AF_INET6 else "IPv6"
    try:
        s = socket.socket(fam, socket.SOCK_STREAM)
    except OSError as exc:          # pile IPv6 absente
        return False, exc.__class__.__name__
    s.settimeout(timeout)
    try:
        if source:
            s.bind((source, 0))
        s.connect((host, port))
        return True, ""
    except OSError as exc:
        return False, exc.__class__.__name__
    finally:
        s.close()


def dns_probe(source: str, server: str | None = None, timeout: float = 2.5) -> tuple[bool, str]:
    v6 = ":" in source if source else bool(server and ":" in server)
    server = server or (DNS_SERVER_V6 if v6 else DNS_SERVER)
    if v6 != (":" in server):
        return False, "IPv4" if v6 else "IPv6"
    query = struct.pack(">HHHHHH", 0x5353, 0x0100, 1, 0, 0, 0) + b"\x07example\x03com\x00" + struct.pack(">HH", 1, 1)
    try:
        s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_DGRAM)
    except OSError as exc:
        return False, exc.__class__.__name__
    s.settimeout(timeout)
    try:
        if source:
            s.bind((source, 0))
        s.sendto(query, (server, 53))
        data, _ = s.recvfrom(512)
        return data[:2] == b"\x53\x53", ""
    except OSError as exc:
        return False, exc.__class__.__name__
    finally:
        s.close()


def run_leak_test(tunnel_addresses: list[str] | None = None,
                  addresses: Callable[[list[str]], list[str]] = physical_addresses,
                  tcp: Callable = tcp_probe, dns: Callable = dns_probe, workers: int = 12) -> LeakReport:
    """Sondes lancées en parallèle (une IPv6 injoignable attend son délai : en série, le test durait > 20 s)."""
    jobs: list[tuple[str, str, Callable[[], tuple[bool, str]]]] = []
    for src in addresses(list(tunnel_addresses or [])):
        v6 = ":" in src
        for host, port in (TARGETS_V6 if v6 else TARGETS_V4):
            jobs.append((src, f"{host}:{port}" if not v6 else f"[{host}]:{port}",
                         lambda s=src, h=host, p=port: tcp(s, h, p)))
        jobs.append((src, f"DNS {DNS_SERVER_V6 if v6 else DNS_SERVER}:53", lambda s=src: dns(s)))
    defaults = [("", f"{TARGETS_V4[0][0]}:{TARGETS_V4[0][1]}", lambda: tcp("", *TARGETS_V4[0])),
                ("", f"[{TARGETS_V6[0][0]}]:{TARGETS_V6[0][1]}", lambda: tcp("", *TARGETS_V6[0]))]

    def run(job):
        src, target, fn = job
        try:
            ok, why = fn()
        except Exception as exc:   # une sonde qui plante ne doit pas faire échouer tout le test
            ok, why = False, exc.__class__.__name__
        return Probe(src, target, bool(ok), why)

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        physical = list(pool.map(run, jobs))
        default = list(pool.map(run, defaults))
    return LeakReport(physical=physical, default_route=default)
