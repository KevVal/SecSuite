"""Kill switch AUTOMATIQUE (surveillance, façon Norton Secure VPN).

Le kill switch « manuel » (firewall.py) bloque tout de suite. Le mode automatique, lui, SURVEILLE le VPN
et ne coupe Internet que si quelque chose d'anormal se produit :
  - le VPN se déconnecte (service WireGuard arrêté) ou l'interface du tunnel tombe ;
  - le trafic ne passe plus par le tunnel (route par défaut via la carte physique : fuite) ;
  - le tunnel est « mort » : plus aucun échange (handshake) avec le serveur depuis 3 min ;
  - déclenchement externe : attaque critique signalée par « Menaces actives » (usurpation ARP).
Une coupure doit durer `grace` secondes (anti-faux positif lors d'une micro-coupure Wi-Fi).
Rétablissement automatique quand le VPN est de nouveau sain pendant `restore_after` secondes.
Une déconnexion VOLONTAIRE depuis l'application (expected_disconnect) ne déclenche rien.

États : off → waiting (en attente d'un VPN sain) → armed (surveillance) → tripped (Internet bloqué).
La logique est pure (sonde, horloge et actions injectées) ; les sondes Windows sont plus bas.
"""

from __future__ import annotations

import os
import subprocess
import threading
import time
from dataclasses import dataclass
from typing import Callable

from ..i18n import tr

_NO_WINDOW = 0x08000000 if os.name == "nt" else 0
STALE_HANDSHAKE = 180   # WireGuard renouvelle le handshake toutes les 2 min : au-delà de 3 min, le tunnel est mort


@dataclass
class VpnHealth:
    service: bool = False                 # service / processus VPN en marche
    iface_up: bool = False                # interface du tunnel active
    via_tunnel: bool | None = None        # la route vers Internet passe par le tunnel (None = inconnu)
    handshake_age: float | None = None    # secondes depuis le dernier échange avec le serveur (None = inconnu)
    best_iface: str = ""

    @property
    def problem(self) -> str | None:
        if not self.service:
            return tr("VPN déconnecté (service arrêté)")
        if not self.iface_up:
            return tr("Interface du tunnel coupée")
        if self.via_tunnel is False:
            return tr("Le trafic ne passe plus par le tunnel (route Internet via « {iface} »)", iface=self.best_iface or "?")
        if self.handshake_age is not None and self.handshake_age > STALE_HANDSHAKE:
            return tr("Tunnel inactif : aucun échange avec le serveur VPN depuis {s} s", s=int(self.handshake_age))
        return None

    @property
    def healthy(self) -> bool:
        return self.problem is None


class KillSwitchGuard:
    def __init__(self, probe: Callable[[], VpnHealth], engage: Callable[[str], None], release: Callable[[str], None],
                 grace: float = 4.0, restore_after: float = 8.0, auto_restore: bool = True,
                 clock: Callable[[], float] = time.monotonic, interval: float = 2.0):
        self.probe, self.engage, self.release = probe, engage, release
        self.grace, self.restore_after, self.auto_restore = grace, restore_after, auto_restore
        self.clock, self.interval = clock, interval
        self.state = "off"
        self.reason = ""
        self.last: VpnHealth | None = None
        self.log: list[tuple[float, str]] = []
        self._bad_since: float | None = None
        self._good_since: float | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self.lock = threading.Lock()

    def _log(self, text: str) -> None:
        self.log.append((time.time(), text))
        del self.log[:-200]

    # ---------------------------------------------------------------- commandes
    def arm(self) -> None:
        with self.lock:
            if self.state == "off":
                self.state = "waiting"
                self._bad_since = self._good_since = None
                self._log(tr("Kill switch automatique armé : en attente d'un VPN connecté"))

    def disarm(self) -> None:
        """Arrêt de la surveillance ; si Internet était bloqué par elle, il est rétabli."""
        with self.lock:
            tripped = self.state == "tripped"
            self.state = "off"
        if tripped:
            self.release(tr("Surveillance désactivée"))
        self._log(tr("Kill switch automatique désarmé"))

    def expected_disconnect(self) -> None:
        """Déconnexion VOLONTAIRE du VPN : pas de blocage, on attend la prochaine connexion."""
        with self.lock:
            if self.state == "armed":
                self.state = "waiting"
                self._log(tr("Déconnexion volontaire du VPN : surveillance en attente"))

    def trip(self, reason: str) -> None:
        """Déclenchement externe (attaque critique…)."""
        with self.lock:
            if self.state not in ("armed", "waiting"):
                return
            self.state, self.reason = "tripped", reason
            self._good_since = None
        self._log("⚠ " + tr("Kill switch déclenché : {r}", r=reason))
        self.engage(reason)

    # ---------------------------------------------------------------- évaluation
    def tick(self) -> None:
        if self.state == "off":
            return
        try:
            h = self.probe()
        except Exception:  # une sonde défaillante ne doit ni bloquer ni débloquer
            return
        self.last = h
        now = self.clock()
        with self.lock:
            state = self.state
        if state == "waiting":
            if h.healthy:
                with self.lock:
                    self.state = "armed"
                self._bad_since = None
                self._log(tr("VPN sain : surveillance active"))
        elif state == "armed":
            if h.healthy:
                self._bad_since = None
            else:
                self._bad_since = self._bad_since or now
                if now - self._bad_since >= self.grace:
                    reason = h.problem or "?"
                    with self.lock:
                        self.state, self.reason = "tripped", reason
                        self._good_since = None
                    self._log("⚠ " + tr("Kill switch déclenché : {r}", r=reason))
                    self.engage(reason)
        elif state == "tripped" and self.auto_restore:
            if h.healthy:
                self._good_since = self._good_since or now
                if now - self._good_since >= self.restore_after:
                    with self.lock:
                        self.state = "armed"
                        self._bad_since = None
                    self._log(tr("VPN rétabli : accès Internet restauré"))
                    self.release(tr("VPN rétabli"))
            else:
                self._good_since = None

    def start(self) -> None:
        self._stop.clear()
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.wait(self.interval):
            self.tick()

    def stop(self) -> None:
        self._stop.set()


# ================================================================================ sondes Windows
def _run(cmd: list[str], timeout: float = 8) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, creationflags=_NO_WINDOW, timeout=timeout,
                              errors="replace").stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def best_interface_index(dest: str = "1.1.1.1") -> int | None:
    """Index de l'interface que Windows utiliserait pour joindre Internet (GetBestInterface, instantané)."""
    if os.name != "nt":
        return None
    import ctypes
    import socket
    import struct
    idx = ctypes.c_ulong(0)
    addr = struct.unpack("<I", socket.inet_aton(dest))[0]
    if ctypes.windll.iphlpapi.GetBestInterface(ctypes.c_ulong(addr), ctypes.byref(idx)) != 0:
        return None
    return idx.value


def interface_indexes() -> dict[int, str]:
    out = {}
    for line in _run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                      "Get-NetAdapter -IncludeHidden | ForEach-Object { \"$($_.ifIndex)`t$($_.Name)\" }"]).splitlines():
        idx, _, name = line.partition("\t")
        if idx.strip().isdigit():
            out[int(idx)] = name.strip()
    return out


def handshake_age(tunnel: str) -> float | None:
    """Âge du dernier handshake WireGuard (wg.exe, droits administrateur requis ; None si indisponible)."""
    wg = os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "WireGuard", "wg.exe")
    if not os.path.isfile(wg):
        return None
    out = _run([wg, "show", tunnel, "latest-handshakes"])
    stamps = [int(p.split()[-1]) for p in out.splitlines() if p.split() and p.split()[-1].isdigit()]
    stamps = [s for s in stamps if s > 0]
    return time.time() - max(stamps) if stamps else None


class WireGuardProbe:
    """Santé d'un tunnel WireGuard : service, interface, route par défaut, handshake."""

    def __init__(self, tunnel: str, full_tunnel: bool = True):
        self.tunnel, self.full_tunnel = tunnel, full_tunnel
        self._names: dict[int, str] = {}

    def __call__(self) -> VpnHealth:
        import psutil
        from .vpn import wireguard_service_running
        h = VpnHealth(service=wireguard_service_running(self.tunnel))
        st = psutil.net_if_stats().get(self.tunnel)
        h.iface_up = bool(st and st.isup)
        if self.full_tunnel and h.iface_up:
            idx = best_interface_index()
            if idx is not None:
                if idx not in self._names:
                    self._names = interface_indexes()   # relu si l'index change (reconnexion du VPN)
                h.best_iface = self._names.get(idx, str(idx))
                h.via_tunnel = h.best_iface == self.tunnel
        if h.service and h.iface_up:
            h.handshake_age = handshake_age(self.tunnel)
        return h
