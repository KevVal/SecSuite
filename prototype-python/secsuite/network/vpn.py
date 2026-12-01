"""VPN : WireGuard (client officiel, service de tunnel) et OpenVPN.

Les deux nécessitent les droits administrateur (création d'interface réseau virtuelle TUN).
Les fichiers de configuration fournis par votre fournisseur VPN sont copiés dans le dossier
de données de la suite.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from ..config import network_dir
from ..i18n import tr

_NO_WINDOW = 0x08000000 if os.name == "nt" else 0


@dataclass
class VpnProfile:
    name: str
    kind: str            # wireguard | openvpn
    path: Path
    endpoint: str        # hôte:port du serveur (pour le kill switch)
    tunnel_address: str  # adresse(s) IP locale(s) du tunnel, séparées par des virgules (WireGuard « Address »)
    full_tunnel: bool    # tout le trafic passe par le VPN (AllowedIPs 0.0.0.0/0)


def profiles_dir() -> Path:
    p = network_dir() / "vpn"
    p.mkdir(parents=True, exist_ok=True)
    return p


def parse_wireguard(text: str) -> tuple[str, str, bool]:
    endpoint = re.search(r"^\s*Endpoint\s*=\s*(\S+)", text, re.M | re.I)
    address = re.search(r"^\s*Address\s*=\s*(.+)$", text, re.M | re.I)
    allowed = re.search(r"^\s*AllowedIPs\s*=\s*(.+)$", text, re.M | re.I)
    full = bool(allowed and "0.0.0.0/0" in allowed.group(1))
    addrs = [a.strip().split("/")[0] for a in address.group(1).split(",") if a.strip()] if address else []
    return (endpoint.group(1) if endpoint else "", ",".join(addrs), full)


def parse_openvpn(text: str) -> str:
    m = re.search(r"^\s*remote\s+(\S+)(?:\s+(\d+))?", text, re.M | re.I)
    return f"{m.group(1)}:{m.group(2) or 1194}" if m else ""


def load_profile(path: Path) -> VpnProfile:
    text = path.read_text(encoding="utf-8", errors="ignore")
    if path.suffix.lower() == ".conf":
        endpoint, address, full = parse_wireguard(text)
        return VpnProfile(path.stem, "wireguard", path, endpoint, address, full)
    return VpnProfile(path.stem, "openvpn", path, parse_openvpn(text), "", True)


def folder_profiles() -> list[Path]:
    """Fichiers .conf / .ovpn déposés dans le dossier « vpn » à côté du programme (Mon_AV\\vpn)."""
    from ..config import app_dirs
    out = []
    for d in app_dirs():
        folder = d / "vpn"
        if folder.is_dir():
            out += [p for p in sorted(folder.iterdir()) if p.suffix.lower() in (".conf", ".ovpn") and p.is_file()]
    return out


def sync_folder_profiles() -> int:
    """Importe les profils du dossier « vpn » qui ne le sont pas encore ; renvoie le nombre importé."""
    existing = {p.name.lower() for p in profiles_dir().glob("*")}
    n = 0
    for src in folder_profiles():
        name = re.sub(r"[^A-Za-z0-9_=+.-]", "_", src.stem)[:32] + src.suffix.lower()
        if name.lower() not in existing:
            try:
                import_profile(src)
                existing.add(name.lower())
                n += 1
            except (OSError, ValueError):
                pass
    return n


def list_profiles() -> list[VpnProfile]:
    sync_folder_profiles()
    return [load_profile(p) for p in sorted(profiles_dir().glob("*")) if p.suffix.lower() in (".conf", ".ovpn")]


def import_profile(source: Path) -> VpnProfile:
    source = Path(source)
    if source.suffix.lower() not in (".conf", ".ovpn"):
        raise ValueError(tr("Format attendu : .conf (WireGuard) ou .ovpn (OpenVPN)."))
    name = re.sub(r"[^A-Za-z0-9_=+.-]", "_", source.stem)[:32]  # contrainte de nom WireGuard
    dest = profiles_dir() / f"{name}{source.suffix.lower()}"
    shutil.copyfile(source, dest)
    return load_profile(dest)


def find_wireguard() -> Path | None:
    for c in (shutil.which("wireguard"), Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "WireGuard" / "wireguard.exe"):
        if c and Path(c).is_file():
            return Path(c)
    return None


def find_openvpn() -> Path | None:
    for c in (shutil.which("openvpn"), Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "OpenVPN" / "bin" / "openvpn.exe"):
        if c and Path(c).is_file():
            return Path(c)
    return None


def _run(args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(args, capture_output=True, text=True, creationflags=_NO_WINDOW, timeout=30)


def wireguard_service_running(name: str) -> bool:
    try:
        r = _run(["sc", "query", f"WireGuardTunnel${name}"])
    except (OSError, subprocess.SubprocessError):
        return False
    return "RUNNING" in r.stdout


def tunnel_adapter_addresses() -> list[str]:
    """Adresses IP des cartes de tunnel actives (WireGuard, Wintun, TAP OpenVPN) — utile pour OpenVPN,
    dont l'adresse n'est connue qu'une fois connecté."""
    try:
        import psutil
    except ImportError:
        return []
    from .leaktest import is_tunnel_interface
    import socket
    stats = psutil.net_if_stats()
    out = []
    for name, addrs in psutil.net_if_addrs().items():
        if is_tunnel_interface(name) and stats.get(name) and stats[name].isup:
            out += [a.address.split("%")[0] for a in addrs if a.family in (socket.AF_INET, socket.AF_INET6)]
    from .firewall import tunnel_addresses   # écarte lien local, boucle, adresses non spécifiées
    return tunnel_addresses(",".join(out))


class VpnController:
    def __init__(self):
        self._openvpn: subprocess.Popen | None = None
        self.active: VpnProfile | None = None

    def connect(self, profile: VpnProfile) -> None:
        if profile.kind == "wireguard":
            exe = find_wireguard()
            if not exe:
                raise FileNotFoundError(tr("WireGuard n'est pas installé (wireguard.com/install)."))
            r = _run([str(exe), "/installtunnelservice", str(profile.path)])
            if r.returncode != 0:
                raise RuntimeError(r.stderr.strip() or "Échec (droits administrateur requis ?)")
        else:
            exe = find_openvpn()
            if not exe:
                raise FileNotFoundError(tr("OpenVPN n'est pas installé (openvpn.net/community-downloads)."))
            self._openvpn = subprocess.Popen([str(exe), "--config", str(profile.path)], creationflags=_NO_WINDOW,
                                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.active = profile

    def disconnect(self) -> None:
        if not self.active:
            return
        if self.active.kind == "wireguard":
            exe = find_wireguard()
            if exe:
                _run([str(exe), "/uninstalltunnelservice", self.active.name])
        elif self._openvpn:
            self._openvpn.terminate()
            self._openvpn = None
        self.active = None

    def detect(self) -> VpnProfile | None:
        """Retrouve un tunnel déjà connecté (application relancée, connexion faite hors de l'application)."""
        if self.active:
            return self.active
        for p in list_profiles():
            if p.kind == "wireguard" and wireguard_service_running(p.name):
                self.active = p
                return p
        return None

    def is_up(self) -> bool:
        if not self.active:
            return False
        if self.active.kind == "wireguard":
            return wireguard_service_running(self.active.name)
        return self._openvpn is not None and self._openvpn.poll() is None
