"""Intégration du démon Tor : détection, lancement, amorçage et vérification de l'anonymat."""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import ssl
import subprocess
import threading
import time
from pathlib import Path

from ..config import network_dir
from .socks5 import Upstream, open_chain
from ..i18n import tr

TOR_DOWNLOAD_URL = "https://www.torproject.org/download/tor/"
CHECK_HOST = "check.torproject.org"
_NO_WINDOW = 0x08000000 if os.name == "nt" else 0


def find_tor(extra: str | None = None) -> Path | None:
    """Cherche tor.exe : chemin configuré, PATH, puis emplacements habituels de Tor Browser / Expert Bundle."""
    candidates = [extra] if extra else []
    found = shutil.which("tor")
    if found:
        candidates.append(found)
    # Dossier « tor » à côté du programme (Mon_AV\tor\tor.exe, ou l'archive Expert Bundle extraite telle quelle)
    from ..config import app_dirs
    for d in app_dirs():
        candidates += [str(d / "tor" / "tor.exe"), str(d / "tor" / "tor" / "tor.exe")]
    home = Path.home()
    for base in (home / "Desktop", home / "OneDrive" / "Desktop", home / "Bureau", Path(os.environ.get("ProgramFiles", "")),
                 Path(os.environ.get("LOCALAPPDATA", ""))):
        candidates.append(str(base / "Tor Browser" / "Browser" / "TorBrowser" / "Tor" / "tor.exe"))
    candidates.append(str(network_dir() / "tor" / "tor" / "tor.exe"))  # Expert Bundle extrait ici
    for c in candidates:
        if c and Path(c).is_file():
            return Path(c)
    return None


class TorAlreadyRunning(RuntimeError):
    """Un tor.exe (souvent orphelin d'une session précédente) écoute déjà sur le port SOCKS."""

    def __init__(self, pid: int, port: int):
        self.pid, self.port = pid, port
        super().__init__(tr("Un Tor est déjà lancé (PID {pid}) et occupe le port {port}.", pid=pid, port=port))


def port_owner(port: int, host: str = "127.0.0.1") -> tuple[int, str] | None:
    """(PID, nom du processus) qui écoute sur host:port, ou None si le port est libre."""
    import psutil
    try:
        for c in psutil.net_connections(kind="tcp"):
            if c.status == psutil.CONN_LISTEN and c.laddr and c.laddr.port == port and c.laddr.ip in (host, "0.0.0.0", "::"):
                try:
                    return c.pid or 0, psutil.Process(c.pid).name() if c.pid else "?"
                except psutil.Error:
                    return c.pid or 0, "?"
    except psutil.Error:
        pass
    return None


class TorManager:
    def __init__(self, socks_port: int = 9050):
        self.socks_port = socks_port
        self.proc: subprocess.Popen | None = None
        self.external: int | None = None   # PID d'un Tor déjà lancé, réutilisé (non démarré par nous)
        self.bootstrap = 0
        self.log: list[str] = []
        self.exe: Path | None = None

    @property
    def running(self) -> bool:
        if self.external:
            owner = port_owner(self.socks_port)
            if owner and owner[0] == self.external:
                return True
            self.external = None
            self.bootstrap = 0
        return self.proc is not None and self.proc.poll() is None

    def adopt(self, pid: int, port: int) -> None:
        """Réutilise un Tor déjà lancé : le proxy et le kill switch s'appuient alors sur lui."""
        self.external, self.socks_port, self.bootstrap = pid, port, 100
        self.log = [tr("Instance de Tor existante réutilisée (PID {pid}, port {port}).", pid=pid, port=port)]

    def start(self, exe: Path | None = None, restart_existing: bool = False) -> None:
        if self.running:
            return
        self.exe = exe or find_tor()
        if not self.exe:
            raise FileNotFoundError(tr("tor.exe introuvable. Installez Tor Browser ou le Tor Expert Bundle."))
        owner = port_owner(self.socks_port)
        if owner and owner[1].lower() in ("tor.exe", "tor"):
            if not restart_existing:
                raise TorAlreadyRunning(owner[0], self.socks_port)
            import psutil
            p = psutil.Process(owner[0])
            p.terminate()  # psutil.AccessDenied si lancé en administrateur et nous non : remonté à l'interface
            p.wait(5)
        elif owner:  # port pris par un autre programme : on prend le suivant de libre
            for port in range(9050, 9070):
                if port_owner(port) is None:
                    self.socks_port = port
                    break
        data = network_dir() / "tor-data"
        data.mkdir(parents=True, exist_ok=True)
        args = [str(self.exe), "--SocksPort", f"127.0.0.1:{self.socks_port}", "--DataDirectory", str(data),
                "--ClientOnly", "1", "--Log", "notice stdout"]
        geo = Path(self.exe).parent / "data"  # Expert Bundle : tor\data\geoip(6)
        for flag, name in (("--GeoIPFile", "geoip"), ("--GeoIPv6File", "geoip6")):
            for cand in (geo / name, Path(self.exe).parent.parent / "data" / name):
                if cand.is_file():
                    args += [flag, str(cand)]
                    break
        self.bootstrap = 0
        self.log = []
        self.proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                     encoding="utf-8", errors="replace", creationflags=_NO_WINDOW)
        threading.Thread(target=self._read_log, daemon=True).start()
        # Échec immédiat (port, configuration…) : on rapporte la VRAIE raison au lieu d'échouer en silence
        deadline = time.monotonic() + 4
        while time.monotonic() < deadline and self.proc.poll() is None and self.bootstrap == 0:
            time.sleep(0.1)
        if self.proc.poll() is not None:
            time.sleep(0.2)
            reasons = [l.split("] ", 1)[-1] for l in self.log if "[warn]" in l or "[err]" in l]
            self.proc = None
            raise RuntimeError(tr("Tor s'est arrêté au démarrage :") + "\n" + "\n".join(reasons[-4:] or self.log[-4:]))

    def _read_log(self):
        for line in self.proc.stdout:
            self.log = (self.log + [line.rstrip()])[-200:]
            m = re.search(r"Bootstrapped (\d+)%", line)
            if m:
                self.bootstrap = int(m.group(1))

    def stop(self) -> None:
        if self.external:
            import psutil
            try:
                psutil.Process(self.external).terminate()
            finally:
                self.external = None
                self.bootstrap = 0
            return
        if self.running:
            self.proc.terminate()
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.proc = None
        self.bootstrap = 0

    def upstream(self) -> Upstream:
        return Upstream("127.0.0.1", self.socks_port)


async def _https_get_via(chain: list[Upstream], host: str, path: str, timeout: float = 30) -> str:
    reader, writer = await open_chain(chain, host, 443, timeout)
    ctx = ssl.create_default_context()
    await writer.start_tls(ctx, server_hostname=host)
    writer.write(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: SecuritySuiteAIO\r\nConnection: close\r\n\r\n".encode())
    await writer.drain()
    data = await asyncio.wait_for(reader.read(-1), timeout)
    writer.close()
    return data.decode("utf-8", errors="replace").split("\r\n\r\n", 1)[-1]


def check_tor_exit(chain: list[Upstream]) -> dict:
    """Interroge check.torproject.org à travers la chaîne : {'IsTor': bool, 'IP': '…'}."""
    body = asyncio.run(_https_get_via(chain, CHECK_HOST, "/api/ip"))
    start, end = body.find("{"), body.rfind("}")
    return json.loads(body[start:end + 1])
