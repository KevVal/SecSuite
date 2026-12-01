"""Surveillance du trafic d'UN programme (et de tous les processus qu'il lance).

Cible : un exécutable, ou n'importe quel fichier (on suit alors le programme qui l'ouvre, trouvé via
l'association Windows de son extension). Un thread relit la liste des processus toutes les ~0,7 s et
ajoute à la surveillance :
  - les processus dont l'exécutable est la cible ;
  - les processus lancés par l'application (le PID renvoyé par le lancement) ;
  - leurs descendants (enfants, petits-enfants…).
Le rapport (hôtes contactés, octets ↑/↓, domaines, SNI TLS, hôtes HTTP) est recalculé à partir du
tampon de capture : un paquet compte s'il appartient à un processus suivi. Les requêtes DNS sont
faites par Windows (service Dnscache / svchost), pas par le programme : on les rattache quand une
adresse résolue est ensuite contactée par le programme.

Sans Tk ; le fournisseur de processus est injectable (tests sans vrais processus).
"""

from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable

from ...i18n import tr

ProcRow = tuple[int, int, str, str, float]  # (pid, ppid, nom, exe, heure de création)

# Fichiers que seuls le navigateur / l'application concernée devraient ouvrir : un autre programme qui les ouvre
# se comporte comme un voleur d'informations (stealer).
SENSITIVE_FILES = [
    (r"\\(Network\\)?Cookies$|cookies\.sqlite$", "cookies du navigateur"),
    (r"\\Login Data$|logins\.json$|key4\.db$|\\Web Data$", "mots de passe / cartes enregistrés du navigateur"),
    (r"\\User Data\\Local State$", "clé de chiffrement du navigateur (Local State)"),
    (r"discord(canary|ptb)?\\Local Storage\\leveldb", "jetons Discord"),
    (r"Telegram Desktop\\tdata", "session Telegram"),
    (r"exodus\.wallet|Electrum\\wallets|wallet\.dat$|nkbihfbeogaeaoehlefnkodbefgpgknn", "portefeuille crypto"),
    (r"Steam\\config\\loginusers\.vdf$|Steam\\ssfn", "session Steam"),
]
# Destinations typiques de l'exfiltration (vues via DNS, SNI TLS ou Host HTTP)
EXFIL_HOSTS = [
    (r"(^|\.)discord(app)?\.com$", "Discord (webhook possible)"),
    (r"^api\.telegram\.org$", "API des bots Telegram"),
    (r"(^|\.)pastebin\.com$", "Pastebin"),
    (r"(^|\.)(transfer\.sh|gofile\.io|anonfiles\.com|file\.io|catbox\.moe|filebin\.net)$", "site de dépôt de fichiers"),
    (r"^(api\.ipify\.org|ip-api\.com|ipinfo\.io|ifconfig\.me|icanhazip\.com)$", "recherche de l'IP publique"),
]


def _norm(path: str | os.PathLike | None) -> str:
    return os.path.normcase(os.path.abspath(str(path))) if path else ""


def associated_program(path: str | os.PathLike) -> str | None:
    """Programme qui ouvre ce type de fichier (AssocQueryString, ASSOCSTR_EXECUTABLE)."""
    p = Path(path)
    if p.suffix.lower() in (".exe", ".com", ".scr"):
        return str(p)
    if os.name != "nt" or not p.suffix:
        return None
    import ctypes
    from ctypes import wintypes
    size = wintypes.DWORD(1024)
    buf = ctypes.create_unicode_buffer(1024)
    hr = ctypes.windll.shlwapi.AssocQueryStringW(0x20, 2, p.suffix, "open", buf, ctypes.byref(size))  # NOTRUNCATE, EXECUTABLE
    if hr != 0 or not buf.value:
        return None
    return buf.value


def open_files_of(pid: int) -> list[str]:
    import psutil
    try:
        return [f.path for f in psutil.Process(pid).open_files()]
    except Exception:
        return []


def system_processes() -> list[ProcRow]:
    import psutil
    out = []
    for pr in psutil.process_iter(["pid", "ppid", "name", "exe", "create_time"]):
        i = pr.info
        out.append((i["pid"], i.get("ppid") or 0, i.get("name") or "?", i.get("exe") or "", i.get("create_time") or 0.0))
    return out


@dataclass
class TrackedProc:
    pid: int
    name: str
    exe: str
    started: float
    parent: int = 0
    reason: str = ""          # cible | lancé | enfant
    ended: float | None = None


@dataclass
class Endpoint:
    proto: str
    ip: str
    port: int | None
    packets: int = 0
    bytes_up: int = 0
    bytes_down: int = 0
    first: float = 0.0
    last: float = 0.0
    names: set = field(default_factory=set)     # domaines (DNS, SNI TLS, Host HTTP)
    processes: set = field(default_factory=set)


class ProgramWatch:
    def __init__(self, target: str | os.PathLike, launched_pid: int | None = None,
                 provider: Callable[[], list[ProcRow]] = system_processes, interval: float = 0.7,
                 files_provider: Callable[[int], list[str]] = open_files_of):
        self.file = str(target)
        exe = associated_program(target)
        self.exe = exe or ""
        self._exe_norm = _norm(exe) if exe else ""
        self.provider, self.interval, self.files_provider = provider, interval, files_provider
        self.alerts: list[tuple[float, str, str]] = []   # (heure, gravité medium|high, texte)
        self._alerted: set = set()
        self.procs: dict[int, TrackedProc] = {}
        self.events: list[tuple[float, str]] = []
        self.started = time.time()
        self.lock = threading.Lock()
        self._launched = launched_pid
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.generation = 0          # change à chaque nouveau processus suivi (le rapport est alors recalculé)
        self.reset_report()

    # ------------------------------------------------------------------ processus
    @property
    def pids(self) -> set[int]:
        with self.lock:
            return set(self.procs)

    def running(self) -> list[TrackedProc]:
        with self.lock:
            return [p for p in self.procs.values() if p.ended is None]

    def _event(self, text: str) -> None:
        self.events.append((time.time(), text))

    def refresh(self) -> None:
        try:
            rows = self.provider()
        except Exception:
            return
        alive = {r[0]: r for r in rows}
        added = False
        with self.lock:
            # Processus disparus
            for pid, tp in self.procs.items():
                row = alive.get(pid)
                if tp.ended is None and (row is None or abs(row[4] - tp.started) > 0.01):
                    tp.ended = time.time()
                    self._event(tr("{name} (PID {pid}) s'est terminé", name=tp.name, pid=pid))
            tracked_alive = {pid for pid, tp in self.procs.items() if tp.ended is None}
            changed = True
            while changed:  # descendants de descendants, en une seule passe de liste
                changed = False
                for pid, ppid, name, exe, created in rows:
                    if pid in self.procs or pid in (0, 4):
                        continue
                    reason = ""
                    if self._launched and pid == self._launched:
                        reason = tr("lancé")
                    elif self._exe_norm and exe and _norm(exe) == self._exe_norm:
                        reason = tr("cible")
                    elif ppid in tracked_alive and self.procs[ppid].started <= created + 0.01:
                        reason = tr("enfant de {pid}", pid=ppid)
                    if reason:
                        self.procs[pid] = TrackedProc(pid, name, exe, created, ppid, reason)
                        tracked_alive.add(pid)
                        self._event(tr("{name} (PID {pid}) suivi : {reason}", name=name, pid=pid, reason=reason))
                        changed = added = True
        if added:
            self.generation += 1
        self._check_files()

    def _alert(self, key, severity: str, text: str) -> None:
        if key in self._alerted:
            return
        self._alerted.add(key)
        self.alerts.append((time.time(), severity, text))
        self._event("⚠ " + text)

    def _check_files(self) -> None:
        """Fichiers sensibles ouverts par un processus suivi (relevé périodique : un accès très bref peut échapper)."""
        import re
        for tp in self.running():
            for path in self.files_provider(tp.pid):
                for rx, label in SENSITIVE_FILES:
                    if re.search(rx, path, re.I):
                        self._alert(("file", tp.pid, path.lower()), "high",
                                    tr("{name} (PID {pid}) a ouvert {what} : {path}", name=tp.name, pid=tp.pid,
                                       what=tr(label), path=path))

    def start(self) -> None:
        self.refresh()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.wait(self.interval):
            self.refresh()

    def stop(self) -> None:
        self._stop.set()
        self._event(tr("Surveillance arrêtée"))

    # ------------------------------------------------------------------ paquets
    def owns(self, pkt) -> bool:
        return pkt.pid is not None and pkt.pid in self.procs

    def reset_report(self) -> None:
        self.endpoints: dict[tuple, Endpoint] = {}
        self.bytes_up = self.bytes_down = self.packets = 0
        self.dns_names: dict[str, set] = {}    # IP → domaines résolus (tout le trafic DNS observé)
        self._dns_pkts: list = []               # paquets DNS candidats au rattachement
        self._last_no = 0
        self._gen_seen = -1

    def update(self, packets: Iterable) -> None:
        """Met à jour le rapport avec les paquets du tampon (incrémental ; complet si un processus est apparu)."""
        if self._gen_seen != self.generation:
            gen = self.generation
            self.reset_report()
            self._gen_seen = gen
        for p in packets:
            if p.no <= self._last_no:
                continue
            self._last_no = p.no
            self._observe(p)

    def _observe(self, p) -> None:
        f = p.fields
        if f.get("dns") and f.get("dns.flags.response"):
            name = f.get("dns.qry.name")
            name = name[0] if isinstance(name, list) else name
            for key in ("dns.a", "dns.aaaa"):
                for ip in f.get(key) or []:
                    self.dns_names.setdefault(ip, set()).add(name)
            self._dns_pkts.append(p)
        if not self.owns(p):
            return
        remote_is_dst = p.direction != "down"
        ip = p.dst if remote_is_dst else p.src
        port = p.dport if remote_is_dst else p.sport
        key = (p.l4 or p.proto, ip, port)
        ep = self.endpoints.get(key)
        if ep is None:
            ep = self.endpoints[key] = Endpoint(p.l4.upper() or p.proto, ip, port, first=p.ts)
        ep.packets += 1
        ep.last = p.ts
        ep.processes.add(p.process)
        size = p.orig_len
        self.packets += 1
        if p.direction == "down":
            ep.bytes_down += size
            self.bytes_down += size
        else:
            ep.bytes_up += size
            self.bytes_up += size
        for k in ("tls.handshake.extensions_server_name", "http.host"):
            if f.get(k):
                ep.names.add(f[k])
        ep.names |= self.dns_names.get(ip, set())
        import re
        for host in ep.names:
            for rx, label in EXFIL_HOSTS:
                if host and re.search(rx, host, re.I):
                    self._alert(("host", host), "medium",
                                tr("Contact avec {host} ({what}) : destination habituelle des données volées",
                                   host=host, what=tr(label)))

    def related_dns(self) -> list:
        """Paquets DNS dont une réponse a été contactée par le programme (requêtes faites pour lui)."""
        contacted = {ep.ip for ep in self.endpoints.values()}
        out = []
        for p in self._dns_pkts:
            answers = set(p.fields.get("dns.a") or []) | set(p.fields.get("dns.aaaa") or [])
            if answers & contacted:
                out.append(p)
        return out

    def matches(self, pkt) -> bool:
        """Filtre d'affichage « watched » : paquets du programme + DNS résolus pour lui."""
        if self.owns(pkt):
            return True
        if pkt.fields.get("dns"):
            contacted = {ep.ip for ep in self.endpoints.values()}
            answers = set(pkt.fields.get("dns.a") or []) | set(pkt.fields.get("dns.aaaa") or [])
            return bool(answers & contacted)
        return False

    def summary_lines(self) -> list[str]:
        lines = [tr("Fichier surveillé : {f}", f=self.file)]
        if self.exe and _norm(self.exe) != _norm(self.file):
            lines.append(tr("Programme associé : {exe}", exe=self.exe))
        lines.append(tr("Début : {t}", t=time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.started))))
        lines.append(tr("Processus suivis : {n}", n=len(self.procs)))
        for tp in self.procs.values():
            lines.append(f"  - {tp.name} (PID {tp.pid}) — {tp.reason}" + (f" — {tp.exe}" if tp.exe else ""))
        lines.append(tr("Envoyé : {up} octets · Reçu : {down} octets · {n} paquet(s)", up=self.bytes_up,
                        down=self.bytes_down, n=self.packets))
        lines.append(tr("Hôtes contactés : {n}", n=len(self.endpoints)))
        for ep in sorted(self.endpoints.values(), key=lambda e: e.bytes_up + e.bytes_down, reverse=True):
            names = ", ".join(sorted(n for n in ep.names if n))
            lines.append(f"  - {ep.proto} {ep.ip}:{ep.port if ep.port is not None else ''}  ↑{ep.bytes_up}  ↓{ep.bytes_down}"
                         + (f"  ({names})" if names else ""))
        lines.append("")
        lines += [time.strftime("%H:%M:%S", time.localtime(t)) + "  " + text for t, text in self.events]
        return lines


def launch(path: str | os.PathLike, elevated_ui: bool) -> int | None:
    """Lance le fichier ; renvoie le PID quand Windows le donne.

    Interface administrateur : le programme est lancé via l'Explorateur, donc SANS les droits administrateur
    (il ne doit pas hériter de ceux de la suite) ; il est alors retrouvé par le chemin de son exécutable."""
    path = str(path)
    if elevated_ui and os.name == "nt":
        import subprocess
        subprocess.Popen(["explorer.exe", path])
        return None
    if path.lower().endswith((".exe", ".com")):
        import subprocess
        return subprocess.Popen([path], cwd=str(Path(path).parent)).pid
    if os.name != "nt":
        return None
    import ctypes
    from ctypes import wintypes

    class SHELLEXECUTEINFOW(ctypes.Structure):
        _fields_ = [("cbSize", wintypes.DWORD), ("fMask", ctypes.c_ulong), ("hwnd", wintypes.HWND),
                    ("lpVerb", wintypes.LPCWSTR), ("lpFile", wintypes.LPCWSTR), ("lpParameters", wintypes.LPCWSTR),
                    ("lpDirectory", wintypes.LPCWSTR), ("nShow", ctypes.c_int), ("hInstApp", wintypes.HINSTANCE),
                    ("lpIDList", ctypes.c_void_p), ("lpClass", wintypes.LPCWSTR), ("hkeyClass", wintypes.HKEY),
                    ("dwHotKey", wintypes.DWORD), ("hIconOrMonitor", wintypes.HANDLE), ("hProcess", wintypes.HANDLE)]
    info = SHELLEXECUTEINFOW()
    info.cbSize = ctypes.sizeof(info)
    info.fMask = 0x40  # SEE_MASK_NOCLOSEPROCESS
    info.lpVerb, info.lpFile, info.lpDirectory, info.nShow = "open", path, str(Path(path).parent), 1
    if not ctypes.windll.shell32.ShellExecuteExW(ctypes.byref(info)):
        raise OSError(ctypes.FormatError())
    if not info.hProcess:
        return None  # document ouvert dans une instance déjà lancée : suivi par le chemin du programme
    k32 = ctypes.windll.kernel32
    k32.GetProcessId.restype = wintypes.DWORD
    pid = k32.GetProcessId(wintypes.HANDLE(info.hProcess))
    k32.CloseHandle(wintypes.HANDLE(info.hProcess))
    return pid or None
