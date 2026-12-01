"""Actions sur les processus, inspirées de System Informer (ex-Process Hacker 2).

Terminer (arbre), suspendre / reprendre, redémarrer, priorité CPU et E/S, affinité, mode efficacité
(EcoQoS), réduction de la mémoire de travail, vidage mémoire (.dmp), fenêtres (premier plan, réduire,
fermer), fermeture des connexions TCP, services hébergés, propriétés détaillées.

Sans Tk : l'interface (ui/process_menu.py) appelle ces fonctions dans un thread de fond.
Sécurité : chaque action vérifie l'heure de création du processus (un PID peut être réutilisé) et
refuse de terminer / suspendre les processus dont l'arrêt provoque un écran bleu immédiat.
Accès refusé → ProcessAccessDenied : l'interface propose alors de réessayer via l'invite UAC.
"""

from __future__ import annotations

import os
import subprocess
import time
from dataclasses import dataclass, field
from urllib.parse import quote_plus

import psutil

from ..i18n import tr

IS_WINDOWS = os.name == "nt"

# Arrêt ou suspension = écran bleu (CRITICAL_PROCESS_DIED) : refusé, comme le fait Windows lui-même
CRITICAL = {"system", "smss.exe", "csrss.exe", "wininit.exe", "services.exe", "lsass.exe", "winlogon.exe",
            "memory compression", "registry", "secure system", "lsaiso.exe"}

PRIORITIES = ["realtime", "high", "above_normal", "normal", "below_normal", "idle"]
PRIORITY_LABELS = {"realtime": "Temps réel", "high": "Haute", "above_normal": "Supérieure à la normale",
                   "normal": "Normale", "below_normal": "Inférieure à la normale", "idle": "Basse (inactive)"}
IO_PRIORITIES = ["high", "normal", "low", "very_low"]
IO_LABELS = {"high": "Haute", "normal": "Normale", "low": "Basse", "very_low": "Très basse"}


class ProcessAccessDenied(PermissionError):
    """Droits insuffisants : l'action peut être relancée en administrateur."""


class ProcessGone(LookupError):
    pass


class ProtectedProcess(ValueError):
    pass


def _psutil_priority(key: str) -> int:
    if IS_WINDOWS:
        return {"realtime": psutil.REALTIME_PRIORITY_CLASS, "high": psutil.HIGH_PRIORITY_CLASS,
                "above_normal": psutil.ABOVE_NORMAL_PRIORITY_CLASS, "normal": psutil.NORMAL_PRIORITY_CLASS,
                "below_normal": psutil.BELOW_NORMAL_PRIORITY_CLASS, "idle": psutil.IDLE_PRIORITY_CLASS}[key]
    return {"realtime": -20, "high": -10, "above_normal": -5, "normal": 0, "below_normal": 5, "idle": 19}[key]


def _psutil_io(key: str) -> int:
    return {"high": psutil.IOPRIO_HIGH, "normal": psutil.IOPRIO_NORMAL, "low": psutil.IOPRIO_LOW,
            "very_low": psutil.IOPRIO_VERYLOW}[key]


def is_critical(name: str, pid: int | None = None) -> bool:
    return pid in (0, 4) or (name or "").lower() in CRITICAL


def get_process(pid: int, create_time: float | None = None) -> psutil.Process:
    """Le processus, à condition qu'il s'agisse bien du MÊME (heure de création identique)."""
    try:
        p = psutil.Process(pid)
        if create_time is not None and abs(p.create_time() - create_time) > 0.01:
            raise ProcessGone(tr("Le processus {pid} n'existe plus (PID réutilisé).", pid=pid))
        return p
    except psutil.NoSuchProcess:
        raise ProcessGone(tr("Le processus {pid} n'existe plus.", pid=pid))
    except psutil.AccessDenied:
        raise ProcessAccessDenied(tr("Accès refusé au processus {pid}.", pid=pid))


def _guard(fn):
    """psutil.AccessDenied / NoSuchProcess → exceptions de ce module."""
    def wrapper(*a, **kw):
        try:
            return fn(*a, **kw)
        except psutil.AccessDenied:
            raise ProcessAccessDenied(tr("Accès refusé : droits administrateur requis pour ce processus."))
        except psutil.NoSuchProcess:
            raise ProcessGone(tr("Le processus n'existe plus."))
        except PermissionError as exc:
            if isinstance(exc, ProcessAccessDenied):
                raise
            raise ProcessAccessDenied(str(exc))
    wrapper.__name__ = fn.__name__
    wrapper.__doc__ = fn.__doc__
    return wrapper


def _refuse_critical(p: psutil.Process, action: str) -> None:
    try:
        name = p.name()
    except psutil.Error:
        name = ""
    if is_critical(name, p.pid):
        raise ProtectedProcess(tr("« {name} » est un processus critique de Windows : {action} provoquerait un "
                                  "écran bleu. Action refusée.", name=name or p.pid, action=action))


# ------------------------------------------------------------------------------------ cycle de vie
@_guard
def terminate(pid: int, create_time: float | None = None) -> None:
    p = get_process(pid, create_time)
    _refuse_critical(p, tr("l'arrêt"))
    p.kill()  # TerminateProcess, comme System Informer


def descendants_first(pid: int, children: dict[int, list[int]]) -> list[int]:
    """Ordre d'arrêt d'un arbre : les enfants d'abord, la racine en dernier (pur, testé)."""
    out, seen = [], set()

    def visit(p):
        if p in seen:
            return
        seen.add(p)
        for c in children.get(p, []):
            visit(c)
        out.append(p)
    visit(pid)
    return out


@_guard
def terminate_tree(pid: int, create_time: float | None = None) -> int:
    root = get_process(pid, create_time)
    _refuse_critical(root, tr("l'arrêt"))
    kids = root.children(recursive=True)
    for k in kids:
        try:
            _refuse_critical(k, tr("l'arrêt"))
        except ProtectedProcess:
            kids = [x for x in kids if x.pid != k.pid]
    tree: dict[int, list[int]] = {}
    for k in kids:
        try:
            tree.setdefault(k.ppid(), []).append(k.pid)
        except psutil.Error:
            pass
    by_pid = {k.pid: k for k in kids}
    by_pid[root.pid] = root
    n = 0
    for p in descendants_first(root.pid, tree):
        try:
            by_pid[p].kill()
            n += 1
        except psutil.NoSuchProcess:
            pass
    return n


@_guard
def suspend(pid: int, create_time: float | None = None) -> None:
    p = get_process(pid, create_time)
    _refuse_critical(p, tr("la suspension"))
    p.suspend()


@_guard
def resume(pid: int, create_time: float | None = None) -> None:
    get_process(pid, create_time).resume()


@_guard
def restart(pid: int, create_time: float | None = None) -> int:
    """Termine puis relance avec la même ligne de commande et le même dossier ; renvoie le nouveau PID."""
    p = get_process(pid, create_time)
    _refuse_critical(p, tr("le redémarrage"))
    cmd, cwd = p.cmdline(), None
    try:
        cwd = p.cwd()
    except psutil.Error:
        pass
    if not cmd:
        raise ProcessAccessDenied(tr("Ligne de commande illisible : impossible de redémarrer ce processus."))
    p.kill()
    p.wait(timeout=10)
    return subprocess.Popen(cmd, cwd=cwd or None, close_fds=True).pid


# ------------------------------------------------------------------------------------ priorités
@_guard
def get_priority(pid: int) -> str | None:
    value = psutil.Process(pid).nice()
    for key in PRIORITIES:
        if _psutil_priority(key) == value:
            return key
    return None


@_guard
def set_priority(pid: int, key: str, create_time: float | None = None) -> None:
    if key not in PRIORITIES:
        raise ValueError(key)
    get_process(pid, create_time).nice(_psutil_priority(key))


@_guard
def get_io_priority(pid: int) -> str | None:
    value = psutil.Process(pid).ionice()
    return next((k for k in IO_PRIORITIES if _psutil_io(k) == value), None)


@_guard
def set_io_priority(pid: int, key: str, create_time: float | None = None) -> None:
    if key not in IO_PRIORITIES:
        raise ValueError(key)
    get_process(pid, create_time).ionice(_psutil_io(key))


@_guard
def get_affinity(pid: int) -> list[int]:
    return psutil.Process(pid).cpu_affinity()


@_guard
def set_affinity(pid: int, cpus: list[int], create_time: float | None = None) -> None:
    if not cpus:
        raise ValueError(tr("Choisissez au moins un processeur logique."))
    get_process(pid, create_time).cpu_affinity(sorted(set(cpus)))


# ------------------------------------------------------------------------------------ Win32
if IS_WINDOWS:
    import ctypes
    from ctypes import wintypes

    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _psapi = ctypes.WinDLL("psapi", use_last_error=True)
    _user32 = ctypes.WinDLL("user32", use_last_error=True)
    _k32.OpenProcess.restype = wintypes.HANDLE
    _k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]

    PROCESS_SET_INFORMATION, PROCESS_QUERY_INFORMATION = 0x0200, 0x0400
    PROCESS_SET_QUOTA, PROCESS_VM_READ, PROCESS_DUP_HANDLE = 0x0100, 0x0010, 0x0040

    def _open(pid: int, access: int):
        h = _k32.OpenProcess(access, False, pid)
        if not h:
            err = ctypes.get_last_error()
            if err == 5:
                raise ProcessAccessDenied(tr("Accès refusé : droits administrateur requis pour ce processus."))
            raise ProcessGone(tr("Le processus {pid} n'existe plus.", pid=pid))
        return h


def set_efficiency_mode(pid: int, on: bool, create_time: float | None = None) -> None:
    """Mode efficacité (EcoQoS) de Windows 11 : limitation d'énergie + priorité basse, comme le Gestionnaire des tâches."""
    if not IS_WINDOWS:
        raise OSError("Windows uniquement")
    get_process(pid, create_time)

    class PROCESS_POWER_THROTTLING_STATE(ctypes.Structure):
        _fields_ = [("Version", wintypes.ULONG), ("ControlMask", wintypes.ULONG), ("StateMask", wintypes.ULONG)]
    state = PROCESS_POWER_THROTTLING_STATE(1, 0x1, 0x1 if on else 0x0)  # EXECUTION_SPEED
    h = _open(pid, PROCESS_SET_INFORMATION)
    try:
        if not _k32.SetProcessInformation(h, 4, ctypes.byref(state), ctypes.sizeof(state)):  # ProcessPowerThrottling
            raise ProcessAccessDenied(ctypes.FormatError(ctypes.get_last_error()))
    finally:
        _k32.CloseHandle(h)
    set_priority(pid, "idle" if on else "normal")


def empty_working_set(pid: int, create_time: float | None = None) -> int:
    """Réduit la mémoire de travail (les pages repartent en mémoire de réserve) ; renvoie les octets libérés."""
    if not IS_WINDOWS:
        raise OSError("Windows uniquement")
    p = get_process(pid, create_time)
    before = _guard(lambda: p.memory_info().rss)()
    h = _open(pid, PROCESS_SET_QUOTA | PROCESS_QUERY_INFORMATION)
    try:
        if not _psapi.EmptyWorkingSet(h):
            raise ProcessAccessDenied(ctypes.FormatError(ctypes.get_last_error()))
    finally:
        _k32.CloseHandle(h)
    try:
        return max(0, before - p.memory_info().rss)
    except psutil.Error:
        return 0


def create_dump(pid: int, path: str, full: bool = True, create_time: float | None = None) -> int:
    """Vidage mémoire (.dmp) lisible par WinDbg / Visual Studio ; renvoie la taille du fichier."""
    if not IS_WINDOWS:
        raise OSError("Windows uniquement")
    import msvcrt
    get_process(pid, create_time)
    dbghelp = ctypes.WinDLL("dbghelp", use_last_error=True)
    dbghelp.MiniDumpWriteDump.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.HANDLE, ctypes.c_int,
                                          ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    h = _open(pid, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_DUP_HANDLE)
    try:
        # MiniDumpWriteDump échoue parfois (ERROR_BAD_LENGTH / ERROR_PARTIAL_COPY) si les threads ou modules
        # du processus changent pendant la copie : on recommence quelques fois avant d'abandonner.
        for attempt in range(4):
            with open(path, "wb") as f:
                ok = dbghelp.MiniDumpWriteDump(h, pid, msvcrt.get_osfhandle(f.fileno()), 0x2 if full else 0x0,
                                               None, None, None)
                err = ctypes.get_last_error()
            if ok:
                break
            os.remove(path)
            if (err & 0xFFFF) not in (0x18, 0x12B) or attempt == 3:  # BAD_LENGTH, PARTIAL_COPY
                raise ProcessAccessDenied(ctypes.FormatError(err & 0xFFFF) if err else tr("Échec du vidage mémoire."))
            time.sleep(0.2)
    finally:
        _k32.CloseHandle(h)
    return os.path.getsize(path)


# ------------------------------------------------------------------------------------ fenêtres
@dataclass
class WindowInfo:
    hwnd: int
    title: str


def windows_of(pid: int) -> list[WindowInfo]:
    if not IS_WINDOWS:
        return []
    out = []
    proto = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    def cb(hwnd, _):
        owner = wintypes.DWORD()
        _user32.GetWindowThreadProcessId(hwnd, ctypes.byref(owner))
        if owner.value == pid and _user32.IsWindowVisible(hwnd):
            n = _user32.GetWindowTextLengthW(hwnd)
            buf = ctypes.create_unicode_buffer(n + 1)
            _user32.GetWindowTextW(hwnd, buf, n + 1)
            if buf.value:
                out.append(WindowInfo(int(hwnd), buf.value))
        return True
    _user32.EnumWindows(proto(cb), 0)
    return out


def window_action(hwnd: int, action: str) -> None:
    if not IS_WINDOWS:
        return
    SW = {"front": 9, "minimize": 6, "maximize": 3, "restore": 9}  # SW_RESTORE / MINIMIZE / MAXIMIZE
    if action == "close":
        _user32.PostMessageW(wintypes.HWND(hwnd), 0x0010, 0, 0)  # WM_CLOSE : le programme peut demander confirmation
        return
    _user32.ShowWindow(wintypes.HWND(hwnd), SW[action])
    if action == "front":
        _user32.SetForegroundWindow(wintypes.HWND(hwnd))


# ------------------------------------------------------------------------------------ réseau
@dataclass
class ConnInfo:
    proto: str
    local: str
    remote: str
    status: str


def connections_of(pid: int) -> list[ConnInfo]:
    out = []
    try:
        conns = psutil.net_connections(kind="inet")
    except psutil.Error:
        return out
    for c in conns:
        if c.pid != pid:
            continue
        proto = ("TCP" if c.type == 1 else "UDP") + ("6" if c.family == getattr(psutil, "AF_INET6", 23) or
                                                     ":" in (c.laddr.ip if c.laddr else "") else "")
        fmt = lambda a: (f"[{a.ip}]:{a.port}" if ":" in a.ip else f"{a.ip}:{a.port}") if a else ""
        out.append(ConnInfo(proto, fmt(c.laddr), fmt(c.raddr), c.status if c.type == 1 else ""))
    return out


def close_tcp_connections(pid: int, create_time: float | None = None) -> tuple[int, int]:
    """Coupe les connexions TCP IPv4 établies du processus (SetTcpEntry → DELETE_TCB, admin requis).
    Renvoie (fermées, ignorées) ; IPv6 n'a pas d'API équivalente sous Windows."""
    if not IS_WINDOWS:
        raise OSError("Windows uniquement")
    import socket
    import struct
    get_process(pid, create_time)

    class MIB_TCPROW(ctypes.Structure):
        _fields_ = [("dwState", wintypes.DWORD), ("dwLocalAddr", wintypes.DWORD), ("dwLocalPort", wintypes.DWORD),
                    ("dwRemoteAddr", wintypes.DWORD), ("dwRemotePort", wintypes.DWORD)]
    iphlp = ctypes.WinDLL("iphlpapi")
    closed = skipped = 0
    for c in psutil.net_connections(kind="tcp"):
        if c.pid != pid or not c.raddr or c.status != psutil.CONN_ESTABLISHED:
            continue
        if ":" in c.laddr.ip:
            skipped += 1
            continue
        addr = lambda ip: struct.unpack("<I", socket.inet_aton(ip))[0]
        port = lambda p: socket.htons(p)
        row = MIB_TCPROW(12, addr(c.laddr.ip), port(c.laddr.port), addr(c.raddr.ip), port(c.raddr.port))
        rc = iphlp.SetTcpEntry(ctypes.byref(row))
        if rc == 0:
            closed += 1
        elif rc in (5, 317):  # ERROR_ACCESS_DENIED / ERROR_MR_MID_NOT_FOUND (non admin)
            raise ProcessAccessDenied(tr("Fermer une connexion exige les droits administrateur."))
        else:
            skipped += 1
    return closed, skipped


# ------------------------------------------------------------------------------------ propriétés
@dataclass
class ProcessDetails:
    pid: int
    name: str
    exe: str = ""
    cmdline: str = ""
    cwd: str = ""
    user: str = ""
    parent: str = ""
    started: float = 0.0
    status: str = ""
    priority: str | None = None
    io_priority: str | None = None
    threads: int = 0
    handles: int = 0
    working_set: int = 0
    private: int = 0
    cpu_user: float = 0.0
    cpu_kernel: float = 0.0
    affinity: list = field(default_factory=list)
    connections: list = field(default_factory=list)
    modules: list = field(default_factory=list)
    services: list = field(default_factory=list)
    windows: list = field(default_factory=list)
    create_time: float | None = None


def _safe(fn, default=None):
    try:
        return fn()
    except (psutil.Error, OSError, ProcessAccessDenied, ProcessGone):
        return default


def services_of(pid: int) -> list[tuple[str, str]]:
    if not IS_WINDOWS:
        return []
    out = []
    try:
        for s in psutil.win_service_iter():
            info = _safe(s.as_dict, {}) or {}
            if info.get("pid") == pid:
                out.append((info.get("name", ""), info.get("display_name", "")))
    except OSError:
        pass
    return out


def details(pid: int, with_modules: bool = True) -> ProcessDetails:
    p = get_process(pid)
    d = ProcessDetails(pid, _safe(p.name, "?"))
    d.create_time = _safe(p.create_time)
    d.started = d.create_time or 0.0
    d.exe = _safe(p.exe, "") or ""
    d.cmdline = subprocess.list2cmdline(_safe(p.cmdline, []) or [])
    d.cwd = _safe(p.cwd, "") or ""
    d.user = _safe(p.username, "") or ""
    ppid = _safe(p.ppid)
    if ppid:
        d.parent = f"{_safe(lambda: psutil.Process(ppid).name(), '?')} ({ppid})"
    d.status = _safe(p.status, "") or ""
    d.priority = _safe(lambda: get_priority(pid))
    d.io_priority = _safe(lambda: get_io_priority(pid)) if IS_WINDOWS else None
    d.threads = _safe(p.num_threads, 0) or 0
    d.handles = (_safe(p.num_handles, 0) or 0) if IS_WINDOWS else 0
    mem = _safe(p.memory_full_info) or _safe(p.memory_info)
    if mem:
        d.working_set = mem.rss
        d.private = getattr(mem, "private", getattr(mem, "uss", 0)) or 0
    t = _safe(p.cpu_times)
    if t:
        d.cpu_user, d.cpu_kernel = t.user, t.system
    d.affinity = _safe(p.cpu_affinity, []) or []
    d.connections = connections_of(pid)
    if with_modules:
        maps = _safe(p.memory_maps, []) or []
        d.modules = sorted({m.path for m in maps if m.path.lower().endswith((".dll", ".exe", ".sys", ".drv"))},
                           key=str.lower)
    d.services = services_of(pid)
    d.windows = windows_of(pid)
    return d


def search_url(name: str) -> str:
    """Recherche du nom du processus (DuckDuckGo : pas de pistage). Seul le NOM est envoyé."""
    return "https://duckduckgo.com/?q=" + quote_plus(f"{name} process")


def fmt_started(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)) if ts else "—"
