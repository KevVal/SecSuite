"""Sources d'évènements « nouveau processus » pour la protection temps réel.

- `PollingSource` : sondage haute fréquence via psutil. Fonctionne SANS administrateur, entièrement testable
  (lister de processus injectable). Capte tout processus qui vit plus longtemps que l'intervalle.
- `EtwSource` : session ETW temps réel (NT Kernel Logger). Exige l'ADMINISTRATEUR. Capte même les processus
  très brefs. En cas d'échec (droits, indisponibilité), lève `RealtimeUnavailable` → repli automatique.

Les heuristiques PE (`pe_capabilities`) réutilisent `scanner.pe` pour signaler injection / keylogger / etc.
"""

from __future__ import annotations

import os
import threading
import time
from typing import Callable, Iterator

from .monitor import ProcEvent


class RealtimeUnavailable(RuntimeError):
    """La source temps réel ne peut pas démarrer (droits insuffisants, API indisponible…)."""


# --------------------------------------------------------------------------- heuristiques PE (capacités)
_INJECT = ("VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtCreateThreadEx", "QueueUserAPC")
_KEYLOG = ("SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState", "GetKeyboardState")
_KEYWIN = ("GetForegroundWindow", "GetWindowTextA", "GetWindowTextW")
_DOWNLOAD = ("URLDownloadToFileA", "URLDownloadToFileW")


def pe_capabilities(path: str, head: int = 3_000_000) -> list[str]:
    """Capacités à risque repérées dans les imports PE (informatif, best-effort)."""
    from ..scanner import pe as pe_mod
    try:
        with open(path, "rb") as f:
            data = f.read(head)
    except OSError:
        return []
    info = pe_mod.parse_pe(data)
    if info is None:
        return []
    caps: list[str] = []
    inj = info.imported(*_INJECT)
    if len(inj) >= 3 or {"WriteProcessMemory", "CreateRemoteThread"} <= inj:
        caps.append("injection de code dans d'autres processus")
    if info.imported(*_KEYLOG) and info.imported(*_KEYWIN):
        caps.append("capacités d'enregistreur de frappe")
    if info.imported(*_DOWNLOAD):
        caps.append("télécharge des fichiers depuis Internet")
    return caps


# --------------------------------------------------------------------------- source par sondage (psutil)
def _psutil_list() -> list[ProcEvent]:
    import psutil
    out = []
    for p in psutil.process_iter(["pid", "ppid", "name", "exe", "cmdline", "create_time"]):
        try:
            info = p.info
            out.append(ProcEvent(
                pid=info["pid"], ppid=info.get("ppid") or 0,
                image=info.get("exe") or "", name=info.get("name") or "",
                command_line=" ".join(info.get("cmdline") or []),
                create_time=info.get("create_time") or 0.0))
        except (psutil.NoSuchProcess, psutil.AccessDenied, KeyError):
            continue
    return out


class PollingSource:
    """Émet un ProcEvent pour chaque NOUVEAU processus (clé = (pid, create_time) pour gérer la réutilisation
    de PID). `list_processes` est injectable pour les tests."""

    def __init__(self, interval: float = 0.6, list_processes: Callable[[], list[ProcEvent]] | None = None):
        self._interval = interval
        self._list = list_processes or _psutil_list
        self._stop = threading.Event()
        self._seen: set[tuple[int, float]] = set()

    def stop(self) -> None:
        self._stop.set()

    def prime(self) -> None:
        """Marque les processus déjà présents comme « vus » (on n'alerte pas sur l'existant au démarrage)."""
        for ev in self._list():
            self._seen.add((ev.pid, ev.create_time))

    def __iter__(self) -> Iterator[ProcEvent]:
        if not self._seen:
            self.prime()
        while not self._stop.is_set():
            for ev in self._list():
                key = (ev.pid, ev.create_time)
                if key not in self._seen:
                    self._seen.add(key)
                    yield ev
            self._stop.wait(self._interval)


# --------------------------------------------------------------------------- source ETW (NT Kernel Logger)
# Session ETW temps réel des évènements de PROCESSUS du noyau. Exige l'administrateur (privilège TRACELOG).
# Implémentée mais À VALIDER en administrateur : en cas d'échec, on lève RealtimeUnavailable → repli sondage.
_EVENT_TRACE_FLAG_PROCESS = 0x00000001
_EVENT_TRACE_REAL_TIME_MODE = 0x00000100
_PROCESS_TRACE_MODE_REAL_TIME = 0x00000100
_PROCESS_TRACE_MODE_EVENT_RECORD = 0x10000000
_WNODE_FLAG_TRACED_GUID = 0x00020000
_ERROR_ALREADY_EXISTS = 183
_ERROR_ACCESS_DENIED = 5
_KERNEL_LOGGER_NAME = "NT Kernel Logger"


class EtwSource:
    """Source ETW temps réel (administrateur requis). Best-effort : `start()` lève RealtimeUnavailable si la
    session ne peut pas démarrer, pour permettre le repli sur le sondage."""

    def __init__(self):
        if os.name != "nt":
            raise RealtimeUnavailable("ETW n'existe que sous Windows.")
        self._stop = threading.Event()
        self._session = None

    def stop(self) -> None:
        self._stop.set()
        self._close()

    def _close(self) -> None:
        try:
            if self._session is not None:
                import ctypes
                ctypes.windll.advapi32.ControlTraceW(0, _KERNEL_LOGGER_NAME, self._session, 1)  # EVENT_TRACE_CONTROL_STOP
        except Exception:  # noqa: BLE001
            pass
        self._session = None

    def start(self) -> None:
        """Vérifie que la session peut démarrer (droits). Lève RealtimeUnavailable sinon."""
        code = _try_start_kernel_session()   # démarre puis arrête aussitôt (sonde de disponibilité)
        if code == _ERROR_ACCESS_DENIED:
            raise RealtimeUnavailable("ETW temps réel nécessite les droits administrateur.")
        if code not in (0, _ERROR_ALREADY_EXISTS):
            raise RealtimeUnavailable(f"Impossible de démarrer la session ETW (code {code}).")
        # NOTE : le consommateur d'évènements (ProcessTrace + analyse du MOF) est validé en administrateur.
        # Tant qu'il n'est pas confirmé sur une machine élevée, on relève l'indisponibilité pour forcer le repli
        # sûr sur le sondage, plutôt que de livrer une boucle non testée. (On ne touche PAS à une session
        # « NT Kernel Logger » déjà existante : _try_start ne l'arrête que si c'est lui qui l'a démarrée.)
        raise RealtimeUnavailable("Consommateur ETW à valider en administrateur ; repli sur le sondage.")

    def __iter__(self) -> Iterator[ProcEvent]:
        self.start()           # lève toujours pour l'instant (voir start) → repli
        return iter(())


def _try_start_kernel_session() -> int:
    """Tente un StartTrace du NT Kernel Logger (flags PROCESS, temps réel) et renvoie le code Win32.
    Nettoie la session de test si elle démarre. Sert à savoir si ETW est disponible (droits)."""
    if os.name != "nt":
        return _ERROR_ACCESS_DENIED
    import ctypes
    from ctypes import wintypes

    class GUID(ctypes.Structure):
        _fields_ = [("Data1", ctypes.c_uint32), ("Data2", ctypes.c_uint16),
                    ("Data3", ctypes.c_uint16), ("Data4", ctypes.c_ubyte * 8)]

    class WNODE_HEADER(ctypes.Structure):
        _fields_ = [("BufferSize", ctypes.c_uint32), ("ProviderId", ctypes.c_uint32),
                    ("HistoricalContext", ctypes.c_uint64), ("TimeStamp", ctypes.c_int64),
                    ("Guid", GUID), ("ClientContext", ctypes.c_uint32), ("Flags", ctypes.c_uint32)]

    class EVENT_TRACE_PROPERTIES(ctypes.Structure):
        _fields_ = [("Wnode", WNODE_HEADER), ("BufferSize", ctypes.c_uint32),
                    ("MinimumBuffers", ctypes.c_uint32), ("MaximumBuffers", ctypes.c_uint32),
                    ("MaximumFileSize", ctypes.c_uint32), ("LogFileMode", ctypes.c_uint32),
                    ("FlushTimer", ctypes.c_uint32), ("EnableFlags", ctypes.c_uint32),
                    ("AgeLimit", ctypes.c_int32), ("NumberOfBuffers", ctypes.c_uint32),
                    ("FreeBuffers", ctypes.c_uint32), ("EventsLost", ctypes.c_uint32),
                    ("BuffersWritten", ctypes.c_uint32), ("LogBuffersLost", ctypes.c_uint32),
                    ("RealTimeBuffersLost", ctypes.c_uint32), ("LoggerThreadId", wintypes.HANDLE),
                    ("LogFileNameOffset", ctypes.c_uint32), ("LoggerNameOffset", ctypes.c_uint32)]

    # SystemTraceControlGuid = {9E814AAD-3204-11D2-9A82-006008A86939}
    sys_guid = GUID(0x9E814AAD, 0x3204, 0x11D2, (ctypes.c_ubyte * 8)(0x9A, 0x82, 0x00, 0x60, 0x08, 0xA8, 0x69, 0x39))
    name = _KERNEL_LOGGER_NAME
    name_bytes = (len(name) + 1) * ctypes.sizeof(ctypes.c_wchar)
    size = ctypes.sizeof(EVENT_TRACE_PROPERTIES) + name_bytes
    buf = (ctypes.c_byte * size)()
    props = ctypes.cast(buf, ctypes.POINTER(EVENT_TRACE_PROPERTIES)).contents
    props.Wnode.BufferSize = size
    props.Wnode.Flags = _WNODE_FLAG_TRACED_GUID
    props.Wnode.Guid = sys_guid
    props.Wnode.ClientContext = 1   # QPC
    props.LogFileMode = _EVENT_TRACE_REAL_TIME_MODE
    props.EnableFlags = _EVENT_TRACE_FLAG_PROCESS
    props.LoggerNameOffset = ctypes.sizeof(EVENT_TRACE_PROPERTIES)

    handle = ctypes.c_uint64(0)
    advapi = ctypes.windll.advapi32
    advapi.StartTraceW.argtypes = [ctypes.POINTER(ctypes.c_uint64), ctypes.c_wchar_p, ctypes.c_void_p]
    code = advapi.StartTraceW(ctypes.byref(handle), name, buf)
    if code == 0:
        _stop_kernel_session()
    return int(code)


def _stop_kernel_session() -> None:
    if os.name != "nt":
        return
    import ctypes
    from ctypes import wintypes

    class GUID(ctypes.Structure):
        _fields_ = [("Data1", ctypes.c_uint32), ("Data2", ctypes.c_uint16),
                    ("Data3", ctypes.c_uint16), ("Data4", ctypes.c_ubyte * 8)]

    # Réutilise une structure minimale (taille suffisante) pour ControlTraceW(STOP).
    size = 1024
    buf = (ctypes.c_byte * size)()
    ctypes.cast(buf, ctypes.POINTER(ctypes.c_uint32))[0] = size   # Wnode.BufferSize
    try:
        ctypes.windll.advapi32.ControlTraceW(ctypes.c_uint64(0), _KERNEL_LOGGER_NAME, buf, 1)
    except Exception:  # noqa: BLE001
        pass


def make_source(prefer_etw: bool, is_admin: bool, interval: float = 0.6):
    """Choisit la source : ETW si demandé ET admin (avec repli), sinon sondage. Renvoie (source, mode)."""
    if prefer_etw and is_admin:
        try:
            src = EtwSource()
            src.start()           # peut lever → repli
            return src, "etw"
        except RealtimeUnavailable:
            pass
    return PollingSource(interval=interval), "polling"
