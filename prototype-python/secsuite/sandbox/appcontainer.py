"""Exécution restreinte sur CE PC : AppContainer sans aucune capacité + job Windows.

Ce que le conteneur empêche (mécanismes Windows, pas une simulation) :
  - réseau : aucune capacité `internetClient` / `privateNetwork` → aucune connexion, boucle locale comprise ;
  - fichiers : le jeton AppContainer n'a accès qu'aux emplacements ouverts à « ALL APPLICATION PACKAGES »
    (Windows, Program Files) et aux deux dossiers qu'on lui accorde (échantillon en lecture, travail en
    écriture) → pas de Documents, Téléchargements, cookies ou mots de passe du navigateur ;
  - registre : écritures limitées à sa propre ruche ; pas de démarrage automatique dans HKCU ;
  - job : processus enfants bornés (16), mémoire bornée (1 Gio), presse-papiers / bureau / paramètres
    système interdits, TOUT est tué à la fin (`KILL_ON_JOB_CLOSE`).
Ce qu'il n'empêche PAS : une faille du noyau. Les fichiers déjà détectés comme menace sont donc refusés ici
(Windows Sandbox, une vraie machine virtuelle, reste l'option recommandée).

Observation depuis l'hôte : processus du job (nom, ligne de commande), fichiers créés dans les dossiers du
conteneur, code de sortie, dépassement du délai.
"""

from __future__ import annotations

import ctypes
import os
import shutil
import threading
import time
from ctypes import wintypes as wt
from pathlib import Path
from typing import Callable

from ..i18n import tr
from .guest import safe_name
from .report import Report, build_report

SYSTEM32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
MAX_PROCESSES = 16
MEMORY_LIMIT = 1024 * 1024 * 1024
SUPPORTED = {".exe": "exe", ".com": "exe", ".bat": "cmd", ".cmd": "cmd", ".ps1": "ps1", ".vbs": "wsh", ".js": "wsh"}


class UnsupportedFile(ValueError):
    pass


def command_line(sample: Path) -> str:
    kind = SUPPORTED.get(sample.suffix.lower())
    if kind is None:
        raise UnsupportedFile(tr("Type de fichier non pris en charge en exécution restreinte ({ext}) : utilisez "
                                 "Windows Sandbox.", ext=sample.suffix or "—"))
    q = f'"{sample}"'
    return {"exe": q,
            # « call » : lancer le .bat directement fait vérifier à cmd un droit d'exécution refusé au conteneur
            "cmd": f'"{SYSTEM32 / "cmd.exe"}" /d /c call {q}',
            "ps1": f'"{SYSTEM32 / "WindowsPowerShell" / "v1.0" / "powershell.exe"}" -NoProfile -NonInteractive '
                   f'-ExecutionPolicy Bypass -File {q}',
            "wsh": f'"{SYSTEM32 / "cscript.exe"}" //nologo {q}'}[kind]


# ------------------------------------------------------------------------------ API Windows
class SECURITY_CAPABILITIES(ctypes.Structure):
    _fields_ = [("AppContainerSid", ctypes.c_void_p), ("Capabilities", ctypes.c_void_p),
                ("CapabilityCount", wt.DWORD), ("Reserved", wt.DWORD)]


class STARTUPINFOW(ctypes.Structure):
    _fields_ = [("cb", wt.DWORD), ("lpReserved", wt.LPWSTR), ("lpDesktop", wt.LPWSTR), ("lpTitle", wt.LPWSTR),
                ("dwX", wt.DWORD), ("dwY", wt.DWORD), ("dwXSize", wt.DWORD), ("dwYSize", wt.DWORD),
                ("dwXCountChars", wt.DWORD), ("dwYCountChars", wt.DWORD), ("dwFillAttribute", wt.DWORD),
                ("dwFlags", wt.DWORD), ("wShowWindow", wt.WORD), ("cbReserved2", wt.WORD),
                ("lpReserved2", ctypes.c_void_p), ("hStdInput", wt.HANDLE), ("hStdOutput", wt.HANDLE),
                ("hStdError", wt.HANDLE)]


class STARTUPINFOEXW(ctypes.Structure):
    _fields_ = [("StartupInfo", STARTUPINFOW), ("lpAttributeList", ctypes.c_void_p)]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [("hProcess", wt.HANDLE), ("hThread", wt.HANDLE), ("dwProcessId", wt.DWORD), ("dwThreadId", wt.DWORD)]


class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", wt.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wt.DWORD),
                ("Affinity", ctypes.c_size_t), ("PriorityClass", wt.DWORD), ("SchedulingClass", wt.DWORD)]


class IO_COUNTERS(ctypes.Structure):
    _fields_ = [(n, ctypes.c_uint64) for n in ("ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                                               "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]


class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION), ("IoInfo", IO_COUNTERS),
                ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]


class JOBOBJECT_BASIC_ACCOUNTING_INFORMATION(ctypes.Structure):
    _fields_ = [("TotalUserTime", ctypes.c_int64), ("TotalKernelTime", ctypes.c_int64),
                ("ThisPeriodTotalUserTime", ctypes.c_int64), ("ThisPeriodTotalKernelTime", ctypes.c_int64),
                ("TotalPageFaultCount", wt.DWORD), ("TotalProcesses", wt.DWORD), ("ActiveProcesses", wt.DWORD),
                ("TotalTerminatedProcesses", wt.DWORD)]


PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES = 0x00020009
EXTENDED_STARTUPINFO_PRESENT, CREATE_SUSPENDED, CREATE_NEW_CONSOLE = 0x00080000, 0x4, 0x10
JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x8, 0x100
JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x400, 0x2000
UI_RESTRICTIONS = 0x1 | 0x2 | 0x4 | 0x8 | 0x10 | 0x20 | 0x40 | 0x80   # handles, presse-papiers, paramètres, bureau…
ALREADY_EXISTS = ctypes.c_long(0x800700B7).value


def _api():
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    ue = ctypes.WinDLL("userenv")
    ole = ctypes.WinDLL("ole32")
    HR = ctypes.c_long
    ue.CreateAppContainerProfile.argtypes = [wt.LPCWSTR, wt.LPCWSTR, wt.LPCWSTR, ctypes.c_void_p, wt.DWORD,
                                             ctypes.POINTER(ctypes.c_void_p)]
    ue.CreateAppContainerProfile.restype = HR
    ue.DeriveAppContainerSidFromAppContainerName.argtypes = [wt.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
    ue.DeriveAppContainerSidFromAppContainerName.restype = HR
    ue.DeleteAppContainerProfile.argtypes = [wt.LPCWSTR]
    ue.DeleteAppContainerProfile.restype = HR
    ue.GetAppContainerFolderPath.argtypes = [wt.LPCWSTR, ctypes.POINTER(wt.LPWSTR)]
    ue.GetAppContainerFolderPath.restype = HR
    adv.FreeSid.argtypes = [ctypes.c_void_p]
    adv.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wt.LPWSTR)]
    k32.LocalFree.argtypes = [ctypes.c_void_p]
    ole.CoTaskMemFree.argtypes = [ctypes.c_void_p]
    k32.InitializeProcThreadAttributeList.argtypes = [ctypes.c_void_p, wt.DWORD, wt.DWORD, ctypes.POINTER(ctypes.c_size_t)]
    k32.UpdateProcThreadAttribute.argtypes = [ctypes.c_void_p, wt.DWORD, ctypes.c_size_t, ctypes.c_void_p,
                                              ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p]
    k32.DeleteProcThreadAttributeList.argtypes = [ctypes.c_void_p]
    k32.CreateProcessW.argtypes = [wt.LPCWSTR, wt.LPWSTR, ctypes.c_void_p, ctypes.c_void_p, wt.BOOL, wt.DWORD,
                                   ctypes.c_void_p, wt.LPCWSTR, ctypes.POINTER(STARTUPINFOEXW),
                                   ctypes.POINTER(PROCESS_INFORMATION)]
    k32.CreateJobObjectW.restype = wt.HANDLE
    k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wt.LPCWSTR]
    k32.SetInformationJobObject.argtypes = [wt.HANDLE, ctypes.c_int, ctypes.c_void_p, wt.DWORD]
    k32.QueryInformationJobObject.argtypes = [wt.HANDLE, ctypes.c_int, ctypes.c_void_p, wt.DWORD,
                                              ctypes.POINTER(wt.DWORD)]
    k32.AssignProcessToJobObject.argtypes = [wt.HANDLE, wt.HANDLE]
    k32.TerminateJobObject.argtypes = [wt.HANDLE, wt.UINT]
    k32.ResumeThread.argtypes = [wt.HANDLE]
    k32.TerminateProcess.argtypes = [wt.HANDLE, wt.UINT]
    k32.CreateIoCompletionPort.restype = wt.HANDLE
    k32.CreateIoCompletionPort.argtypes = [wt.HANDLE, wt.HANDLE, ctypes.c_size_t, wt.DWORD]
    k32.GetQueuedCompletionStatus.argtypes = [wt.HANDLE, ctypes.POINTER(wt.DWORD), ctypes.POINTER(ctypes.c_size_t),
                                              ctypes.POINTER(ctypes.c_void_p), wt.DWORD]
    k32.GetExitCodeProcess.argtypes = [wt.HANDLE, ctypes.POINTER(wt.DWORD)]
    k32.CloseHandle.argtypes = [wt.HANDLE]
    return k32, adv, ue, ole


def _check(ok, what: str) -> None:
    if not ok:
        raise OSError(ctypes.get_last_error(), f"{what} : {ctypes.FormatError(ctypes.get_last_error())}")


class Container:
    """Profil AppContainer jetable (créé à l'entrée, supprimé avec son dossier à la sortie)."""

    def __init__(self, name: str):
        self.name = name
        self.k32, self.adv, self.ue, self.ole = _api()
        self.sid = ctypes.c_void_p()

    def __enter__(self) -> "Container":
        hr = self.ue.CreateAppContainerProfile(self.name, self.name, "Security Suite AIO - exécution restreinte",
                                               None, 0, ctypes.byref(self.sid))
        if hr == ALREADY_EXISTS:
            hr = self.ue.DeriveAppContainerSidFromAppContainerName(self.name, ctypes.byref(self.sid))
        if hr != 0:
            raise OSError(f"CreateAppContainerProfile : 0x{hr & 0xFFFFFFFF:08X}")
        return self

    def __exit__(self, *exc) -> None:
        if self.sid:
            self.adv.FreeSid(self.sid)
            self.sid = ctypes.c_void_p()
        self.ue.DeleteAppContainerProfile(self.name)

    @property
    def sid_string(self) -> str:
        out = wt.LPWSTR()
        _check(self.adv.ConvertSidToStringSidW(self.sid, ctypes.byref(out)), "ConvertSidToStringSidW")
        s = out.value
        self.k32.LocalFree(out)
        return s

    def folder(self) -> Path | None:
        out = wt.LPWSTR()
        if self.ue.GetAppContainerFolderPath(self.sid_string, ctypes.byref(out)) != 0:
            return None
        p = Path(out.value)
        self.ole.CoTaskMemFree(out)
        return p

    def spawn(self, cmdline: str, cwd: Path, job) -> PROCESS_INFORMATION:
        k32 = self.k32
        caps = SECURITY_CAPABILITIES(self.sid, None, 0, 0)        # AUCUNE capacité
        size = ctypes.c_size_t()
        k32.InitializeProcThreadAttributeList(None, 1, 0, ctypes.byref(size))
        attrs = ctypes.create_string_buffer(size.value)
        _check(k32.InitializeProcThreadAttributeList(attrs, 1, 0, ctypes.byref(size)), "InitializeProcThreadAttributeList")
        try:
            _check(k32.UpdateProcThreadAttribute(attrs, 0, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                                                 ctypes.byref(caps), ctypes.sizeof(caps), None, None),
                   "UpdateProcThreadAttribute")
            si = STARTUPINFOEXW()
            si.StartupInfo.cb = ctypes.sizeof(STARTUPINFOEXW)
            si.lpAttributeList = ctypes.cast(attrs, ctypes.c_void_p)
            pi = PROCESS_INFORMATION()
            buf = ctypes.create_unicode_buffer(cmdline)
            _check(k32.CreateProcessW(None, buf, None, None, False,
                                      EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_NEW_CONSOLE,
                                      None, str(cwd), ctypes.byref(si), ctypes.byref(pi)), "CreateProcessW")
        finally:
            k32.DeleteProcThreadAttributeList(attrs)
        # Dans le job AVANT de démarrer : aucun enfant ne peut lui échapper
        if not k32.AssignProcessToJobObject(job, pi.hProcess):
            err = ctypes.get_last_error()
            k32.TerminateProcess(pi.hProcess, 1)
            k32.CloseHandle(pi.hThread)
            k32.CloseHandle(pi.hProcess)
            raise OSError(err, "AssignProcessToJobObject")
        k32.ResumeThread(pi.hThread)
        return pi


class JOBOBJECT_ASSOCIATE_COMPLETION_PORT(ctypes.Structure):
    _fields_ = [("CompletionKey", ctypes.c_void_p), ("CompletionPort", wt.HANDLE)]


# Messages du port de complétion d'un job : chaque création de processus est signalée, même très brève
# (un relevé périodique de la liste manquerait une commande lancée et terminée entre deux passages).
MSG_ACTIVE_PROCESS_LIMIT, MSG_ACTIVE_PROCESS_ZERO, MSG_NEW_PROCESS, MSG_PROCESS_MEMORY_LIMIT = 3, 4, 6, 9


def create_job(k32):
    """(job, port) : job limité + port de complétion associé AVANT le premier processus."""
    job = k32.CreateJobObjectW(None, None)
    _check(job, "CreateJobObjectW")
    port = k32.CreateIoCompletionPort(wt.HANDLE(-1), None, 0, 1)
    if not port:
        k32.CloseHandle(job)
        _check(False, "CreateIoCompletionPort")
    assoc = JOBOBJECT_ASSOCIATE_COMPLETION_PORT(None, port)
    _check(k32.SetInformationJobObject(job, 7, ctypes.byref(assoc), ctypes.sizeof(assoc)), "completion port")
    info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
    info.BasicLimitInformation.LimitFlags = (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS |
                                             JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION)
    info.BasicLimitInformation.ActiveProcessLimit = MAX_PROCESSES
    info.ProcessMemoryLimit = MEMORY_LIMIT
    _check(k32.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info)), "SetInformationJobObject")
    ui = wt.DWORD(UI_RESTRICTIONS)
    _check(k32.SetInformationJobObject(job, 4, ctypes.byref(ui), ctypes.sizeof(ui)), "UI restrictions")
    return job, port


def next_message(k32, port, timeout_ms: int) -> tuple[int, int] | None:
    """(message, PID) du job, ou None si rien pendant `timeout_ms`."""
    msg, key, ov = wt.DWORD(), ctypes.c_size_t(), ctypes.c_void_p()
    if not k32.GetQueuedCompletionStatus(port, ctypes.byref(msg), ctypes.byref(key), ctypes.byref(ov), timeout_ms):
        return None
    return msg.value, int(ov.value or 0)


def job_active(k32, job) -> int:
    acc = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION()
    if not k32.QueryInformationJobObject(job, 1, ctypes.byref(acc), ctypes.sizeof(acc), None):
        return 0
    return acc.ActiveProcesses


def snapshot(folders: list[Path | None]) -> dict[str, tuple[int, int]]:
    out = {}
    for root in folders:
        if not root or not root.is_dir():
            continue
        for dirpath, _, names in os.walk(root):
            for n in names:
                p = os.path.join(dirpath, n)
                try:
                    st = os.stat(p)
                    out[p] = (st.st_size, st.st_mtime_ns)
                except OSError:
                    pass
    return out


def run(file: str | os.PathLike, seconds: int = 60, on_event: Callable[[dict], None] | None = None,
        stop: threading.Event | None = None) -> Report:
    """Exécute le fichier dans un AppContainer jetable pendant au plus `seconds` ; renvoie le rapport."""
    if os.name != "nt":
        raise OSError("Windows uniquement")
    src = Path(file)
    command_line(Path(safe_name(src.name)))          # type refusé AVANT de créer quoi que ce soit
    started = time.time()
    t0 = time.monotonic()
    deadline = t0 + max(5, min(int(seconds), 600))
    events: list[dict] = []

    def emit(ev: dict) -> None:
        ev = {"t": round(time.monotonic() - t0, 1), **ev}
        events.append(ev)
        if on_event:
            on_event(ev)

    name = f"SecuritySuiteAIO.Sandbox.{os.getpid()}.{int(started * 1000)}"
    # Échantillon et dossier de travail DANS le dossier propre du conteneur (…\Packages\<nom>\AC) : c'est le seul
    # emplacement du profil qu'un AppContainer peut traverser, et Windows le supprime avec le profil (rien de ce
    # que le programme a déposé n'est conservé).
    with Container(name) as c:
        k32 = c.k32
        ac_dir = c.folder()
        if ac_dir is None:
            raise OSError("GetAppContainerFolderPath")
        inp, work = ac_dir / "echantillon", ac_dir / "travail"
        inp.mkdir(parents=True, exist_ok=True)
        work.mkdir(parents=True, exist_ok=True)
        sample = inp / safe_name(src.name)
        shutil.copy2(src, sample)
        before = snapshot([ac_dir])
        job, port = create_job(k32)
        try:
            pi = c.spawn(command_line(sample), work, job)
            emit({"type": "info", "text": tr("Lancé dans un AppContainer sans réseau ni accès à vos fichiers "
                                             "(PID {pid}).", pid=pi.dwProcessId)})
            try:
                _observe(k32, job, port, pi, deadline, stop, emit)
            finally:
                k32.TerminateJobObject(job, 1)
                k32.CloseHandle(pi.hThread)
                k32.CloseHandle(pi.hProcess)
        finally:
            k32.CloseHandle(job)
            k32.CloseHandle(port)
        time.sleep(0.2)
        for p, meta in snapshot([ac_dir]).items():
            if p not in before:
                emit({"type": "file", "op": "created", "path": p, "size": meta[0]})
            elif before[p] != meta:
                emit({"type": "file", "op": "modified", "path": p, "size": meta[0]})
    return build_report("appcontainer", str(src), events, started)


def _observe(k32, job, port, pi, deadline: float, stop, emit) -> None:
    seen: set[int] = set()
    while True:
        if time.monotonic() > deadline:   # vérifié à CHAQUE tour : un flot de messages ne repousse pas la fin
            emit({"type": "info", "text": tr("Délai écoulé : tous les processus du conteneur sont arrêtés.")})
            return
        if stop is not None and stop.is_set():
            emit({"type": "info", "text": tr("Observation arrêtée par l'utilisateur.")})
            return
        m = next_message(k32, port, 200)
        if m is None:
            if job_active(k32, job) == 0 and seen:   # filet de sécurité si le message de fin est perdu
                emit({"type": "info", "text": tr("Le programme s'est terminé (code {c}).", c="?")})
                return
            continue
        msg, pid = m
        if msg == MSG_NEW_PROCESS and pid not in seen:
            seen.add(pid)
            emit(_process_event(pid))
        elif msg == MSG_ACTIVE_PROCESS_LIMIT:
            emit({"type": "info", "text": tr("Limite de {n} processus atteinte : création refusée.", n=MAX_PROCESSES)})
        elif msg == MSG_PROCESS_MEMORY_LIMIT:
            emit({"type": "info", "text": tr("Limite de mémoire atteinte (PID {pid}).", pid=pid)})
        elif msg == MSG_ACTIVE_PROCESS_ZERO:
            code = wt.DWORD()
            k32.GetExitCodeProcess(pi.hProcess, ctypes.byref(code))
            emit({"type": "info", "text": tr("Le programme s'est terminé (code {c}).", c=code.value)})
            return


def _process_event(pid: int) -> dict:
    try:
        import psutil
        p = psutil.Process(pid)
        with p.oneshot():
            name = p.name()
            ppid = p.ppid()
            try:
                cmd = " ".join(p.cmdline())
            except Exception:
                cmd = ""
        return {"type": "process", "pid": pid, "ppid": ppid, "name": name, "cmd": cmd}
    except Exception:
        return {"type": "process", "pid": pid, "name": "?"}
