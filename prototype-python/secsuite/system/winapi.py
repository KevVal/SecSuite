"""Accès système Windows : droits administrateur, privilèges de sauvegarde, ouverture robuste.

- `is_admin()` / `relaunch_as_admin()` : élévation UAC.
- `enable_privileges()` : active SeBackupPrivilege / SeRestorePrivilege (en administrateur),
  ce qui permet de LIRE et SUPPRIMER des fichiers malgré leurs ACL (comme un logiciel de sauvegarde).
- `open_for_read()` : ouvre un fichier en partage maximal + FILE_FLAG_BACKUP_SEMANTICS et
  renvoie une erreur PRÉCISE (verrouillé, refusé, bloqué par l'antivirus…).

Limite incontournable en mode utilisateur : un fichier ouvert en EXCLUSIVITÉ par un autre
programme (ERROR_SHARING_VIOLATION) ne peut pas être lu, même en administrateur.
Seul le pilote noyau (kernel-driver/minifilter, phase 4) pourra le faire.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from ..i18n import tr

IS_WINDOWS = os.name == "nt"


class FileAccessError(OSError):
    """Erreur d'accès classée : kind ∈ {locked, denied, virus, missing, other}."""

    def __init__(self, kind: str, code: int, path: str):
        self.kind, self.code = kind, code
        super().__init__(code, _MESSAGES.get(kind, tr('Erreur Windows {code}', code=code)), path)


_MESSAGES = {
    "locked": tr("Fichier en cours d'utilisation par un autre programme"),
    "denied": tr("Accès refusé"),
    "virus": tr("Fichier bloqué par l'antivirus du système"),
    "missing": tr("Fichier introuvable"),
}
_KINDS = {32: "locked", 33: "locked", 5: "denied", 1920: "denied", 225: "virus", 226: "virus",
          2: "missing", 3: "missing"}


if IS_WINDOWS:
    import ctypes
    import msvcrt
    from ctypes import wintypes

    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _adv = ctypes.WinDLL("advapi32", use_last_error=True)
    _shell = ctypes.WinDLL("shell32", use_last_error=True)

    _k32.CreateFileW.restype = wintypes.HANDLE
    _k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                                 wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    _INVALID = wintypes.HANDLE(-1).value

    GENERIC_READ = 0x80000000
    DELETE = 0x00010000
    FILE_SHARE_ALL = 0x1 | 0x2 | 0x4
    OPEN_EXISTING = 3
    FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
    FILE_FLAG_DELETE_ON_CLOSE = 0x04000000

    class _LUID(ctypes.Structure):
        _fields_ = [("LowPart", wintypes.DWORD), ("HighPart", wintypes.LONG)]

    class _LUID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("Luid", _LUID), ("Attributes", wintypes.DWORD)]

    class _TOKEN_PRIVILEGES(ctypes.Structure):
        _fields_ = [("PrivilegeCount", wintypes.DWORD), ("Privileges", _LUID_AND_ATTRIBUTES * 1)]


def is_admin() -> bool:
    if not IS_WINDOWS:
        return os.geteuid() == 0
    try:
        return bool(_shell.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_as_admin(script: Path | None = None, args: list[str] | None = None) -> bool:
    """Relance l'application via l'invite UAC. En exe gelé (PyInstaller), relance l'exe
    lui-même ; en développement, relance le script Python. Renvoie True si accepté."""
    if not IS_WINDOWS:
        return False
    _shell.ShellExecuteW.restype = ctypes.c_void_p
    if getattr(sys, "frozen", False) or script is None:
        program = sys.executable
        params = " ".join(f'"{a}"' for a in (args or []))
        workdir = str(Path(sys.executable).parent)
    else:
        program = sys.executable
        params = " ".join(f'"{a}"' for a in [str(script), *(args or [])])
        workdir = str(Path(script).parent)
    rc = _shell.ShellExecuteW(None, "runas", program, params, workdir, 1)
    return (rc or 0) > 32


def run_elevated_and_wait(program: str, params: str, workdir: str, timeout_ms: int = 300_000) -> int | None:
    """Lance `program params` via l'invite UAC (« runas »), fenêtre cachée, et attend sa fin.

    Renvoie le code de sortie, ou None si l'utilisateur a refusé l'élévation (ou échec du lancement)."""
    if not IS_WINDOWS:
        return None
    from ctypes import wintypes

    class SHELLEXECUTEINFOW(ctypes.Structure):
        _fields_ = [("cbSize", wintypes.DWORD), ("fMask", ctypes.c_ulong), ("hwnd", wintypes.HWND),
                    ("lpVerb", wintypes.LPCWSTR), ("lpFile", wintypes.LPCWSTR), ("lpParameters", wintypes.LPCWSTR),
                    ("lpDirectory", wintypes.LPCWSTR), ("nShow", ctypes.c_int), ("hInstApp", wintypes.HINSTANCE),
                    ("lpIDList", ctypes.c_void_p), ("lpClass", wintypes.LPCWSTR), ("hkeyClass", wintypes.HKEY),
                    ("dwHotKey", wintypes.DWORD), ("hIconOrMonitor", wintypes.HANDLE), ("hProcess", wintypes.HANDLE)]

    SEE_MASK_NOCLOSEPROCESS, SEE_MASK_NOASYNC = 0x40, 0x100
    info = SHELLEXECUTEINFOW()
    info.cbSize = ctypes.sizeof(info)
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC
    info.lpVerb, info.lpFile, info.lpParameters, info.lpDirectory = "runas", program, params, workdir
    info.nShow = 0  # SW_HIDE
    _shell.ShellExecuteExW.argtypes = [ctypes.POINTER(SHELLEXECUTEINFOW)]
    if not _shell.ShellExecuteExW(ctypes.byref(info)) or not info.hProcess:
        return None  # ERROR_CANCELLED (1223) : UAC refusée
    try:
        _k32.WaitForSingleObject(wintypes.HANDLE(info.hProcess), wintypes.DWORD(timeout_ms))
        code = wintypes.DWORD()
        _k32.GetExitCodeProcess(wintypes.HANDLE(info.hProcess), ctypes.byref(code))
        return code.value
    finally:
        _k32.CloseHandle(wintypes.HANDLE(info.hProcess))


_PRIVS_ENABLED: set[str] = set()


def enable_privileges(*names: str) -> set[str]:
    """Active les privilèges demandés sur le processus courant (nécessite l'administrateur)."""
    if not IS_WINDOWS:
        return set()
    names = names or ("SeBackupPrivilege", "SeRestorePrivilege")
    token = wintypes.HANDLE()
    TOKEN_ADJUST_PRIVILEGES, TOKEN_QUERY = 0x20, 0x8
    if not _adv.OpenProcessToken(_k32.GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, ctypes.byref(token)):
        return set()
    try:
        for name in names:
            luid = _LUID()
            if not _adv.LookupPrivilegeValueW(None, name, ctypes.byref(luid)):
                continue
            tp = _TOKEN_PRIVILEGES(1, (_LUID_AND_ATTRIBUTES * 1)(_LUID_AND_ATTRIBUTES(luid, 0x2)))
            _adv.AdjustTokenPrivileges(token, False, ctypes.byref(tp), 0, None, None)
            if ctypes.get_last_error() == 0:  # ERROR_NOT_ALL_ASSIGNED = 1300 sinon
                _PRIVS_ENABLED.add(name)
    finally:
        _k32.CloseHandle(token)
    return set(_PRIVS_ENABLED)


def privileges_enabled() -> set[str]:
    return set(_PRIVS_ENABLED)


def _create(path: str, access: int, flags: int) -> int:
    h = _k32.CreateFileW(path, access, FILE_SHARE_ALL, None, OPEN_EXISTING, flags, None)
    if h in (None, _INVALID):
        code = ctypes.get_last_error()
        raise FileAccessError(_KINDS.get(code, "other"), code, path)
    return h


def open_for_read(path: str | Path):
    """Ouvre un fichier en lecture binaire, avec un diagnostic précis en cas d'échec."""
    path = str(path)
    if not IS_WINDOWS:
        try:
            return open(path, "rb")
        except PermissionError as exc:
            raise FileAccessError("denied", exc.errno or 13, path) from exc
        except FileNotFoundError as exc:
            raise FileAccessError("missing", 2, path) from exc
    h = _create(path, GENERIC_READ, FILE_FLAG_BACKUP_SEMANTICS)
    fd = msvcrt.open_osfhandle(h, os.O_RDONLY | os.O_BINARY)
    return os.fdopen(fd, "rb")


def force_delete(path: str | Path) -> None:
    """Supprime un fichier, y compris en lecture seule ; utilise les privilèges si disponibles."""
    path = str(path)
    try:
        os.chmod(path, 0o666)  # retire l'attribut lecture seule
    except OSError:
        pass
    try:
        os.remove(path)
        return
    except PermissionError:
        if not IS_WINDOWS:
            raise FileAccessError("denied", 13, path)
    # Repli : ouverture avec DELETE_ON_CLOSE + backup semantics (contourne les ACL en administrateur)
    h = _create(path, DELETE, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_DELETE_ON_CLOSE)
    _k32.CloseHandle(h)
