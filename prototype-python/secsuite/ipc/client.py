"""Client Python du core-engine (Named Pipe) — même protocole que `core-engine/ipc` (docs/ipc.md).

Sécurité côté client :
  - le tube est ouvert avec des droits MINIMAUX (lecture / écriture de données, attributs, synchronisation) :
    l'ACL du service refuse GENERIC_WRITE, qui inclurait le droit de créer une instance du tube ;
  - le SERVEUR est vérifié avant tout échange : son processus doit avoir un jeton élevé ou être SYSTEM. Un
    programme non administrateur qui aurait ouvert un faux tube du même nom est refusé. Le mode développement
    (serveur lancé par le même utilisateur) n'est accepté que si `allow_unelevated_server=True`.

Usage :
    with CoreClient.connect() as core:
        core.call("scanner.scan_file", path=r"C:\\Users\\…\\x.exe")

`CoreUnavailable` : service absent ou non fiable → l'appelant garde le chemin actuel (tâche élevée via UAC).
`CoreRefused` : erreur métier renvoyée par le service (`code` : invalid_params, denied, not_found…).
"""

from __future__ import annotations

import json
import os
import struct
import time

DEFAULT_PIPE = r"\\.\pipe\SecuritySuiteAIO.core"
PROTO = 1
MAX_FRAME = 1024 * 1024
CLIENT_ACCESS = 0x0010_0183      # FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ/WRITE_ATTRIBUTES | SYNCHRONIZE
SYSTEM_SID = "S-1-5-18"


class CoreUnavailable(Exception):
    pass


class CoreRefused(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(f"{code} : {message}")
        self.code, self.message = code, message


# ------------------------------------------------------------------------------ trames (testables sans Windows)
def write_frame(stream, payload: bytes) -> None:
    if len(payload) > 0xFFFFFFFF:
        raise ValueError("trame trop grande")
    stream.write(struct.pack("<I", len(payload)) + payload)
    stream.flush()


def _read_exact(stream, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = stream.read(n - len(buf))
        if not chunk:
            raise CoreUnavailable("connexion fermée par le service")
        buf += chunk
    return buf


def read_frame(stream, max_size: int = MAX_FRAME) -> bytes:
    (n,) = struct.unpack("<I", _read_exact(stream, 4))
    if n > max_size:
        raise CoreUnavailable(f"trame de {n} octets refusée")
    return _read_exact(stream, n)


def request_bytes(rid: int, action: str, params: dict) -> bytes:
    return json.dumps({"v": PROTO, "id": rid, "action": action, "params": params}, ensure_ascii=False).encode("utf-8")


def trusted_server(sid: str, elevated: bool, me: str, allow_unelevated_server: bool) -> bool:
    """Même règle que `ipc::client::trusted_server` (Rust)."""
    return elevated or sid == SYSTEM_SID or (allow_unelevated_server and sid.lower() == me.lower())


# ------------------------------------------------------------------------------ Windows
def _win():
    import ctypes
    from ctypes import wintypes
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    k32.CreateFileW.restype = wintypes.HANDLE
    k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD,
                                wintypes.DWORD, wintypes.HANDLE]
    k32.GetNamedPipeServerProcessId.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.ULONG)]
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.GetCurrentProcess.restype = wintypes.HANDLE
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    adv.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    adv.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD,
                                        ctypes.POINTER(wintypes.DWORD)]
    adv.ConvertSidToStringSidW.argtypes = [wintypes.LPVOID, ctypes.POINTER(wintypes.LPWSTR)]
    k32.LocalFree.argtypes = [wintypes.HLOCAL]
    return ctypes, wintypes, k32, adv


def _token_identity(process_handle) -> tuple[str, bool]:
    ctypes, wintypes, k32, adv = _win()
    tok = wintypes.HANDLE()
    if not adv.OpenProcessToken(process_handle, 0x0008, ctypes.byref(tok)):   # TOKEN_QUERY
        raise OSError(ctypes.get_last_error(), "OpenProcessToken")
    try:
        need = wintypes.DWORD()
        adv.GetTokenInformation(tok, 1, None, 0, ctypes.byref(need))            # TokenUser
        buf = ctypes.create_string_buffer(need.value)
        if not adv.GetTokenInformation(tok, 1, buf, need, ctypes.byref(need)):
            raise OSError(ctypes.get_last_error(), "GetTokenInformation")
        psid = ctypes.cast(buf, ctypes.POINTER(ctypes.c_void_p))[0]             # TOKEN_USER.User.Sid
        text = wintypes.LPWSTR()
        if not adv.ConvertSidToStringSidW(psid, ctypes.byref(text)):
            raise OSError(ctypes.get_last_error(), "ConvertSidToStringSidW")
        sid = text.value
        k32.LocalFree(text)
        elev = wintypes.DWORD()
        adv.GetTokenInformation(tok, 20, ctypes.byref(elev), 4, ctypes.byref(need))   # TokenElevation
        return sid, bool(elev.value)
    finally:
        k32.CloseHandle(tok)


def process_identity(pid: int) -> tuple[str, bool]:
    ctypes, wintypes, k32, adv = _win()
    h = k32.OpenProcess(0x1000, False, pid)                                   # PROCESS_QUERY_LIMITED_INFORMATION
    if not h:
        raise OSError(ctypes.get_last_error(), "OpenProcess")
    try:
        return _token_identity(h)
    finally:
        k32.CloseHandle(h)


def current_identity() -> tuple[str, bool]:
    _, _, k32, _ = _win()
    return _token_identity(k32.GetCurrentProcess())


class CoreClient:
    def __init__(self, stream, server_pid: int):
        self._f, self.server_pid, self._id, self.hello = stream, server_pid, 0, {}

    @classmethod
    def connect(cls, pipe: str = DEFAULT_PIPE, allow_unelevated_server: bool = False,
                timeout: float = 2.0, client: str = "tkinter") -> "CoreClient":
        if os.name != "nt":
            raise CoreUnavailable("canal IPC Windows uniquement pour l'instant")
        import msvcrt
        ctypes, wintypes, k32, _ = _win()
        end = time.monotonic() + timeout
        while True:
            h = k32.CreateFileW(pipe, CLIENT_ACCESS, 0, None, 3, 0, None)        # OPEN_EXISTING
            if h not in (None, wintypes.HANDLE(-1).value):
                break
            err = ctypes.get_last_error()
            if err in (2, 231) and time.monotonic() < end:                       # absent / toutes instances occupées
                time.sleep(0.05)
                continue
            raise CoreUnavailable(f"service core-engine indisponible (erreur Windows {err})")
        pid = wintypes.ULONG()
        try:
            if not k32.GetNamedPipeServerProcessId(h, ctypes.byref(pid)):
                raise CoreUnavailable("PID du serveur illisible")
            sid, elevated = process_identity(pid.value)
            me, _ = current_identity()
            if not trusted_server(sid, elevated, me, allow_unelevated_server):
                raise CoreUnavailable(f"serveur non fiable (PID {pid.value}, compte {sid}, non élevé) : refusé")
        except Exception:
            k32.CloseHandle(h)
            raise
        fd = msvcrt.open_osfhandle(h, os.O_RDWR | os.O_BINARY)
        c = cls(os.fdopen(fd, "r+b", buffering=0), pid.value)
        c.hello = c.call("core.hello", proto=PROTO, client=client)
        return c

    def call(self, action: str, **params):
        self._id += 1
        try:
            write_frame(self._f, request_bytes(self._id, action, params))
            reply = json.loads(read_frame(self._f).decode("utf-8"))
        except OSError as exc:
            raise CoreUnavailable(f"échange avec le service interrompu : {exc}") from exc
        if reply.get("ok"):
            return reply.get("result")
        e = reply.get("error") or {}
        raise CoreRefused(str(e.get("code") or "failed"), str(e.get("message") or ""))

    def close(self) -> None:
        try:
            self._f.close()
        except OSError:
            pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
