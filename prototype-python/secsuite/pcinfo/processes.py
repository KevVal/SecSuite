"""Gestionnaire de processus (style System Informer / Process Hacker).

Sous Windows, un seul appel à NtQuerySystemInformation(SystemProcessInformation) renvoie
TOUS les processus avec leurs temps CPU, threads, handles, mémoire, E/S, parent et session
(comme System Informer) : quelques millisecondes, contre ~3 ms par processus et par attribut via psutil.
Le chemin et l'utilisateur (coûteux) sont lus une seule fois par processus puis mis en cache.
"""

from __future__ import annotations

import os
import struct
import time
from dataclasses import dataclass

import psutil


@dataclass
class ProcInfo:
    pid: int
    name: str
    cpu: float          # % de la capacité totale du CPU (tous threads logiques)
    memory: int         # octets (working set)
    user: str
    exe: str
    threads: int
    status: str
    ppid: int = 0
    handles: int = 0
    private: int = 0     # octets privés (PrivatePageCount)
    io_rate: float = 0.0  # octets/s lus + écrits (tous périphériques)
    priority: int = 0    # priorité de base (4 inactive, 6 inf., 8 normale, 10 sup., 13 haute, 24 temps réel)
    session: int = 0     # 0 = services
    created: int = 0     # heure de création (unités de 100 ns, sert à l'arborescence)
    suspended: bool = False  # tous les threads suspendus (comme System Informer)


@dataclass
class _Raw:
    pid: int
    name: str
    cpu_100ns: int
    threads: int
    working_set: int
    create: int
    ppid: int = 0
    handles: int = 0
    session: int = 0
    priority: int = 0
    private: int = 0
    io_bytes: int = 0
    suspended: bool = False


# Décalages de SYSTEM_PROCESS_INFORMATION (x64)
_OFF = dict(next=0x00, threads=0x04, create=0x20, user=0x28, kernel=0x30, name_len=0x38, name_ptr=0x40,
            priority=0x48, pid=0x50, ppid=0x58, handles=0x60, session=0x64, working_set=0x90, private=0xC8,
            read_bytes=0xE8, write_bytes=0xF0)
_PROC_SIZE, _THREAD_SIZE, _THREAD_STATE, _WAIT_REASON = 0x100, 0x50, 0x44, 0x48  # SYSTEM_THREAD_INFORMATION (x64)


def _all_threads_suspended(raw: bytes, off: int, count: int) -> bool:
    """ThreadState 5 (Waiting) + WaitReason 5 (Suspended) pour chaque thread."""
    if not count:
        return False
    for i in range(count):
        t = off + _PROC_SIZE + i * _THREAD_SIZE
        if t + _WAIT_REASON + 4 > len(raw):
            return False
        state = int.from_bytes(raw[t + _THREAD_STATE:t + _THREAD_STATE + 4], "little")
        reason = int.from_bytes(raw[t + _WAIT_REASON:t + _WAIT_REASON + 4], "little")
        if state != 5 or reason != 5:
            return False
    return True


def parse_snapshot(raw: bytes, base: int) -> list[_Raw]:
    """Décode le tampon renvoyé par NtQuerySystemInformation(5) (pur : testé sur un tampon forgé)."""
    u32 = lambda o: int.from_bytes(raw[o:o + 4], "little")
    u64 = lambda o: int.from_bytes(raw[o:o + 8], "little")
    out, off = [], 0
    while True:
        o = lambda k: off + _OFF[k]
        pid = u64(o("pid"))
        name_len, name_ptr = int.from_bytes(raw[o("name_len"):o("name_len") + 2], "little"), u64(o("name_ptr"))
        if name_len and name_ptr and base <= name_ptr < base + len(raw):
            start = name_ptr - base
            name = raw[start:start + name_len].decode("utf-16-le", errors="replace")
        else:
            name = "System Idle Process" if pid == 0 else "System" if pid == 4 else "?"
        out.append(_Raw(pid, name, u64(o("user")) + u64(o("kernel")), u32(o("threads")), u64(o("working_set")),
                        u64(o("create")), ppid=u64(o("ppid")), handles=u32(o("handles")), session=u32(o("session")),
                        priority=struct.unpack("<i", raw[o("priority"):o("priority") + 4])[0],
                        private=u64(o("private")), io_bytes=u64(o("read_bytes")) + u64(o("write_bytes")),
                        suspended=pid > 4 and _all_threads_suspended(raw, off, u32(o("threads")))))
        nxt = u32(off)
        if not nxt:
            break
        off += nxt
    return out


def _nt_snapshot() -> list[_Raw] | None:
    if os.name != "nt" or struct.calcsize("P") != 8:
        return None
    import ctypes
    ntdll = ctypes.WinDLL("ntdll")
    size = 1 << 20
    for _ in range(8):
        buf = ctypes.create_string_buffer(size)
        ret = ctypes.c_ulong(0)
        status = ntdll.NtQuerySystemInformation(5, buf, size, ctypes.byref(ret)) & 0xFFFFFFFF
        if status == 0xC0000004:  # STATUS_INFO_LENGTH_MISMATCH
            size = max(size * 2, ret.value + 65536)
            continue
        if status != 0:
            return None
        break
    else:
        return None
    return parse_snapshot(buf.raw, ctypes.addressof(buf))


def _psutil_snapshot() -> list[_Raw]:
    out = []
    for p in psutil.process_iter(["pid", "name", "cpu_times", "num_threads", "memory_info", "create_time", "ppid"]):
        i = p.info
        t = i.get("cpu_times")
        mem = i.get("memory_info")
        out.append(_Raw(i["pid"], i.get("name") or "?", int(((t.user + t.system) if t else 0) * 1e7),
                        i.get("num_threads") or 0, mem.rss if mem else 0, int((i.get("create_time") or 0) * 1e7),
                        ppid=i.get("ppid") or 0))
    return out


class ProcessMonitor:
    def __init__(self):
        self.ncpu = psutil.cpu_count() or 1
        self._static: dict[tuple[int, int], tuple[str, str]] = {}
        self._prev: dict[tuple[int, int], tuple[float, int, float]] = {}

    def _static_info(self, pid: int, key) -> tuple[str, str]:
        info = self._static.get(key)
        if info is None:
            exe = user = ""
            try:
                p = psutil.Process(pid)
                try:
                    exe = p.exe() or ""
                except (psutil.AccessDenied, OSError):
                    pass
                try:
                    user = (p.username() or "").split("\\")[-1]
                except (psutil.AccessDenied, OSError):
                    pass
            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                pass
            info = self._static[key] = (exe, user)
        return info

    def list(self) -> list[ProcInfo]:
        snap = _nt_snapshot()
        if snap is None:
            snap = _psutil_snapshot()
        now = time.monotonic()
        out, seen = [], set()
        for r in snap:
            key = (r.pid, r.create)
            seen.add(key)
            busy = r.cpu_100ns / 1e7
            prev = self._prev.get(key)
            dt = max(now - prev[2], 1e-3) if prev else 0
            cpu = 100 * (busy - prev[0]) / dt / self.ncpu if prev else 0.0
            io = (r.io_bytes - prev[1]) / dt if prev else 0.0
            self._prev[key] = (busy, r.io_bytes, now)
            exe, user = self._static_info(r.pid, key) if r.pid > 4 else ("", "SYSTEM")
            out.append(ProcInfo(r.pid, r.name, max(cpu, 0.0), r.working_set, user, exe, r.threads, "",
                                ppid=r.ppid, handles=r.handles, private=r.private, io_rate=max(io, 0.0),
                                priority=r.priority, session=r.session, created=r.create, suspended=r.suspended))
        for key in set(self._prev) - seen:
            self._prev.pop(key, None)
            self._static.pop(key, None)
        return out

    @staticmethod
    def terminate(pid: int, force: bool = False) -> None:
        p = psutil.Process(pid)
        (p.kill if force else p.terminate)()


def tree_order(procs: list[ProcInfo], key=None) -> list[tuple[ProcInfo, int]]:
    """Arborescence parent → enfants (comme System Informer) : [(processus, profondeur)].
    Un parent disparu (ou un PID parent réutilisé par un processus plus récent) → racine."""
    by_pid = {p.pid: p for p in procs}
    children: dict[int, list[ProcInfo]] = {}
    roots = []
    for p in procs:
        parent = by_pid.get(p.ppid)
        if parent is None or parent.pid == p.pid or (parent.created and p.created and parent.created > p.created):
            roots.append(p)
        else:
            children.setdefault(parent.pid, []).append(p)
    order = key or (lambda p: p.pid)
    out, seen = [], set()

    def visit(p, depth):
        if p.pid in seen:
            return
        seen.add(p.pid)
        out.append((p, depth))
        for c in sorted(children.get(p.pid, []), key=order):
            visit(c, depth + 1)
    for r in sorted(roots, key=order):
        visit(r, 0)
    for p in procs:  # cycles éventuels (PID réutilisés) : jamais perdus
        if p.pid not in seen:
            visit(p, 0)
    return out


PRIORITY_NAMES = {4: "Basse (inactive)", 6: "Inférieure à la normale", 8: "Normale", 10: "Supérieure à la normale",
                  13: "Haute", 24: "Temps réel"}
