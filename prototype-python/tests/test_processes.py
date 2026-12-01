"""Gestionnaire de processus : décodage de SYSTEM_PROCESS_INFORMATION (tampon forgé) et arborescence."""

import struct
import unittest

from secsuite.pcinfo import processes as P


def forge(entries):
    """Tampon façon NtQuerySystemInformation(5) : en-tête 0x100 + threads 0x50 + nom UTF-16."""
    blobs, base = [], 0x10000
    offset = 0
    layout = []
    for e in entries:
        name = e["name"].encode("utf-16-le")
        size = 0x100 + 0x50 * len(e["threads"]) + len(name)
        size += (-size) % 8
        layout.append((offset, size, name))
        offset += size
    buf = bytearray(offset)
    for i, (e, (off, size, name)) in enumerate(zip(entries, layout)):
        nxt = size if i < len(entries) - 1 else 0
        struct.pack_into("<II", buf, off, nxt, len(e["threads"]))
        struct.pack_into("<QQQ", buf, off + 0x20, 1000, e.get("user", 0), e.get("kernel", 0))
        name_off = off + 0x100 + 0x50 * len(e["threads"])
        struct.pack_into("<HH", buf, off + 0x38, len(name), len(name))
        struct.pack_into("<Q", buf, off + 0x40, base + name_off)
        struct.pack_into("<i", buf, off + 0x48, e.get("prio", 8))
        struct.pack_into("<QQ", buf, off + 0x50, e["pid"], e.get("ppid", 0))
        struct.pack_into("<II", buf, off + 0x60, e.get("handles", 0), e.get("session", 1))
        struct.pack_into("<Q", buf, off + 0x90, e.get("ws", 0))
        struct.pack_into("<Q", buf, off + 0xC8, e.get("private", 0))
        struct.pack_into("<QQ", buf, off + 0xE8, e.get("read", 0), e.get("write", 0))
        for j, (state, reason) in enumerate(e["threads"]):
            struct.pack_into("<II", buf, off + 0x100 + j * 0x50 + 0x44, state, reason)
        buf[name_off:name_off + len(name)] = name
    return bytes(buf), base


class SnapshotTests(unittest.TestCase):
    def test_fields(self):
        raw, base = forge([
            {"pid": 0, "name": "", "threads": [(2, 0)]},
            {"pid": 1234, "ppid": 600, "name": "chrome.exe", "threads": [(5, 6), (2, 0)], "handles": 321,
             "session": 1, "prio": 13, "private": 4096, "ws": 8192, "read": 10, "write": 5},
            {"pid": 2000, "ppid": 1234, "name": "frozen.exe", "threads": [(5, 5), (5, 5)]},
        ])
        out = P.parse_snapshot(raw, base)
        self.assertEqual([r.name for r in out], ["System Idle Process", "chrome.exe", "frozen.exe"])
        c = out[1]
        self.assertEqual((c.pid, c.ppid, c.handles, c.session, c.priority, c.private, c.working_set, c.io_bytes),
                         (1234, 600, 321, 1, 13, 4096, 8192, 15))
        self.assertFalse(c.suspended)            # un thread actif
        self.assertTrue(out[2].suspended)        # tous les threads : Waiting + Suspended

    def test_live_snapshot_has_parents(self):
        snap = P._nt_snapshot()
        if snap is None:
            self.skipTest("Windows x64 uniquement")
        import os
        me = next(r for r in snap if r.pid == os.getpid())
        self.assertEqual(me.ppid, os.getppid())
        self.assertGreater(me.handles, 0)


def proc(pid, ppid, created, name="x"):
    return P.ProcInfo(pid, name, 0.0, 0, "", "", 1, "", ppid=ppid, created=created)


class TreeTests(unittest.TestCase):
    def test_parents_before_children(self):
        procs = [proc(30, 20, 3), proc(20, 10, 2), proc(10, 0, 1), proc(40, 10, 4)]
        order = [(p.pid, d) for p, d in P.tree_order(procs)]
        self.assertEqual(order, [(10, 0), (20, 1), (30, 2), (40, 1)])

    def test_reused_parent_pid_and_orphans_become_roots(self):
        procs = [proc(10, 0, 50), proc(20, 10, 5), proc(30, 999, 6)]  # 10 est PLUS RÉCENT que son « enfant » 20
        depths = {p.pid: d for p, d in P.tree_order(procs)}
        self.assertEqual(depths, {10: 0, 20: 0, 30: 0})

    def test_cycle_never_loses_a_process(self):
        procs = [proc(1, 2, 0), proc(2, 1, 0)]
        self.assertEqual(sorted(p.pid for p, _ in P.tree_order(procs)), [1, 2])


if __name__ == "__main__":
    unittest.main()
