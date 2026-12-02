# -*- coding: utf-8 -*-
import tempfile
import unittest
from pathlib import Path

from secsuite.fim import monitor
from secsuite.fim.monitor import take_snapshot, diff, baseline_warnings, check
from secsuite.fim.targets import Target, RUN, WINLOGON, IFEO


class FakeRegistry:
    """Faux registre : {(hive, path): {valeurs}} + sous-clés déduites. Jamais le vrai registre."""

    def __init__(self, data=None, subkeys=None):
        self.data = data or {}
        self.subkeys = subkeys or {}

    def read(self, hive, path):
        return dict(self.data.get((hive, path), {})), list(self.subkeys.get((hive, path), []))


def no_files(path):
    return None


class SnapshotTests(unittest.TestCase):
    def test_reg_values_enumerated(self):
        reg = FakeRegistry({("HKCU", RUN): {"OneDrive": "C:\\od.exe", "Teams": "C:\\teams.exe"}})
        snap = take_snapshot(reg.read, no_files)
        self.assertEqual(snap[f"run-hkcu{monitor.SEP}OneDrive"], "C:\\od.exe")
        self.assertEqual(snap[f"run-hkcu{monitor.SEP}Teams"], "C:\\teams.exe")

    def test_reg_value_named(self):
        reg = FakeRegistry({("HKLM", WINLOGON): {"Shell": "explorer.exe", "Userinit": "C:\\userinit.exe,"}})
        snap = take_snapshot(reg.read, no_files)
        self.assertEqual(snap["winlogon-shell"], "explorer.exe")
        self.assertEqual(snap["winlogon-userinit"], "C:\\userinit.exe,")

    def test_ifeo_debugger_captured(self):
        reg = FakeRegistry(
            data={("HKLM", f"{IFEO}\\sethc.exe"): {"Debugger": "C:\\mal.exe"},
                  ("HKLM", f"{IFEO}\\notepad.exe"): {"GlobalFlag": 0}},
            subkeys={("HKLM", IFEO): ["sethc.exe", "notepad.exe"]})
        snap = take_snapshot(reg.read, no_files)
        self.assertEqual(snap[f"ifeo{monitor.SEP}sethc.exe"], "C:\\mal.exe")
        # notepad.exe n'a pas de Debugger → pas d'entrée
        self.assertNotIn(f"ifeo{monitor.SEP}notepad.exe", snap)

    def test_file_hash_and_absent(self):
        reg = FakeRegistry()
        snap = take_snapshot(reg.read, lambda p: b"127.0.0.1 localhost")
        self.assertTrue(snap["hosts"].startswith("sha256:"))
        snap2 = take_snapshot(reg.read, no_files)
        self.assertEqual(snap2["hosts"], "absent")

    def test_bytes_value_stable(self):
        reg = FakeRegistry({("HKCU", RUN): {"X": b"\x01\x02"}})
        snap = take_snapshot(reg.read, no_files)
        self.assertEqual(snap[f"run-hkcu{monitor.SEP}X"], "hex:0102")


class DiffTests(unittest.TestCase):
    def test_added_removed_modified(self):
        old = {f"run-hkcu{monitor.SEP}A": "1", f"run-hkcu{monitor.SEP}B": "2"}
        new = {f"run-hkcu{monitor.SEP}A": "1", f"run-hkcu{monitor.SEP}B": "9",
               f"run-hkcu{monitor.SEP}C": "3"}
        changes = {(c.kind, c.detail): c for c in diff(old, new)}
        self.assertIn(("added", "C"), changes)
        self.assertIn(("modified", "B"), changes)
        self.assertEqual(changes[("modified", "B")].before, "2")
        self.assertEqual(changes[("modified", "B")].after, "9")
        self.assertNotIn(("modified", "A"), changes)

    def test_no_change(self):
        snap = {f"run-hkcu{monitor.SEP}A": "1"}
        self.assertEqual(diff(snap, dict(snap)), [])

    def test_sorted_high_first(self):
        old = {}
        new = {f"run-hklm{monitor.SEP}X": "p", "hosts": "sha256:zz"}
        changes = diff(old, new)
        self.assertEqual(changes[0].severity, "high")   # run-hklm avant hosts (medium)
        self.assertEqual(changes[-1].target_id, "hosts")

    def test_label_resolved(self):
        changes = diff({}, {f"run-hkcu{monitor.SEP}Evil": "x"})
        self.assertEqual(changes[0].label, "Démarrage automatique (utilisateur)")


class BaselineWarningTests(unittest.TestCase):
    def test_shell_mismatch_flagged(self):
        snap = {"winlogon-shell": "explorer.exe, C:\\mal.exe"}
        warns = baseline_warnings(snap)
        self.assertEqual(len(warns), 1)
        self.assertEqual(warns[0].kind, "suspect")
        self.assertEqual(warns[0].target_id, "winlogon-shell")

    def test_shell_ok_not_flagged(self):
        self.assertEqual(baseline_warnings({"winlogon-shell": "explorer.exe"}), [])


class PersistenceTests(unittest.TestCase):
    def test_save_load_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "fim-baseline.json"
            snap = {f"run-hkcu{monitor.SEP}A": "1", "hosts": "sha256:ab"}
            monitor.save_baseline(snap, path)
            self.assertTrue(monitor.has_baseline(path))
            self.assertEqual(monitor.load_baseline(path), snap)

    def test_load_missing_returns_none(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertIsNone(monitor.load_baseline(Path(d) / "nope.json"))
            self.assertFalse(monitor.has_baseline(Path(d) / "nope.json"))


class CheckTests(unittest.TestCase):
    def test_check_without_baseline_returns_none_changes(self):
        reg = FakeRegistry({("HKCU", RUN): {"A": "1"}})
        snap, changes = check(reg.read, no_files, baseline=None)
        self.assertIsNone(changes)
        self.assertIn(f"run-hkcu{monitor.SEP}A", snap)

    def test_check_detects_new_persistence(self):
        clean = FakeRegistry({("HKCU", RUN): {"OneDrive": "C:\\od.exe"}})
        base = take_snapshot(clean.read, no_files)   # référence réaliste (instantané complet)
        dirty = FakeRegistry({("HKCU", RUN): {"OneDrive": "C:\\od.exe", "Malware": "C:\\evil.exe"}})
        snap, changes = check(dirty.read, no_files, baseline=base)
        self.assertEqual(len(changes), 1)
        self.assertEqual(changes[0].kind, "added")
        self.assertEqual(changes[0].after, "C:\\evil.exe")


if __name__ == "__main__":
    unittest.main()
