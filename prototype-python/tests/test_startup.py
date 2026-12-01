"""Tests des applications de démarrage (secsuite.pcinfo.startup) : lecteur/écrivain de registre factices
et dossier temporaire — jamais le vrai registre."""

import tempfile
import unittest
from pathlib import Path

from secsuite.pcinfo import startup as U


def reader(tree):
    def read(hive, subpath):
        return tree.get((hive, subpath), ({}, []))
    return read


class ListTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.folder = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)
        (self.folder / "Game.lnk").write_text("x")
        (self.folder / "desktop.ini").write_text("x")   # ignoré

    def test_registry_and_folder_entries_with_state(self):
        tree = {
            ("HKCU", U.RUN_PATH): ({"Brave": "C:\\brave.exe", "Old": "C:\\old.exe"}, []),
            ("HKCU", U.APPROVED_RUN): ({"Old": bytes([0x03] + [0] * 11)}, []),   # Old désactivé
            ("HKLM", U.RUN_PATH): ({}, []), ("HKLM32", U.RUN_PATH): ({}, []),
            ("HKLM", U.APPROVED_RUN): ({}, []), ("HKLM32", U.APPROVED_RUN): ({}, []),
            ("HKCU", U.APPROVED_FOLDER): ({"Game.lnk": bytes([0x03] + [0] * 11)}, []),
        }
        entries = U.list_startup(reader(tree), folders=[(self.folder, "user", "HKCU")])
        names = {e.name: e for e in entries}
        self.assertEqual(set(names), {"Brave", "Old", "Game"})
        self.assertTrue(names["Brave"].enabled)        # pas d'entrée StartupApproved → activé
        self.assertFalse(names["Old"].enabled)         # octet impair → désactivé
        self.assertFalse(names["Game"].enabled)        # dossier, désactivé
        self.assertEqual(names["Game"].source, "folder")
        self.assertEqual(names["Game"].approved_key, "Game.lnk")

    def test_enabled_from_approved(self):
        self.assertTrue(U._enabled_from_approved(None))
        self.assertTrue(U._enabled_from_approved(bytes([0x02] + [0] * 11)))
        self.assertFalse(U._enabled_from_approved(bytes([0x03] + [0] * 11)))


class SetEnabledTests(unittest.TestCase):
    def test_writes_correct_bytes(self):
        written = []
        w = lambda hive, sub, name, val: written.append((hive, sub, name, val))
        e = U.StartupEntry("Brave", "C:\\brave.exe", "HKCU\\…\\Run", "user", "registry", "HKCU", True)
        U.set_enabled(e, False, write=w)
        self.assertEqual(written[0][:3], ("HKCU", U.APPROVED_RUN, "Brave"))
        self.assertEqual(written[0][3][0], 0x03)        # désactivé
        U.set_enabled(e, True, write=w)
        self.assertEqual(written[1][3][0], 0x02)        # activé

    def test_folder_entry_uses_lnk_name(self):
        written = []
        w = lambda hive, sub, name, val: written.append((sub, name))
        e = U.StartupEntry("Game", r"C:\Startup\Game.lnk", "Dossier", "user", "folder", "HKCU", True)
        U.set_enabled(e, False, write=w)
        self.assertEqual(written[0], (U.APPROVED_FOLDER, "Game.lnk"))


if __name__ == "__main__":
    unittest.main()
