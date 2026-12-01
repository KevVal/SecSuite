"""Tests de la logique de désinstallation (secsuite.pcinfo.uninstall) : lecteur de registre factice,
racines de fichiers en répertoire temporaire — jamais le vrai registre ni de vraie suppression système."""

import os
import tempfile
import unittest
from pathlib import Path

from secsuite.pcinfo import uninstall as U


def fake_reader(tree):
    """Construit un RegReader à partir d'un dict {(hive, subpath): (values, subs)}."""
    def read(hive, subpath):
        return tree.get((hive, subpath), ({}, []))
    return read


UNINST = U.HIVES["HKLM"][1]


class ListInstalledTests(unittest.TestCase):
    def test_reads_and_filters(self):
        tree = {
            ("HKLM", UNINST): ({}, ["Foo", "WinUpdate", "NoName", "Child"]),
            ("HKLM", f"{UNINST}\\Foo"): ({"DisplayName": "Foo Editor", "DisplayVersion": "1.2",
                                          "Publisher": "FooSoft", "UninstallString": "C:\\Foo\\uninst.exe",
                                          "InstallLocation": "C:\\Program Files\\Foo", "EstimatedSize": 2048}, []),
            ("HKLM", f"{UNINST}\\WinUpdate"): ({"DisplayName": "Security Update KB1",
                                                "ReleaseType": "Security Update"}, []),
            ("HKLM", f"{UNINST}\\NoName"): ({"Publisher": "Ghost"}, []),      # pas de DisplayName
            ("HKLM", f"{UNINST}\\Child"): ({"DisplayName": "Sub", "ParentKeyName": "Foo"}, []),
            ("HKLM32", U.HIVES["HKLM32"][1]): ({}, []),
            ("HKCU", U.HIVES["HKCU"][1]): ({}, []),
        }
        apps = U.list_installed(fake_reader(tree))
        self.assertEqual([a.name for a in apps], ["Foo Editor"])
        self.assertEqual(apps[0].version, "1.2")
        self.assertEqual(apps[0].estimated_kb, 2048)

    def test_quiet_preferred_and_dedup(self):
        tree = {
            ("HKLM", UNINST): ({}, ["A"]),
            ("HKLM", f"{UNINST}\\A"): ({"DisplayName": "App", "DisplayVersion": "2",
                                        "UninstallString": "u", "QuietUninstallString": "u /S"}, []),
            ("HKLM32", U.HIVES["HKLM32"][1]): ({}, ["A2"]),
            ("HKLM32", f"{U.HIVES['HKLM32'][1]}\\A2"): ({"DisplayName": "App", "DisplayVersion": "2",
                                                         "UninstallString": "other"}, []),
            ("HKCU", U.HIVES["HKCU"][1]): ({}, []),
        }
        apps = U.list_installed(fake_reader(tree))
        self.assertEqual(len(apps), 1)                 # même nom + version → dédoublonné
        self.assertTrue(apps[0].quiet)
        self.assertEqual(apps[0].uninstall_cmd, "u /S")


class TokenTests(unittest.TestCase):
    def test_significant_tokens_only(self):
        app = U.InstalledApp(key="k", hive="HKLM", name="Mozilla Firefox", publisher="Mozilla Corporation")
        self.assertIn("firefox", U.tokens(app))
        self.assertIn("mozilla", U.tokens(app))
        self.assertNotIn("corporation", U.tokens(app))   # mot générique écarté

    def test_generic_name_yields_no_token(self):
        app = U.InstalledApp(key="k", hive="HKLM", name="Update", publisher="Microsoft")
        self.assertEqual(U.tokens(app), [])              # rien d'assez spécifique → aucune correspondance possible


class LeftoverTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, ignore_errors=True))

    def _mk(self, *parts):
        p = Path(self.tmp, *parts)
        p.mkdir(parents=True, exist_ok=True)
        return p

    def test_finds_matching_folder_not_unrelated(self):
        root = self._mk("ProgramFiles")
        self._mk("ProgramFiles", "FooEditor")
        self._mk("ProgramFiles", "Common Files")      # ne doit pas matcher
        app = U.InstalledApp(key="k", hive="HKLM", name="Foo Editor", publisher="FooSoft")
        tree = {("HKLM", U.HIVES["HKLM"][1]): ({}, []), ("HKCU", "SOFTWARE"): ({}, []),
                ("HKLM", "SOFTWARE"): ({}, []), ("HKLM32", "SOFTWARE"): ({}, [])}
        left = U.find_leftovers(app, file_roots=[root], reader=fake_reader(tree), start_menu=[])
        names = [Path(lo.path).name for lo in left.folders]
        self.assertIn("FooEditor", names)
        self.assertNotIn("Common Files", names)

    def test_strict_matching_rejects_similar_unrelated(self):
        root = self._mk("PF")
        self._mk("PF", "Cheat Engine 7.7")      # vrai reste
        self._mk("PF", "EasyAntiCheat_EOS")     # faux positif (ancien matching sur « cheat »)
        self._mk("PF", "UnrealEngine")          # faux positif (ancien matching sur « engine »)
        self._mk("PF", "Cheat Happens")         # autre produit
        app = U.InstalledApp(key="k", hive="HKLM", name="Cheat Engine 7.7", publisher="Cheat Engine")
        tree = {("HKLM", U.HIVES["HKLM"][1]): ({}, []), ("HKCU", "SOFTWARE"): ({}, []),
                ("HKLM", "SOFTWARE"): ({}, ["WallpaperEngine", "DenuvoAntiCheat", "Cheat Engine"]),
                ("HKLM32", "SOFTWARE"): ({}, [])}
        left = U.find_leftovers(app, file_roots=[root], reader=fake_reader(tree), start_menu=[])
        names = [Path(lo.path).name for lo in left.folders]
        self.assertIn("Cheat Engine 7.7", names)
        for bad in ("EasyAntiCheat_EOS", "UnrealEngine", "Cheat Happens"):
            self.assertNotIn(bad, names)
        regs = [lo.path for lo in left.registry]
        self.assertIn("HKLM\\SOFTWARE\\Cheat Engine", regs)
        self.assertNotIn("HKLM\\SOFTWARE\\WallpaperEngine", regs)
        self.assertNotIn("HKLM\\SOFTWARE\\DenuvoAntiCheat", regs)

    def test_core_name_strips_version(self):
        app = U.InstalledApp(key="k", hive="HKLM", name="Cheat Engine 7.7", publisher="")
        self.assertEqual(U.core_name(app), "cheatengine")

    def test_registry_and_uninstall_key(self):
        root = self._mk("PF")
        app = U.InstalledApp(key="FooKey", hive="HKLM", name="Foobar", publisher="FooSoft")
        tree = {
            ("HKCU", "SOFTWARE"): ({}, ["Foobar", "Unrelated"]),
            ("HKLM", "SOFTWARE"): ({}, []),
            ("HKLM32", "SOFTWARE"): ({}, []),
            ("HKLM", U.HIVES["HKLM"][1]): ({}, ["FooKey"]),
        }
        left = U.find_leftovers(app, file_roots=[root], reader=fake_reader(tree), start_menu=[])
        paths = [lo.path for lo in left.registry]
        self.assertIn("HKCU\\SOFTWARE\\Foobar", paths)
        self.assertNotIn("HKCU\\SOFTWARE\\Unrelated", paths)
        self.assertTrue(any(lo.detail and "FooKey" in lo.path for lo in left.registry))


class ProtectionTests(unittest.TestCase):
    def test_allows_subfolder_refuses_roots(self):
        pf = os.environ.get("ProgramFiles", r"C:\Program Files")
        self.assertIsNone(U.uninstall_protected_reason(os.path.join(pf, "SomeApp")))
        self.assertIsNotNone(U.uninstall_protected_reason(pf))                 # la racine elle-même : refusée
        sysroot = os.environ.get("SystemRoot", r"C:\Windows")
        self.assertIsNotNone(U.uninstall_protected_reason(os.path.join(sysroot, "System32")))
        self.assertIsNotNone(U.uninstall_protected_reason("C:\\"))

    def test_refuses_data_dir(self):
        dd = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(dd, ignore_errors=True))
        self.assertIsNotNone(U.uninstall_protected_reason(dd / "sub", data_dir=dd))


class DeletePathsTests(unittest.TestCase):
    def test_deletes_folder_and_reports_protected(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(tmp, ignore_errors=True))
        victim = tmp / "app"
        victim.mkdir()
        (victim / "f.txt").write_text("x")
        pf = os.environ.get("ProgramFiles", r"C:\Program Files")
        res = U.delete_paths([str(victim), pf])
        self.assertIn(str(victim), res.removed)
        self.assertFalse(victim.exists())
        self.assertTrue(any(p == pf for p, _ in res.errors))   # racine protégée : refusée, pas supprimée
        self.assertTrue(os.path.isdir(pf))


if __name__ == "__main__":
    unittest.main()
