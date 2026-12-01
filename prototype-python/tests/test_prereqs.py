"""Pré-requis : détection, dossier du programme (tor\\, vpn\\, .env) — dossiers temporaires uniquement."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from secsuite import config
from secsuite.network import tor, vpn
from secsuite.system import prereqs


class CatalogTests(unittest.TestCase):
    def test_every_entry_has_link_reason_and_guide(self):
        items = prereqs.catalog(Path(r"C:\Apps\Mon_AV"))
        self.assertEqual({p.key for p in items} >= {"npcap", "tor", "wireguard", "openvpn", "lhm", "vt"}, True)
        for p in items:
            self.assertTrue(p.url.startswith("https://"), p.key)
            self.assertTrue(p.why and p.steps, p.key)
        tor_steps = " ".join(next(p for p in items if p.key == "tor").steps)
        self.assertIn(r"C:\Apps\Mon_AV\tor\tor.exe", tor_steps)  # le guide donne le VRAI chemin

    def test_states_and_failing_detector(self):
        def boom():
            raise RuntimeError("x")
        items = [prereqs.Prereq("a", "A", "", "", "https://a", ["1"], lambda: "v1"),
                 prereqs.Prereq("b", "B", "", "", "https://b", ["1"], lambda: None),
                 prereqs.Prereq("c", "C", "", "", "https://c", ["1"], lambda: None, optional=True),
                 prereqs.Prereq("d", "D", "", "", "https://d", ["1"], boom)]
        states = [(s.prereq.key, s.state, s.detail) for s in prereqs.check_all(items)]
        self.assertEqual(states, [("a", "found", "v1"), ("b", "missing", ""), ("c", "optional", ""), ("d", "missing", "")])


class AppFolderTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.data = self.root / "data"
        self.env = mock.patch.dict(os.environ, {"SECSUITE_DATA_DIR": str(self.data)})
        self.env.start()
        self.dirs = mock.patch.object(config, "app_dirs", lambda: [self.root])
        self.dirs.start()

    def tearDown(self):
        self.dirs.stop()
        self.env.stop()
        self.tmp.cleanup()

    def test_tor_found_in_program_folder(self):
        (self.root / "tor").mkdir()
        exe = self.root / "tor" / "tor.exe"
        exe.write_bytes(b"MZ")
        with mock.patch("shutil.which", return_value=None):
            self.assertEqual(tor.find_tor(), exe)

    def test_vpn_folder_profiles_imported_once(self):
        (self.root / "vpn").mkdir()
        (self.root / "vpn" / "wg-Test 1.conf").write_text("[Interface]\nAddress = 10.0.0.2/32\n[Peer]\nEndpoint = 1.2.3.4:51820\n")
        (self.root / "vpn" / "notes.txt").write_text("x")
        self.assertEqual(vpn.sync_folder_profiles(), 1)
        self.assertEqual(vpn.sync_folder_profiles(), 0)
        names = [p.name for p in vpn.list_profiles()]
        self.assertEqual(names, ["wg-Test_1"])

    def test_env_next_to_program(self):
        (self.root / ".env").write_text("SECSUITE_TEST_KEY=abc\n")
        os.environ.pop("SECSUITE_TEST_KEY", None)
        try:
            self.assertEqual(config.env_path(), self.root / ".env")
            self.assertEqual(config.get_secret("SECSUITE_TEST_KEY"), "abc")
        finally:
            os.environ.pop("SECSUITE_TEST_KEY", None)


class AppDirsTests(unittest.TestCase):
    def test_frozen_exe_in_dist_looks_in_parents(self):
        with mock.patch.object(config, "FROZEN", True), \
                mock.patch.object(config.sys, "executable", r"C:\X\Mon_AV\prototype-python\dist\Mon_AV.exe"):
            dirs = config.app_dirs()
        self.assertEqual(dirs[:3], [Path(r"C:\X\Mon_AV\prototype-python\dist"), Path(r"C:\X\Mon_AV\prototype-python"),
                                    Path(r"C:\X\Mon_AV")])
        self.assertEqual(len(dirs), len(set(dirs)))


if __name__ == "__main__":
    unittest.main()


class SandboxTests(unittest.TestCase):
    def test_wsb_isolates_a_copy_read_only_without_network(self):
        from secsuite.system import sandbox
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "Downloads" / "suspect.exe"
            src.parent.mkdir()
            src.write_bytes(b"MZ")
            (src.parent / "autres-documents.pdf").write_bytes(b"%PDF")   # ne doit PAS être partagé
            wsb = sandbox.prepare(src, networking=False, autorun=True, root=Path(tmp) / "sb")
            xml = wsb.read_text(encoding="utf-8")
            shared = Path(xml.split("<HostFolder>")[1].split("</HostFolder>")[0])
            self.assertEqual(sorted(p.name for p in shared.iterdir()), ["suspect.exe"])
            self.assertIn("<ReadOnly>true</ReadOnly>", xml)
            self.assertIn("<Networking>Disable</Networking>", xml)
            self.assertIn("suspect.exe", xml.split("<Command>")[1])
            self.assertIn("<Networking>Default</Networking>", sandbox.wsb_config(r"C:\x", "a.exe", True, False))
