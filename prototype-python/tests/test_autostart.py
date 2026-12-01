"""Démarrage automatique : commande enregistrée et clé Run, avec un faux registre (jamais le vrai)."""

import tempfile
import unittest
from pathlib import Path

from secsuite.system import autostart


class FakeReg:
    HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_SZ = "HKCU", 1, 2, 1

    def __init__(self):
        self.values: dict[str, str] = {}
        self.opened: list[str] = []

    class _Key:
        def __init__(self, reg, path):
            self.reg, self.path = reg, path

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def OpenKey(self, root, path, res, access):
        assert root == "HKCU", "jamais HKLM : l'interface ne doit pas tourner en administrateur"
        self.opened.append(path)
        return self._Key(self, path)

    CreateKeyEx = OpenKey

    def QueryValueEx(self, key, name):
        if name not in self.values:
            raise FileNotFoundError(name)
        return self.values[name], 1

    def SetValueEx(self, key, name, res, kind, value):
        self.values[name] = value

    def DeleteValue(self, key, name):
        if name not in self.values:
            raise FileNotFoundError(name)
        del self.values[name]


class AutostartTests(unittest.TestCase):
    def test_enable_disable_round_trip(self):
        reg = FakeReg()
        self.assertFalse(autostart.is_enabled(reg))
        cmd = autostart.enable('"C:\\py\\pythonw.exe" "C:\\app\\run_gui.py" --minimized', reg)
        self.assertTrue(autostart.is_enabled(reg))
        self.assertEqual(autostart.current_command(reg), cmd)
        self.assertEqual(set(reg.opened), {autostart.RUN_KEY})
        autostart.disable(reg)
        self.assertFalse(autostart.is_enabled(reg))
        autostart.disable(reg)  # déjà désactivé : pas d'erreur

    def test_command_uses_pythonw_and_minimized(self):
        with tempfile.TemporaryDirectory() as d:
            py = Path(d) / "python.exe"
            py.write_bytes(b"")
            (Path(d) / "pythonw.exe").write_bytes(b"")
            cmd = autostart.launch_command(Path("C:/app dir/run_gui.py"), py)
        self.assertIn("pythonw.exe", cmd)  # pas de fenêtre console à l'ouverture de session
        self.assertIn('"C:\\app dir\\run_gui.py"', cmd.replace("/", "\\"))  # chemin avec espace entre guillemets
        self.assertTrue(cmd.endswith(autostart.MINIMIZED_FLAG))

    def test_command_keeps_python_without_pythonw(self):
        with tempfile.TemporaryDirectory() as d:
            py = Path(d) / "python.exe"
            py.write_bytes(b"")
            self.assertIn("python.exe", autostart.launch_command(Path("run_gui.py"), py))

    def test_started_minimized(self):
        self.assertTrue(autostart.started_minimized(["run_gui.py", "--minimized"]))
        self.assertFalse(autostart.started_minimized(["run_gui.py"]))


if __name__ == "__main__":
    unittest.main()


class AdminTaskTests(unittest.TestCase):
    """Option « Toujours lancer en administrateur » : schtasks factice, faux registre."""

    def test_xml_definition(self):
        xml = autostart.task_xml(r"PC\emili", r"C:\Python\pythonw.exe", r'"C:\app\run_gui.py" --minimized')
        self.assertIn("<RunLevel>HighestAvailable</RunLevel>", xml)
        self.assertIn(r"<UserId>PC\emili</UserId>", xml)
        self.assertIn("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>", xml)       # jamais arrêtée après 72 h
        self.assertIn("<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>", xml)
        self.assertIn(r"<WorkingDirectory>C:\app</WorkingDirectory>", xml)

    def test_enable_creates_task_and_removes_run_key(self):
        reg, calls = FakeReg(), []
        reg.values[autostart.VALUE_NAME] = "old"

        def runner(cmd):
            calls.append(cmd)
            if "/XML" in cmd:
                text = Path(cmd[cmd.index("/XML") + 1]).read_text(encoding="utf-16")
                self.assertIn("HighestAvailable", text)
            return 0, ""
        autostart.enable_admin_task(runner, user=r"PC\u", reg=reg)
        self.assertEqual(calls[0][:4], ["schtasks", "/Create", "/TN", autostart.TASK_NAME])
        self.assertNotIn(autostart.VALUE_NAME, reg.values)   # pas de double lancement

    def test_disable_and_errors(self):
        calls = []
        autostart.disable_admin_task(lambda c: (calls.append(c), (0, ""))[1])
        self.assertEqual(calls[-1][:2], ["schtasks", "/Delete"])
        with self.assertRaises(OSError):
            autostart.enable_admin_task(lambda c: (1, "Accès refusé"), user="u", reg=FakeReg())

    def test_wants_admin(self):
        from secsuite.ui.app import NO_ELEVATE, wants_admin
        self.assertFalse(wants_admin({}, False, []))                       # désactivé par défaut
        self.assertTrue(wants_admin({"always_admin": True}, False, []))
        self.assertFalse(wants_admin({"always_admin": True}, True, []))     # déjà administrateur
        self.assertFalse(wants_admin({"always_admin": True}, False, [NO_ELEVATE]))
