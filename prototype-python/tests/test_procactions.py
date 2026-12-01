"""Actions sur les processus (sur un processus enfant créé par le test) et tâches administrateur (sans UAC)."""

import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import psutil

from secsuite.pcinfo import procactions as A
from secsuite.system import elevated as E


def spawn():
    return subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])


class PureTests(unittest.TestCase):
    def test_tree_order_children_first(self):
        tree = {1: [2, 3], 2: [4], 3: [], 4: []}
        self.assertEqual(A.descendants_first(1, tree), [4, 2, 3, 1])
        self.assertEqual(A.descendants_first(9, {}), [9])

    def test_critical(self):
        for name in ("csrss.exe", "CSRSS.EXE", "wininit.exe", "lsass.exe"):
            self.assertTrue(A.is_critical(name))
        self.assertTrue(A.is_critical("", 4))
        self.assertFalse(A.is_critical("chrome.exe", 1234))

    def test_search_sends_only_the_name(self):
        self.assertEqual(A.search_url("svchost.exe"), "https://duckduckgo.com/?q=svchost.exe+process")


class ChildProcessTests(unittest.TestCase):
    def setUp(self):
        self.proc = spawn()
        self.p = psutil.Process(self.proc.pid)
        self.ct = self.p.create_time()

    def tearDown(self):
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait(timeout=10)

    def test_suspend_resume(self):
        A.suspend(self.proc.pid, create_time=self.ct)
        self.assertEqual(self.p.status(), psutil.STATUS_STOPPED)
        A.resume(self.proc.pid, create_time=self.ct)
        self.assertNotEqual(self.p.status(), psutil.STATUS_STOPPED)

    def test_priorities(self):
        A.set_priority(self.proc.pid, "below_normal", create_time=self.ct)
        self.assertEqual(A.get_priority(self.proc.pid), "below_normal")
        if os.name == "nt":
            A.set_io_priority(self.proc.pid, "low", create_time=self.ct)
            self.assertEqual(A.get_io_priority(self.proc.pid), "low")

    def test_affinity(self):
        A.set_affinity(self.proc.pid, [0], create_time=self.ct)
        self.assertEqual(A.get_affinity(self.proc.pid), [0])
        with self.assertRaises(ValueError):
            A.set_affinity(self.proc.pid, [], create_time=self.ct)

    def test_details(self):
        d = A.details(self.proc.pid, with_modules=False)
        self.assertEqual(d.pid, self.proc.pid)
        self.assertIn("time.sleep", d.cmdline)

    def test_pid_reuse_is_detected(self):
        with self.assertRaises(A.ProcessGone):
            A.terminate(self.proc.pid, create_time=self.ct - 100)
        self.assertIsNone(self.proc.poll())

    def test_terminate(self):
        A.terminate(self.proc.pid, create_time=self.ct)
        self.proc.wait(timeout=10)
        with self.assertRaises(A.ProcessGone):
            A.suspend(self.proc.pid, create_time=self.ct)

    @unittest.skipUnless(os.name == "nt", "Windows")
    def test_empty_working_set(self):
        self.assertGreaterEqual(A.empty_working_set(self.proc.pid, create_time=self.ct), 0)

    @unittest.skipUnless(os.name == "nt", "Windows")
    def test_dump(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "child.dmp")
            size = A.create_dump(self.proc.pid, path, full=False, create_time=self.ct)
            self.assertGreater(size, 0)
            with open(path, "rb") as f:
                self.assertEqual(f.read(4), b"MDMP")


class ElevatedTaskTests(unittest.TestCase):
    """L'invite UAC est remplacée par un lanceur qui exécute handle() dans ce processus."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env = mock.patch.dict(os.environ, {"SECSUITE_DATA_DIR": self.tmp.name})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def fake_runner(self, calls):
        def runner(program, params, workdir):
            args = [a.strip('"') for a in params.split('" "')]
            calls.append(args)
            return E.handle(["prog", *args[args.index(E.FLAG):]])
        return runner

    def test_roundtrip_and_error_reporting(self):
        calls = []
        with mock.patch.dict(E.TASKS, {"process": lambda p: p["pid"] * 2}):
            self.assertEqual(E.run_task("process", {"pid": 21}, runner=self.fake_runner(calls)), 42)
        with mock.patch.dict(E.TASKS, {"process": lambda p: (_ for _ in ()).throw(RuntimeError("refusé"))}):
            with self.assertRaisesRegex(E.TaskFailed, "refusé"):
                E.run_task("process", {}, runner=self.fake_runner(calls))
        self.assertEqual(list(E.tasks_dir().iterdir()), [])  # fichiers résultat supprimés

    def test_uac_refused(self):
        with self.assertRaises(E.ElevationCancelled):
            E.run_task("killswitch-off", {}, runner=lambda *a: None)

    def test_unknown_task_and_foreign_result_path(self):
        with self.assertRaises(ValueError):
            E.run_task("format-c", {})
        outside = Path(self.tmp.name) / "elsewhere.json"
        self.assertEqual(E.handle(["p", E.FLAG, "killswitch-off", E._encode({}), str(outside)]), 2)
        self.assertFalse(outside.exists())

    def test_process_task_on_child(self):
        proc = spawn()
        try:
            ct = psutil.Process(proc.pid).create_time()
            E.run_task("process", {"action": "priority", "value": "idle", "pid": proc.pid, "create_time": ct},
                       runner=self.fake_runner([]))
            self.assertEqual(A.get_priority(proc.pid), "idle")
            E.run_task("process", {"action": "terminate", "pid": proc.pid, "create_time": ct},
                       runner=self.fake_runner([]))
            proc.wait(timeout=10)
        finally:
            if proc.poll() is None:
                proc.kill()

    def test_vpn_profile_outside_folder_refused(self):
        with self.assertRaisesRegex(E.TaskFailed, "hors du dossier"):
            E.run_task("wireguard-up", {"path": r"C:\Windows\evil.conf"}, runner=self.fake_runner([]))


class ElevatedHardeningTests(unittest.TestCase):
    """Liste blanche, validation des paramètres, erreurs typées, délais. Aucune vraie élévation."""

    setUp, tearDown, fake_runner = ElevatedTaskTests.setUp, ElevatedTaskTests.tearDown, ElevatedTaskTests.fake_runner

    def call(self, name, params):
        return E.run_task(name, params, runner=self.fake_runner([]))

    def test_whitelist_is_closed(self):
        self.assertEqual(set(E.TASKS), {
            "killswitch-on", "killswitch-off", "block-program", "unblock-program", "set-program-enabled",
            "allow-inbound", "dns-sink", "privacy-device", "wireguard-up", "wireguard-down", "autostart-admin-on",
            "autostart-admin-off", "enable-sandbox", "threat", "process", "mac-apply", "mac-factory", "mac-restore",
            "mac-restore-all", "write-hosts", "service-control", "fw-rule"})
        for name in E.TASKS:
            self.assertFalse(any(w in name for w in ("cmd", "exec", "shell", "run", "script")), name)

    def test_original_error_class_is_raised_in_ui(self):
        with mock.patch.dict(E.TASKS, {"process": lambda p: (_ for _ in ()).throw(A.ProtectedProcess("csrss"))}):
            with self.assertRaises(A.ProtectedProcess):
                self.call("process", {})
        from secsuite.network.macchanger import MacNotApplied
        with mock.patch.dict(E.TASKS, {"mac-apply": lambda p: (_ for _ in ()).throw(MacNotApplied("ignorée"))}):
            with self.assertRaisesRegex(MacNotApplied, "ignorée"):
                self.call("mac-apply", {})

    def test_unknown_error_class_stays_taskfailed_with_kind(self):
        with mock.patch.dict(E.TASKS, {"process": lambda p: (_ for _ in ()).throw(KeyError("x"))}):
            with self.assertRaises(E.TaskFailed) as ctx:
                self.call("process", {})
        self.assertEqual(ctx.exception.kind, "invalid")
        self.assertEqual(ctx.exception.type_name, "KeyError")

    def test_values_are_json(self):
        import dataclasses

        @dataclasses.dataclass
        class D:
            a: int
            p: Path
        with mock.patch.dict(E.TASKS, {"mac-restore-all": lambda p: (["Wi-Fi"], ()), "process": lambda p: D(1, Path("x"))}):
            self.assertEqual(self.call("mac-restore-all", {}), [["Wi-Fi"], []])
            self.assertEqual(self.call("process", {}), {"a": 1, "p": "x"})

    def test_killswitch_params_validated(self):
        with self.assertRaisesRegex(E.TaskFailed, "inattendu"):
            self.call("killswitch-on", {"mode": "vpn", "kwargs": {"endpoint": "1.2.3.4:5", "evil": "x"}})
        with self.assertRaises(E.TaskFailed):
            self.call("killswitch-on", {"mode": "rm -rf", "kwargs": {}})
        with self.assertRaisesRegex(E.TaskFailed, "absolu"):
            self.call("killswitch-on", {"mode": "tor", "kwargs": {"tor_program": "tor.exe"}})
        with self.assertRaisesRegex(E.TaskFailed, "inattendu"):
            self.call("killswitch-off", {"x": 1})

    def test_program_paths_validated(self):
        for bad in ("notepad.exe", r"C:\x\script.bat", 'C:\\a.exe" dir=in', "C:\\a\nb.exe"):
            with self.assertRaises(E.TaskFailed, msg=bad) as ctx:
                self.call("block-program", {"program": bad})
            self.assertEqual(ctx.exception.kind, "invalid", bad)
        with self.assertRaises(E.TaskFailed) as ctx:
            self.call("block-program", {"program": r"C:\nexiste\pas.exe"})
        self.assertEqual(ctx.exception.kind, "missing")
        seen = []
        with mock.patch("secsuite.system.elevated._firewall") as fw:
            fw.return_value.unblock_program.side_effect = lambda prog, direction: seen.append((prog, direction))
            self.call("unblock-program", {"program": r"C:\supprimé\app.exe"})   # absent : déblocage permis
        self.assertEqual(seen, [(r"C:\supprimé\app.exe", "both")])

    def test_process_pid_and_dump_path_validated(self):
        for pid in (0, 4, -1):
            with self.assertRaisesRegex(E.TaskFailed, "PID"):
                self.call("process", {"action": "terminate", "pid": pid})
        windir = os.environ.get("SystemRoot", r"C:\Windows")
        with self.assertRaisesRegex(E.TaskFailed, "système"):
            self.call("process", {"action": "dump", "pid": os.getpid(), "path": os.path.join(windir, "x.dmp")})
        with self.assertRaisesRegex(E.TaskFailed, ".dmp"):
            self.call("process", {"action": "dump", "pid": os.getpid(), "path": os.path.join(self.tmp.name, "x.exe")})
        with self.assertRaisesRegex(E.TaskFailed, "inattendu"):
            self.call("process", {"action": "terminate", "pid": 1234, "command": "x"})

    def test_timeout_and_missing_result(self):
        with self.assertRaises(E.TaskTimeout):
            E.run_task("killswitch-off", {}, runner=lambda *a: E.STILL_ACTIVE)
        with self.assertRaises(E.TaskFailed) as ctx:
            E.run_task("killswitch-off", {}, runner=lambda *a: 1)
        self.assertEqual(ctx.exception.kind, "no_result")
        self.assertEqual(E.task_timeout("enable-sandbox"), E.TASK_TIMEOUT_S["enable-sandbox"])
        self.assertGreater(E.task_timeout("enable-sandbox"), 900)   # dism dure plus que l'ancien délai de 5 min

    def test_params_too_large_and_bad_result_name(self):
        with self.assertRaises(ValueError):
            E.run_task("process", {"x": "a" * 40_000}, runner=lambda *a: 0)
        bad = E.tasks_dir() / "r.txt"
        self.assertEqual(E.handle(["p", E.FLAG, "killswitch-off", E._encode({}), str(bad)]), 2)
        self.assertEqual(E.handle(["p", E.FLAG, "killswitch-off"]), 2)   # arguments tronqués
        self.assertFalse(bad.exists())

    def test_mac_adapter_found_by_guid_never_by_subkey(self):
        from secsuite.network import macchanger as MAC
        a = MAC.Adapter("0007", "{GUID-A}", "Intel", "Wi-Fi", "AA-BB-CC-DD-EE-FF", None, None, True, True, True)
        applied = []
        with mock.patch.object(MAC, "list_adapters", return_value=[a]), \
                mock.patch.object(MAC, "apply_mac", side_effect=lambda ad, mac, restart: applied.append((ad, mac))):
            self.call("mac-apply", {"instance_id": "{guid-a}", "mac": "02-11-22-33-44-55"})
            with self.assertRaisesRegex(E.TaskFailed, "inattendu"):
                self.call("mac-apply", {"instance_id": "{GUID-A}", "mac": "02-11-22-33-44-55", "reg_subkey": "0001"})
            with self.assertRaises(E.TaskFailed) as ctx:
                self.call("mac-apply", {"instance_id": "{AUTRE}", "mac": "02-11-22-33-44-55"})
            self.assertEqual(ctx.exception.kind, "missing")
        self.assertEqual(applied[0][0].reg_subkey, "0007")
        self.assertEqual(applied[0][1], bytes.fromhex("021122334455"))

    def test_mac_backup_entry_is_revalidated(self):
        from secsuite.network import macchanger as MAC
        a = MAC.Adapter("0007", "{GUID-A}", "Intel", "Ethernet", None, None, None, True, True)
        with mock.patch.object(MAC, "list_adapters", return_value=[a]):
            safe = E._safe_entry({"instance_id": "{GUID-A}", "reg_subkey": "0001\\..\\evil",
                                  "connection_name": "x", "original_registry_value": "02aabbccddee"})
            self.assertEqual(safe["reg_subkey"], "0007")
            self.assertEqual(safe["original_registry_value"], "02AABBCCDDEE")
            with self.assertRaises(ValueError):
                E._safe_entry({"instance_id": "{GUID-A}", "original_registry_value": "pas une mac"})


class ElevateUiHelpersTests(unittest.TestCase):
    def test_describe_error(self):
        from secsuite.ui.elevate import describe_error
        self.assertEqual(describe_error(E.ElevationCancelled("x"))[1], "warn")
        msg, state = describe_error(E.TaskFailed("chemin", "invalid"))
        self.assertIn("chemin", msg)
        self.assertEqual(state, "warn")
        self.assertEqual(describe_error(E.TaskFailed("boom"))[1], "danger")
        self.assertEqual(describe_error(E.TaskTimeout("lent"))[0], "lent")

    def test_uac_prompts_are_serialized(self):
        import threading
        import time
        from secsuite.ui import elevate
        active, peak = [0], [0]

        def fake(task, params):
            active[0] += 1
            peak[0] = max(peak[0], active[0])
            time.sleep(0.05)
            active[0] -= 1
            return task
        with mock.patch.object(elevate, "run_task", side_effect=fake):
            threads = [threading.Thread(target=elevate.run_serialized, args=("killswitch-off", {})) for _ in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        self.assertEqual(peak[0], 1)


if __name__ == "__main__":
    unittest.main()
