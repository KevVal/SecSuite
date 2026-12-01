"""Sandbox : règles d'analyse (événements fabriqués), Windows Sandbox (configuration, script, lecture du journal
non fiable) et exécution AppContainer RÉELLE avec des scripts inoffensifs (Windows)."""

import json
import os
import socket
import tempfile
import threading
import time
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest import mock

from secsuite.sandbox import guest, report as R


def ev(kind, **kw):
    return {"t": 1.0, "type": kind, **kw}


class RuleTests(unittest.TestCase):
    def level(self, events, target="x.exe"):
        return R.build_report("test", target, events).level

    def test_touched_groups_real_activity(self):
        rep = R.build_report("test", "x.exe", [
            ev("file", op="created", path="C:\\Users\\Public\\drop.exe"),
            ev("file", op="created", path="C:\\Users\\Public\\drop.exe"),            # dédoublonné
            ev("autorun", where="HKCU\\...\\Run", name="Evil"),
            ev("network", remote="1.2.3.4", port=443),
            ev("process", name="drop.exe", cmd="drop.exe"),
        ])
        t = rep.touched()
        self.assertEqual(t["files"], ["created: C:\\Users\\Public\\drop.exe"])
        self.assertIn("HKCU\\...\\Run → Evil", t["registry"])
        self.assertIn("1.2.3.4:443", t["network"])
        self.assertIn("drop.exe", t["processes"])
        self.assertIn("touched", json.loads(rep.to_json()))

    def test_benign_run_is_not_called_clean(self):
        rep = R.build_report("test", "x.exe", [ev("process", name="x.exe", cmd="x.exe"), ev("info", text="end")])
        state, msg = rep.verdict()
        self.assertEqual((rep.level, state), ("info", "ok"))
        self.assertIn("garantie", msg)

    def test_persistence_and_obfuscation(self):
        self.assertEqual(self.level([ev("autorun", where="HKCU:\\…\\Run", name="upd", value="C:\\x.exe")]), "high")
        self.assertEqual(self.level([ev("task", name="\\Updater")]), "high")
        self.assertEqual(self.level([ev("process", name="powershell.exe",
                                        cmd="powershell -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA")]), "high")
        self.assertEqual(self.level([ev("process", name="cmd.exe", cmd="cmd /c dir")]), "medium")
        # l'échantillon lui-même (ex. un .bat lancé par cmd.exe) n'est pas « un outil système lancé »
        self.assertEqual(self.level([ev("process", name="cmd.exe", cmd="cmd /c x.bat")], target="cmd.exe"), "info")

    def test_blocked_persistence_attempt_still_counts(self):
        cmd = r"reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v Essai /d x /f"
        self.assertEqual(self.level([ev("process", name="reg.exe", cmd=cmd)]), "high")
        self.assertEqual(self.level([ev("process", name="schtasks.exe", cmd="schtasks /create /tn upd /tr x")]), "high")

    def test_interpreter_of_the_sample_is_expected(self):
        run_bat = ev("process", name="cmd.exe", cmd=r"C:\Windows\System32\cmd.exe /d /c call C:\…\essai.bat")
        self.assertEqual(self.level([run_bat], target=r"C:\Users\u\Downloads\essai.bat"), "info")
        renamed = ev("process", name="cmd.exe", cmd=r"cmd.exe /d /c call C:\…\Facture_1.bat")
        self.assertEqual(self.level([renamed], target=r"C:\Users\u\Downloads\Facture (1).bat"), "info")
        other = ev("process", name="cmd.exe", cmd="cmd.exe /c whoami")
        self.assertEqual(self.level([run_bat, other], target="essai.bat"), "medium")

    def test_ransomware_signs(self):
        self.assertEqual(self.level([ev("process", name="vssadmin.exe", cmd="vssadmin.exe Delete Shadows /All /Quiet")]),
                         "critical")
        self.assertEqual(self.level([ev("file", op="created", path="C:\\Users\\u\\Desktop\\HOW_TO_DECRYPT.txt")]), "critical")
        mass = [ev("file", op="renamed", path=f"C:\\Users\\u\\Documents\\f{i}.docx.locked") for i in range(60)]
        rep = R.build_report("test", "x.exe", mass)
        self.assertEqual(rep.level, "critical")
        self.assertIn("60", rep.findings[0].title)
        logs = [ev("file", op="modified", path=f"C:\\Temp\\f{i}.log") for i in range(60)]
        self.assertEqual(self.level(logs), "high")    # beaucoup d'écritures de journaux : élevé, pas critique

    def test_exfiltration_and_drop(self):
        self.assertEqual(self.level([ev("network", name="x.exe", remote="discord.com", port=443)]), "high")
        self.assertEqual(self.level([ev("network", name="x.exe", remote="203.0.113.9", port=443)]), "info")
        self.assertEqual(self.level([ev("file", op="created", path="C:\\Users\\u\\AppData\\Roaming\\svc.exe")]), "medium")

    def test_untrusted_log_is_bounded(self):
        self.assertIsNone(R.clean_event({"type": "exec", "cmd": "calc"}))
        self.assertIsNone(R.clean_event(["process"]))
        e = R.clean_event({"type": "process", "pid": "12", "name": "a" * 9999, "t": 1e12, "evil": {"x": 1}})
        self.assertEqual((e["pid"], len(e["name"]), e["t"]), (12, 2000, 86400.0))
        self.assertNotIn("evil", e)
        with tempfile.TemporaryDirectory() as d:
            log = Path(d) / "events.jsonl"
            lines = [json.dumps(ev("process", name="a.exe")), "{pas du json", json.dumps({"type": "nope"}),
                     json.dumps(ev("task", name="\\T"))]
            log.write_text("\n".join(lines), encoding="utf-8-sig")       # BOM comme PowerShell 5.1
            events, truncated = R.load_events(log)
            self.assertEqual([x["type"] for x in events], ["process", "task"])
            self.assertFalse(truncated)
            with mock.patch.object(R, "MAX_LOG_BYTES", 50):
                _, truncated = R.load_events(log)
            self.assertTrue(truncated)
            self.assertEqual(R.load_events(Path(d) / "absent.jsonl"), ([], False))

    def test_report_saved_as_json(self):
        rep = R.build_report("appcontainer", "C:\\x.exe", [ev("task", name="\\T")])
        with tempfile.TemporaryDirectory() as d:
            p = R.save_report(rep, Path(d))
            data = json.loads(p.read_text(encoding="utf-8"))
        self.assertEqual((data["level"], data["engine"]), ("high", "appcontainer"))
        self.assertTrue(R.describe(ev("process", name="a.exe", pid=3, cmd="a")).startswith("[   1.0 s]"))


class WindowsSandboxConfigTests(unittest.TestCase):
    def test_safe_name(self):
        self.assertEqual(guest.safe_name("Facture été 2026 (1).PDF.exe"), "Facture_t_2026_1_.PDF.exe")
        self.assertEqual(guest.safe_name('a" & calc.bat'), "a_calc.bat")
        self.assertEqual(guest.safe_name("....exe"), "echantillon.exe")

    def test_prepare_and_config(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "setup (1).exe"
            src.write_bytes(b"MZ fake")
            s = guest.prepare(src, seconds=5, networking=False, root=Path(d) / "sb")
            root = ET.fromstring(s.wsb.read_text(encoding="utf-8"))
            self.assertEqual(root.findtext("Networking"), "Disable")
            self.assertEqual(root.findtext("ClipboardRedirection"), "Disable")
            folders = root.findall("MappedFolders/MappedFolder")
            self.assertEqual([f.findtext("ReadOnly") for f in folders], ["true", "false"])   # entrée RO, rapport RW
            self.assertEqual(Path(folders[1].findtext("HostFolder")), s.out_dir)
            cmd = root.findtext("LogonCommand/Command")
            self.assertIn(r"\Analyse\monitor.ps1", cmd)
            self.assertIn('-Target "setup_1.exe"', cmd)
            self.assertIn(f"-Seconds {guest.MIN_SECONDS}", cmd)                              # borné
            entree = s.wsb.with_suffix("") / "entree"
            self.assertEqual(sorted(p.name for p in entree.iterdir()), ["monitor.ps1", "setup_1.exe"])
            self.assertTrue((entree / "monitor.ps1").read_bytes().startswith(b"\xef\xbb\xbf"))
            self.assertEqual(list(s.out_dir.iterdir()), [])
            self.assertFalse(s.finished)
            (s.out_dir / "events.jsonl").write_text(json.dumps(ev("task", name="\\T")), encoding="utf-8")
            (s.out_dir / "done.json").write_text("{}", encoding="utf-8")
            self.assertTrue(s.finished)
            self.assertEqual(len(s.collect()[0]), 1)
            s.cleanup()
            self.assertFalse(s.out_dir.exists())

    def test_monitor_script_writes_only_reports(self):
        ps = guest.MONITOR_PS1.lower()
        for forbidden in ("invoke-webrequest", "net.webclient", "downloadstring", "start-bitstransfer", "remove-item"):
            self.assertNotIn(forbidden, ps)
        self.assertIn("done.json", ps)
        self.assertIn("filesystemwatcher", ps)
        self.assertIn("\\desktop\\rapport", ps)


@unittest.skipUnless(os.name == "nt", "AppContainer : Windows uniquement")
class AppContainerTests(unittest.TestCase):
    """Exécutions RÉELLES de scripts inoffensifs : le conteneur doit bloquer réseau et fichiers personnels."""

    def setUp(self):
        from secsuite.sandbox import appcontainer
        self.ac = appcontainer
        self.tmp = tempfile.TemporaryDirectory()            # dans %TEMP% de l'utilisateur : interdit au conteneur
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_network_and_personal_files_are_blocked(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        srv.settimeout(0.3)
        port = srv.getsockname()[1]
        hits = []
        done = threading.Event()

        def accept():
            while not done.is_set():
                try:
                    c, _ = srv.accept()
                    hits.append(1)
                    c.close()
                except OSError:
                    pass
        threading.Thread(target=accept, daemon=True).start()
        curl = Path(os.environ["SystemRoot"]) / "System32" / "curl.exe"
        if not curl.is_file():
            self.skipTest("curl.exe absent")
        # témoin : HORS conteneur, la connexion aboutit (sinon le test ne prouverait rien)
        import subprocess
        subprocess.run([str(curl), "-s", "-m", "3", f"http://127.0.0.1:{port}/"], capture_output=True)
        time.sleep(0.5)
        self.assertTrue(hits, "le serveur témoin n'a rien reçu hors conteneur")
        hits.clear()

        secret = self.dir / "secret.txt"
        secret.write_text("DONNEE-PERSONNELLE", encoding="utf-8")
        outside = self.dir / "ecrit_hors_conteneur.txt"
        bat = self.dir / "essai.bat"
        bat.write_text("\r\n".join([
            "@echo off",
            "echo OK-ECRITURE> sortie.txt",
            f'echo INTRUSION> "{outside}"',
            f'type "{secret}"> fuite.txt',
            f'"{curl}" -s -m 3 http://127.0.0.1:{port}/ > reseau.txt 2>&1',
        ]), encoding="ascii")
        events = []
        rep = self.ac.run(bat, seconds=30, on_event=events.append)
        done.set()
        srv.close()
        names = {e.get("name", "").lower() for e in rep.events if e["type"] == "process"}
        self.assertIn("cmd.exe", names)
        self.assertIn("curl.exe", names)
        files = {Path(e["path"]).name: e.get("size") for e in rep.events if e["type"] == "file"}
        self.assertGreater(files.get("sortie.txt", 0), 0, "le dossier de travail doit rester accessible en écriture")
        self.assertEqual(files.get("fuite.txt", 0), 0, "le conteneur a pu lire un fichier personnel")
        self.assertFalse(outside.exists(), "le conteneur a pu écrire hors de ses dossiers")
        self.assertEqual(hits, [], "le conteneur a pu ouvrir une connexion réseau")
        self.assertTrue(any("terminé" in e.get("text", "") for e in rep.events if e["type"] == "info"))
        self.assertEqual(events, rep.events)                           # journal en direct = rapport
        # le profil et son dossier (échantillon, fichiers déposés) sont supprimés
        packages = Path(os.environ["LOCALAPPDATA"]) / "Packages"
        self.assertEqual([d for d in packages.glob(f"securitysuiteaio.sandbox.{os.getpid()}.*")], [])

    def test_timeout_kills_everything(self):
        ps1 = self.dir / "attente.ps1"
        ps1.write_text("Start-Process cmd.exe -ArgumentList '/c ping -n 60 127.0.0.1 >nul'\r\nStart-Sleep -Seconds 60",
                       encoding="ascii")
        t0 = time.monotonic()
        rep = self.ac.run(ps1, seconds=5)
        self.assertLess(time.monotonic() - t0, 25)
        self.assertTrue(any("Délai" in e.get("text", "") for e in rep.events if e["type"] == "info"))
        import psutil
        pids = [e["pid"] for e in rep.events if e["type"] == "process"]
        time.sleep(0.5)
        self.assertFalse([p for p in pids if psutil.pid_exists(p) and _same_start(p, rep.started)],
                         "des processus du conteneur ont survécu")

    def test_unsupported_types_are_refused(self):
        doc = self.dir / "doc.pdf"
        doc.write_bytes(b"%PDF")
        with self.assertRaises(self.ac.UnsupportedFile):
            self.ac.run(doc, seconds=5)


def _same_start(pid: int, started: float) -> bool:
    """Le PID appartient-il encore au processus lancé par le test (et pas à un autre qui aurait repris le numéro) ?"""
    import psutil
    try:
        return psutil.Process(pid).create_time() >= started - 1
    except psutil.Error:
        return False


if __name__ == "__main__":
    unittest.main()
