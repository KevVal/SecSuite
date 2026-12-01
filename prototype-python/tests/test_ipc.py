"""Canal IPC vers le core-engine : trames, règle de confiance, et bout en bout avec le binaire Rust s'il est compilé
(core-engine/target/debug/secsuite-core.exe ; sinon les tests de bout en bout sont ignorés)."""

import io
import json
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from secsuite.ipc import CoreClient, CoreRefused, CoreUnavailable, read_frame, request_bytes, trusted_server, write_frame

CORE = Path(__file__).resolve().parents[2] / "core-engine/target/debug/secsuite-core.exe"


class FrameTests(unittest.TestCase):
    def test_roundtrip_and_limits(self):
        buf = io.BytesIO()
        write_frame(buf, b'{"a":1}')
        write_frame(buf, b"")
        buf.seek(0)
        self.assertEqual(read_frame(buf), b'{"a":1}')
        self.assertEqual(read_frame(buf), b"")
        with self.assertRaises(CoreUnavailable):
            read_frame(buf)                                        # fin de flux
        with self.assertRaises(CoreUnavailable):
            read_frame(io.BytesIO((2**31).to_bytes(4, "little")))  # trame annoncée trop grande
        req = json.loads(request_bytes(3, "core.ping", {}))
        self.assertEqual(req, {"v": 1, "id": 3, "action": "core.ping", "params": {}})

    def test_server_trust_rule(self):
        me = "S-1-5-21-1-2-3-1001"
        self.assertTrue(trusted_server("S-1-5-18", False, me, False))           # SYSTEM
        self.assertTrue(trusted_server("S-1-5-21-9", True, me, False))          # administrateur élevé
        self.assertFalse(trusted_server(me, False, me, False))                  # même utilisateur, non élevé
        self.assertTrue(trusted_server(me, False, me, True))                    # … seulement en mode dév
        self.assertFalse(trusted_server("S-1-5-21-9", False, me, True))         # autre utilisateur : jamais


@unittest.skipUnless(os.name == "nt" and CORE.is_file(), "binaire secsuite-core non compilé (cargo build -p ipc)")
class EndToEndTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.pipe = rf"\\.\pipe\SecuritySuiteAIO.pytest.{os.getpid()}.{time.time_ns()}"
        self.proc = subprocess.Popen([str(CORE), "--pipe", self.pipe, "--dev", "--data", self.tmp.name],
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        line = self.proc.stdout.readline()
        self.assertEqual(line.strip(), f"READY {self.pipe}", self.proc.stderr.read() if not line else line)

    def tearDown(self):
        self.proc.kill()
        self.proc.wait(timeout=10)
        self.proc.stdout.close()
        self.proc.stderr.close()
        self.tmp.cleanup()

    def test_python_client_talks_to_rust_core(self):
        f = Path(self.tmp.name) / "x.bin"
        f.write_bytes(b"hello world")
        with CoreClient.connect(self.pipe, allow_unelevated_server=True) as core:
            self.assertEqual(core.server_pid, self.proc.pid)
            self.assertIn("scanner.scan_file", core.hello["actions"])
            self.assertTrue(core.call("core.ping")["pong"])
            self.assertEqual(core.call("scanner.hash_file", path=str(f))["sha256"],
                             "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9")
            res = core.call("scanner.scan_file", path=str(f))
            self.assertEqual((res["verdict"], res["source"]), ("unknown", "signatures"))
            with self.assertRaises(CoreRefused) as ctx:
                core.call("system.exec", cmd="calc.exe")
            self.assertEqual(ctx.exception.code, "unknown_action")
            with self.assertRaises(CoreRefused) as ctx:
                core.call("scanner.scan_file", path="relatif.exe")
            self.assertEqual(ctx.exception.code, "invalid_params")
            with self.assertRaises(CoreRefused) as ctx:
                core.call("core.ping", cmd="x")
            self.assertEqual(ctx.exception.code, "invalid_params")

    def test_unelevated_server_refused_by_default(self):
        from secsuite.ipc.client import current_identity
        if current_identity()[1]:
            self.skipTest("tests lancés en administrateur : le serveur est élevé")
        with self.assertRaises(CoreUnavailable) as ctx:
            CoreClient.connect(self.pipe)
        self.assertIn("non fiable", str(ctx.exception))

    # Pas de test « GENERIC_WRITE refusé » ici : en mode --dev, le serveur tourne sous NOTRE compte, qui a
    # forcément le contrôle total du tube. Cette propriété (droits clients sans création d'instance) est
    # vérifiée par core-engine/ipc/tests/e2e.rs::client_rights_cannot_create_pipe_instances.

    def test_missing_service_is_unavailable(self):
        with self.assertRaises(CoreUnavailable):
            CoreClient.connect(self.pipe + ".absent", allow_unelevated_server=True, timeout=0.2)


if __name__ == "__main__":
    unittest.main()
