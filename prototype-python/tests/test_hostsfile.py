"""Tests de lecture/écriture du fichier hosts — sur un fichier TEMPORAIRE, jamais le vrai hosts système."""

import tempfile
import unittest
from pathlib import Path

from secsuite.system import hostsfile as H


class HostsFileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "hosts"
        self.addCleanup(self.tmp.cleanup)

    def test_read_missing_is_empty(self):
        self.assertEqual(H.read_hosts(self.path), "")

    def test_write_then_read_roundtrip_and_crlf(self):
        H.write_hosts("127.0.0.1 localhost\n0.0.0.0 ads.example\n", self.path)
        raw = self.path.read_bytes()
        self.assertIn(b"\r\n", raw)                 # fins de ligne Windows
        self.assertNotIn(b"\xef\xbb\xbf", raw[:3])   # pas de BOM
        self.assertIn("0.0.0.0 ads.example", H.read_hosts(self.path))

    def test_normalizes_mixed_line_endings(self):
        H.write_hosts("a\r\nb\nc\r", self.path)
        self.assertEqual(self.path.read_bytes(), b"a\r\nb\r\nc\r\n")

    def test_rejects_non_string_and_oversize(self):
        with self.assertRaises(ValueError):
            H.write_hosts(b"bytes", self.path)      # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            H.write_hosts("x" * (H.MAX_SIZE + 1), self.path)

    def test_default_path_is_system_hosts(self):
        p = str(H.hosts_path()).lower()
        self.assertTrue(p.endswith(r"system32\drivers\etc\hosts"))


if __name__ == "__main__":
    unittest.main()
