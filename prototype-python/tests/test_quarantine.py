import tempfile
import unittest
from pathlib import Path

from secsuite.quarantine import Quarantine, QuarantineError, delete_file

PAYLOAD = b"MZ\x90\x00 faux executable de test MARQUEUR-QUARANTAINE"


class QuarantineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.q = Quarantine(self.dir / "q")
        self.file = self.dir / "menace.exe"
        self.file.write_bytes(PAYLOAD)

    def tearDown(self):
        self.tmp.cleanup()

    def test_add_neutralizes_and_removes_original(self):
        item = self.q.add(self.file, "Test", "yara")
        self.assertFalse(self.file.exists())
        blob = (self.dir / "q" / f"{item.id}.qbin").read_bytes()
        self.assertNotIn(b"MARQUEUR-QUARANTAINE", blob)
        self.assertFalse(blob.startswith(b"MZ"))
        self.assertEqual([i.id for i in self.q.items()], [item.id])

    def test_export_copy_keeps_item_quarantined(self):
        item = self.q.add(self.file, "Test", "yara")
        copy = self.q.export_copy(item.id, self.dir / "sandbox" / "copie.exe")
        self.assertEqual(copy.read_bytes(), PAYLOAD)
        self.assertEqual([i.id for i in self.q.items()], [item.id])   # toujours en quarantaine
        self.assertFalse(self.file.exists())                          # l'original n'est pas restauré
        with self.assertRaises(QuarantineError):
            self.q.export_copy("inconnu", self.dir / "x")

    def test_restore(self):
        item = self.q.add(self.file)
        self.assertEqual(self.q.restore(item.id), self.file.resolve())
        self.assertEqual(self.file.read_bytes(), PAYLOAD)
        self.assertEqual(self.q.items(), [])

    def test_restore_refuses_overwrite(self):
        item = self.q.add(self.file)
        self.file.write_bytes(b"nouveau")
        with self.assertRaises(QuarantineError):
            self.q.restore(item.id)
        self.assertEqual(self.file.read_bytes(), b"nouveau")

    def test_delete(self):
        item = self.q.add(self.file)
        self.q.delete(item.id)
        self.assertEqual(self.q.items(), [])
        self.assertFalse((self.dir / "q" / f"{item.id}.qbin").exists())

    def test_tampered_blob_cannot_be_restored(self):
        item = self.q.add(self.file)
        blob = self.dir / "q" / f"{item.id}.qbin"
        data = bytearray(blob.read_bytes())
        data[0] ^= 1
        blob.write_bytes(bytes(data))
        with self.assertRaises(Exception):
            self.q.restore(item.id)

    def test_missing_file(self):
        with self.assertRaises(QuarantineError):
            self.q.add(self.dir / "absent.exe")

    def test_delete_readonly_file(self):
        import os, stat
        os.chmod(self.file, stat.S_IREAD)
        delete_file(self.file)
        self.assertFalse(self.file.exists())


if __name__ == "__main__":
    unittest.main()
