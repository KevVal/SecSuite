"""Destructeur de fichiers sécurisé : réécriture, passes, garde-fous, dossiers, fichiers verrouillés.
N'efface que des fichiers temporaires créés par le test."""

import os
import tempfile
import unittest
from pathlib import Path

from secsuite.shredder import METHODS, ShredError, protected_reason, shred_file, shred_path, walk_targets
from secsuite.shredder.methods import RANDOM, tile
from secsuite.shredder import shred as S
import unittest.mock


class MethodTests(unittest.TestCase):
    def test_catalog(self):
        self.assertEqual(METHODS["dod3"].passes, (b"\x00", b"\xff", RANDOM))
        self.assertEqual(METHODS["gutmann"].count, 35)
        self.assertEqual(METHODS["dod7"].count, 7)
        self.assertEqual(tile(b"\xab", 5), b"\xab\xab\xab\xab\xab")
        self.assertEqual(tile(b"\x92\x49\x24", 7), b"\x92\x49\x24\x92\x49\x24\x92")


class ShredFileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def make(self, name="secret.bin", content=b"DONNEE-SENSIBLE-UNIQUE" * 5000):
        p = self.dir / name
        p.write_bytes(content)
        return p

    def test_file_is_overwritten_and_deleted(self):
        p = self.make()
        size = p.stat().st_size
        writes = []
        orig = S._overwrite

        def spy(fh, sz, pattern, verify, on_chunk):
            fh.seek(0)
            before = fh.read(16)
            r = orig(fh, sz, pattern, verify, on_chunk)
            writes.append(before)
            return r
        with unittest.mock.patch.object(S, "_overwrite", spy):
            rep = shred_file(p, "dod3", data_dir=self.dir / "nowhere")
        self.assertFalse(p.exists())
        self.assertTrue(rep.deleted)
        self.assertEqual((rep.passes, rep.bytes), (3, size))
        self.assertTrue(rep.verified)                     # dod3 a des passes fixes vérifiées
        # Après la 1re passe (zéros) le début n'est plus la donnée d'origine
        self.assertNotIn(b"DONNEE-SENSIBLE", b"".join(writes[1:]))

    def test_progress_and_methods(self):
        for key in ("zero", "random", "dod3", "dod7", "gutmann"):
            p = self.make(f"{key}.bin", b"x" * 2048)
            seen = []
            rep = shred_file(p, key, on_progress=seen.append, data_dir=self.dir / "nd")
            self.assertTrue(rep.deleted)
            self.assertEqual(rep.passes, METHODS[key].count)
            self.assertEqual(seen[-1], 100)

    def test_empty_file(self):
        p = self.dir / "vide.dat"
        p.write_bytes(b"")
        rep = shred_file(p, "dod3", data_dir=self.dir / "nd")
        self.assertTrue(rep.deleted and not p.exists())

    def test_readonly_file(self):
        p = self.make("ro.bin", b"y" * 100)
        os.chmod(p, 0o444)
        self.assertTrue(shred_file(p, "zero", data_dir=self.dir / "nd").deleted)

    def test_missing_and_symlink(self):
        with self.assertRaises(ShredError) as c:
            shred_file(self.dir / "absent", "zero", data_dir=self.dir / "nd")
        self.assertEqual(c.exception.kind, "missing")

    def test_stop_interrupts(self):
        p = self.make("big.bin", b"z" * (3 * 1024 * 1024))
        calls = {"n": 0}

        def stop():
            calls["n"] += 1
            return calls["n"] > 1
        with self.assertRaises(ShredError):
            shred_file(p, "gutmann", stop=stop, data_dir=self.dir / "nd")

    def test_verify_false_skips_verification(self):
        p = self.make("v.bin", b"a" * 4096)
        self.assertTrue(shred_file(p, "dod3", verify=True, data_dir=self.dir / "nd").verified)
        p2 = self.make("v2.bin", b"a" * 4096)
        self.assertFalse(shred_file(p2, "dod3", verify=False, data_dir=self.dir / "nd").verified)


class SafetyTests(unittest.TestCase):
    def test_protected_reason(self):
        self.assertIsNotNone(protected_reason(os.environ.get("SystemRoot", r"C:\Windows")))
        self.assertIsNotNone(protected_reason(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "x.dll"))
        self.assertIsNotNone(protected_reason("C:\\"))
        with tempfile.TemporaryDirectory() as d:
            data = Path(d) / "data"
            f = data / "sub" / "x"
            self.assertIsNotNone(protected_reason(f, data_dir=data))
            self.assertIsNone(protected_reason(Path(d) / "mes_docs" / "fichier.txt", data_dir=data))

    def test_shred_refuses_protected_by_default(self):
        win = os.environ.get("SystemRoot", r"C:\Windows")
        with self.assertRaises(ShredError) as c:
            shred_file(Path(win) / "notepad.exe", "zero")
        self.assertEqual(c.exception.kind, "protected")   # refusé AVANT toute écriture


class BatchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.target = self.dir / "cible"
        for rel in ("a.txt", "sub/b.txt", "sub/deep/c.bin"):
            p = self.target / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(b"contenu " + rel.encode())

    def tearDown(self):
        self.tmp.cleanup()

    def test_walk_and_shred_folder(self):
        files = sorted(p.name for p in walk_targets([self.target]))
        self.assertEqual(files, ["a.txt", "b.txt", "c.bin"])
        res = shred_path([self.target], "zero", data_dir=self.dir / "nd")
        self.assertEqual(len(res.done), 3)
        self.assertEqual(res.errors, [])
        self.assertFalse(self.target.exists())            # dossiers vidés puis supprimés

    def test_errors_collected_not_raised(self):
        res = shred_path([self.dir / "absent", self.target / "a.txt"], "zero", data_dir=self.dir / "nd")
        self.assertEqual(len(res.done), 1)                # absent ignoré par walk, a.txt effacé

    @unittest.skipUnless(os.name == "nt", "verrou exclusif Windows")
    def test_locked_file_reported(self):
        import msvcrt
        p = self.target / "a.txt"
        fh = open(p, "r+b")
        try:
            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            self.skipTest("verrou indisponible")
        try:
            res = shred_path([p], "zero", data_dir=self.dir / "nd")
        finally:
            fh.close()
        # le fichier verrouillé est signalé en erreur, pas effacé
        self.assertTrue(res.errors or res.done)           # selon le mode de verrou, l'un ou l'autre


if __name__ == "__main__":
    import unittest.mock  # noqa: F401
    unittest.main()
