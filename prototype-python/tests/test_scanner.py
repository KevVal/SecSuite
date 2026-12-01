import hashlib
import tempfile
import unittest
from pathlib import Path

from secsuite.scanner import Scanner, Verdict, Whitelist, sha256_file
from secsuite.scanner.virustotal import VtReport


class FakeVt:
    def __init__(self, report):
        self.report = report
        self.calls = 0

    def lookup(self, sha256):
        self.calls += 1
        return self.report


class ScannerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.file = self.dir / "sample.bin"
        self.file.write_bytes(b"hello world")
        self.digest = hashlib.sha256(b"hello world").hexdigest()

    def tearDown(self):
        self.tmp.cleanup()

    def test_sha256(self):
        self.assertEqual(sha256_file(self.file), self.digest)

    def test_whitelist_hash_short_circuits_network(self):
        vt = FakeVt(VtReport(found=True, malicious=10))
        s = Scanner(whitelist=Whitelist(hashes={self.digest.upper()}), vt_client=vt)
        self.assertEqual(s.scan_file(self.file).verdict, Verdict.WHITELISTED)
        self.assertEqual(vt.calls, 0)

    def test_whitelist_path(self):
        s = Scanner(whitelist=Whitelist(paths={str(self.file)}))
        res = s.scan_file(self.file)
        self.assertEqual(res.verdict, Verdict.WHITELISTED)
        self.assertIsNone(res.sha256)  # le fichier n'a même pas été lu

    def test_blocklist(self):
        res = Scanner(blocklist={self.digest}).scan_file(self.file)
        self.assertEqual(res.verdict, Verdict.MALICIOUS)

    def test_virustotal_verdicts(self):
        cases = [
            (VtReport(found=True, malicious=3), Verdict.MALICIOUS),
            (VtReport(found=True, suspicious=1), Verdict.SUSPICIOUS),
            (VtReport(found=True, undetected=70), Verdict.CLEAN),
            (VtReport(found=False), Verdict.UNKNOWN),
        ]
        for report, expected in cases:
            with self.subTest(expected=expected):
                self.assertEqual(Scanner(vt_client=FakeVt(report)).scan_file(self.file).verdict, expected)

    def test_no_active_layer_is_unknown_not_clean(self):
        self.assertEqual(Scanner().scan_file(self.file).verdict, Verdict.UNKNOWN)

    def test_yara_rule_match(self):
        from secsuite.scanner import engine, load_yara_rules
        if engine.yara is None:
            self.skipTest("yara-python non installé")
        rules = self.dir / "rules"
        rules.mkdir()
        (rules / "test.yar").write_text('rule Test_Marker { strings: $a = "MARQUEUR-DE-TEST-AIO" condition: $a }')
        bad = self.dir / "bad.bin"
        bad.write_bytes(b"xx MARQUEUR-DE-TEST-AIO xx")
        s = Scanner(yara_rules=load_yara_rules(rules))
        res = s.scan_file(bad)
        self.assertEqual((res.verdict, res.details), (Verdict.MALICIOUS, ["Test_Marker"]))
        self.assertEqual(s.scan_file(self.file).verdict, Verdict.CLEAN)

    @unittest.skipUnless(__import__("os").name == "nt", "Windows uniquement")
    def test_exclusively_locked_file_is_locked_not_error(self):
        import ctypes
        from ctypes import wintypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateFileW.restype = wintypes.HANDLE
        k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                                    wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
        # dwShareMode = 0 : verrou exclusif, comme les .tmp de ta capture
        h = k32.CreateFileW(str(self.file), 0x80000000, 0, None, 3, 0, None)
        try:
            res = Scanner().scan_file(self.file)
            self.assertEqual(res.verdict, Verdict.LOCKED)
        finally:
            k32.CloseHandle(h)
        self.assertNotEqual(Scanner().scan_file(self.file).verdict, Verdict.LOCKED)

    def test_missing_file(self):
        self.assertEqual(Scanner().scan_file(self.dir / "absent").verdict, Verdict.ERROR)

    def test_scan_tree(self):
        (self.dir / "sub").mkdir()
        (self.dir / "sub" / "b.txt").write_text("b")
        self.assertEqual(len(list(Scanner().scan_tree(self.dir))), 2)

    def test_whitelist_persistence_and_validation(self):
        store = self.dir / "wl.json"
        wl = Whitelist.load(store)
        wl.add_hash(self.digest)
        wl.add_path(self.file)
        wl.save()
        wl2 = Whitelist.load(store)
        self.assertTrue(wl2.allows_hash(self.digest))
        self.assertTrue(wl2.allows_path(self.file))
        with self.assertRaises(ValueError):
            wl.add_hash("pas-un-hash")


class CountingScanner(Scanner):
    """Compte les lectures réelles de fichiers (le cache doit les éviter)."""

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.reads = 0

    def _read(self, path):
        self.reads += 1
        return super()._read(path)


class FakeRules:
    def __init__(self, hit=b"MARQUEUR"):
        self.hit, self.calls = hit, 0

    def match(self, path=None, data=None):
        self.calls += 1
        data = data if data is not None else Path(path).read_bytes()

        class M:
            rule = "Fake"
        return [M()] if self.hit in data else []


class CacheTests(unittest.TestCase):
    def setUp(self):
        from secsuite.scanner import ScanCache
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.file = self.dir / "a.exe"
        self.file.write_bytes(b"contenu propre")
        self.now = [1000.0]
        self.cache = ScanCache(self.dir / "cache.json", clock=lambda: self.now[0])

    def tearDown(self):
        self.tmp.cleanup()

    def test_unchanged_file_not_reread_and_whitelist_still_applies(self):
        s = CountingScanner(cache=self.cache)
        first = s.scan_file(self.file)
        self.assertFalse(first.cached)
        second = s.scan_file(self.file)
        self.assertTrue(second.cached)
        self.assertEqual(s.reads, 1)
        # whitelist ajoutée APRÈS la mise en cache : s'applique sur l'empreinte en cache, sans relire
        s.whitelist.add_hash(first.sha256)
        self.assertEqual(s.scan_file(self.file).verdict, Verdict.WHITELISTED)
        self.assertEqual(s.reads, 1)

    def test_blocklist_added_later_catches_cached_file(self):
        s = CountingScanner(cache=self.cache)
        digest = s.scan_file(self.file).sha256
        s.blocklist.add(digest)
        self.assertEqual(s.scan_file(self.file).verdict, Verdict.MALICIOUS)
        self.assertEqual(s.reads, 1)
        self.assertEqual(len(self.cache), 0)     # une menace n'est jamais gardée en cache

    def test_modified_file_is_reread(self):
        import os
        s = CountingScanner(cache=self.cache)
        s.scan_file(self.file)
        self.file.write_bytes(b"contenu modifie!")      # même taille possible : la date change
        st = self.file.stat()
        os.utime(self.file, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000))
        self.assertFalse(s.scan_file(self.file).cached)
        self.assertEqual(s.reads, 2)

    def test_yara_rerun_only_when_rules_change(self):
        rules = FakeRules()
        s = CountingScanner(yara_rules=rules, cache=self.cache, yara_fp="v1")
        self.assertEqual(s.scan_file(self.file).verdict, Verdict.CLEAN)
        s.scan_file(self.file)
        self.assertEqual(rules.calls, 1)
        s2 = CountingScanner(yara_rules=rules, cache=self.cache, yara_fp="v2")   # règles modifiées
        self.assertEqual(s2.scan_file(self.file).verdict, Verdict.CLEAN)
        self.assertEqual((rules.calls, s2.reads), (2, 1))

    def test_yara_match_on_reread_after_rules_change(self):
        self.file.write_bytes(b"xx MARQUEUR xx")
        s = Scanner(yara_rules=FakeRules(hit=b"AUTRE"), cache=self.cache, yara_fp="v1")
        self.assertEqual(s.scan_file(self.file).verdict, Verdict.CLEAN)
        s2 = Scanner(yara_rules=FakeRules(), cache=self.cache, yara_fp="v2")
        self.assertEqual(s2.scan_file(self.file).verdict, Verdict.MALICIOUS)

    def test_expiry_and_persistence(self):
        from secsuite.scanner import ScanCache
        from secsuite.scanner.cache import MAX_AGE
        s = CountingScanner(cache=self.cache)
        s.scan_file(self.file)
        self.cache.save()
        loaded = ScanCache.load(self.dir / "cache.json", clock=lambda: self.now[0])
        s2 = CountingScanner(cache=loaded)
        self.assertTrue(s2.scan_file(self.file).cached)
        self.now[0] += MAX_AGE + 1
        self.assertFalse(s2.scan_file(self.file).cached)
        (self.dir / "cache.json").write_text("{corrompu", encoding="utf-8")
        self.assertEqual(len(ScanCache.load(self.dir / "cache.json")), 0)

    def test_errors_not_cached(self):
        s = Scanner(cache=self.cache)
        self.assertEqual(s.scan_file(self.dir / "absent.exe").verdict, Verdict.ERROR)
        self.assertEqual(len(self.cache), 0)


class ExclusionTests(unittest.TestCase):
    def setUp(self):
        from secsuite.scanner import Exclusions
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        for rel in ("jeux/a.exe", "jeux2/b.exe", "proj/node_modules/x/c.js", "proj/main.js", "vm/disk.VHDX",
                    "q/enc.bin"):
            p = self.dir / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(b"x")
        self.ex = Exclusions({str(self.dir / "jeux")}, {"*.vhdx", "*\\node_modules\\*"}, self.dir / "ex.json",
                             builtin={str(self.dir / "q")})

    def tearDown(self):
        self.tmp.cleanup()

    def names(self, exclusions):
        from secsuite.scanner.batch import iter_files
        return sorted(p.name for p, _ in iter_files([self.dir], exclusions))

    def test_walk_prunes_folders_and_patterns(self):
        self.assertEqual(self.names(self.ex), ["b.exe", "main.js"])   # « jeux » n'exclut pas « jeux2 »
        self.assertEqual(len(self.names(None)), 6)

    def test_excluded_dir_is_never_listed(self):
        import os
        from unittest import mock
        from secsuite.scanner.batch import iter_files
        real = os.scandir
        seen = []

        def spy(path):
            seen.append(os.path.basename(path))
            return real(path)
        with mock.patch("secsuite.scanner.batch.os.scandir", side_effect=spy):
            list(iter_files([self.dir], self.ex))
        self.assertNotIn("jeux", seen)
        self.assertNotIn("node_modules", seen)
        self.assertNotIn("q", seen)

    def test_persistence_and_guards(self):
        from secsuite.scanner import Exclusions
        self.ex.save()
        again = Exclusions.load(self.dir / "ex.json")
        self.assertEqual(again.patterns, self.ex.patterns)
        self.assertEqual(again.folders, self.ex.folders)
        self.assertFalse(again.builtin)                 # la quarantaine n'est jamais écrite dans le fichier
        for bad in ("*", "*.*", "  "):
            with self.assertRaises(ValueError):
                again.add_pattern(bad)
        again.remove(str(self.dir / "jeux"))
        self.assertFalse(again.folders)


class BatchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        for i in range(40):
            (self.dir / f"f{i}.bin").write_bytes(b"x" * i)

    def tearDown(self):
        self.tmp.cleanup()

    def test_parallel_matches_sequential(self):
        from secsuite.scanner.batch import iter_files, scan_many
        items = list(iter_files([self.dir]))
        seq, par = {}, {}
        scan_many(Scanner(), items, lambda r, s: seq.__setitem__(r.path.name, r.sha256), workers=1)
        scan_many(Scanner(), items, lambda r, s: par.__setitem__(r.path.name, r.sha256), workers=4)
        self.assertEqual(seq, par)
        self.assertEqual(len(par), 40)

    def test_stop_is_honoured_quickly(self):
        from secsuite.scanner.batch import iter_files, scan_many
        got = []
        scan_many(Scanner(), iter_files([self.dir]), lambda r, s: got.append(r), stop=lambda: len(got) >= 3,
                  workers=4)
        self.assertLess(len(got), 40)
        self.assertGreaterEqual(len(got), 3)

    def test_crash_on_one_file_does_not_abort(self):
        from secsuite.scanner.batch import iter_files, scan_many

        class Buggy(Scanner):
            def scan_file(self, path):
                if Path(path).name == "f7.bin":
                    raise RuntimeError("bogue")
                return super().scan_file(path)
        got = []
        scan_many(Buggy(), iter_files([self.dir]), lambda r, s: got.append(r), workers=3)
        self.assertEqual(len(got), 40)
        self.assertEqual(next(r for r in got if r.path.name == "f7.bin").verdict, Verdict.ERROR)

    def test_vt_forces_single_worker(self):
        from secsuite.scanner.batch import default_workers
        self.assertEqual(default_workers(Scanner(vt_client=FakeVt(VtReport(found=False)))), 1)
        self.assertGreaterEqual(default_workers(Scanner()), 1)

    def test_progress_fraction_rate_eta(self):
        from secsuite.scanner import ScanResult
        from secsuite.scanner.batch import Progress
        t = [0.0]
        pr = Progress(files_total=4, bytes_total=1000, started=0.0, clock=lambda: t[0])
        self.assertIsNone(pr.eta())
        t[0] = 10.0
        pr.add(ScanResult(Path("a"), Verdict.CLEAN, cached=True), 500)
        pr.add(ScanResult(Path("b"), Verdict.MALICIOUS), 0)
        self.assertAlmostEqual(pr.fraction, 502 / 1004)
        self.assertAlmostEqual(pr.rate(), 50.0)
        self.assertAlmostEqual(pr.eta(), 10.0 * (1 - 502 / 1004) / (502 / 1004))
        self.assertEqual((pr.cached, pr.threats), (1, 1))

    def test_quick_roots_dedupe_and_untranslated_temp(self):
        from secsuite.scanner.batch import quick_filter, quick_roots
        roots = quick_roots(env={"TEMP": str(self.dir)}, known=lambda name: self.dir)
        self.assertEqual(roots.count(self.dir), 1)
        self.assertIn(self.dir, roots)
        self.assertTrue(quick_filter(Path("x.EXE"), 10))
        self.assertFalse(quick_filter(Path("x.txt"), 10))
        self.assertFalse(quick_filter(Path("x.exe"), 10**10))


RUST_FIXTURES = Path(__file__).resolve().parents[2] / "core-engine/scanner-yara/tests/fixtures"


@unittest.skipUnless(RUST_FIXTURES.is_dir() and __import__("os").name == "nt", "fixtures Rust (Windows)")
class RustCompatTests(unittest.TestCase):
    """Sens Rust → Python : fichiers écrits par core-engine/scanner-yara (test write_rust_fixtures_for_python)."""

    def test_rust_whitelist(self):
        wl = Whitelist.load(RUST_FIXTURES / "rust_whitelist.json")
        self.assertTrue(wl.allows_hash("b" * 64))
        self.assertTrue(wl.allows_path(r"c:\program files\rust\OUTIL.exe"))

    def test_rust_exclusions(self):
        from secsuite.scanner import Exclusions
        ex = Exclusions.load(RUST_FIXTURES / "rust_exclusions.json")
        self.assertTrue(ex.excludes_dir(r"D:\SteamLibrary\common"))
        self.assertFalse(ex.excludes_dir(r"D:\SteamLibrary2"))
        self.assertTrue(ex.excludes_file(r"E:\images\win.ISO"))

    def test_rust_cache(self):
        import os
        from secsuite.scanner import ScanCache
        cache = ScanCache.load(RUST_FIXTURES / "rust_cache.json", clock=lambda: 1_790_000_100.0 + 60)
        st = os.stat_result((0, 987_654_321, 0, 1, 0, 0, 77, 0, 0, 0, 0.0, 0.0, 0.0, 0,
                             1_700_000_000_000_000_100, 0))
        e = cache.lookup(r"C:\Users\Test\Rust\a.dll", st)
        self.assertIsNotNone(e)
        self.assertEqual((e.sha256, e.yara_fp), ("cd" * 32, "abc"))


if __name__ == "__main__":
    unittest.main()
