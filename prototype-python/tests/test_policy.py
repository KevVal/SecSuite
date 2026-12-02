# -*- coding: utf-8 -*-
import os
import unittest

from secsuite.scanner.policy import Policy, Decision, evaluate, system_roots
from secsuite.scanner.whitelist import Whitelist
from secsuite.realtime.monitor import ProcEvent, classify
from secsuite.scanner.engine import ScanResult, Verdict

ROOTS = [os.path.normcase(os.path.abspath(r"C:\Windows")),
         os.path.normcase(os.path.abspath(r"C:\Program Files"))]


def _res(verdict, source="", details=None):
    return lambda path: ScanResult(path=path, verdict=verdict, source=source, details=details or [])


class PolicyModelTests(unittest.TestCase):
    def test_from_prefs_defaults(self):
        p = Policy.from_prefs(None)
        self.assertFalse(p.enabled)
        self.assertTrue(p.allow_system)
        self.assertTrue(p.allow_signed)

    def test_roundtrip(self):
        p = Policy(enabled=True, allow_system=False, allow_signed=False)
        self.assertEqual(Policy.from_prefs(p.to_dict()), p)


class EvaluateTests(unittest.TestCase):
    def setUp(self):
        self.pol = Policy(enabled=True, allow_system=True, allow_signed=True)
        self.wl = Whitelist()

    def test_relative_or_empty_denied(self):
        self.assertFalse(evaluate("", self.wl, self.pol, roots=ROOTS).allowed)
        self.assertEqual(evaluate("relatif\\x.exe", self.wl, self.pol, roots=ROOTS).basis, "missing")

    def test_path_whitelisted(self):
        self.wl.add_path(r"C:\apps\tool.exe")
        d = evaluate(r"C:\apps\tool.exe", self.wl, self.pol, roots=ROOTS)
        self.assertTrue(d.allowed)
        self.assertEqual(d.basis, "path")

    def test_system_dir_allowed(self):
        d = evaluate(r"C:\Windows\System32\notepad.exe", self.wl, self.pol, roots=ROOTS)
        self.assertTrue(d.allowed)
        self.assertEqual(d.basis, "system")

    def test_system_dir_denied_when_option_off(self):
        pol = Policy(enabled=True, allow_system=False, allow_signed=False)
        d = evaluate(r"C:\Windows\System32\notepad.exe", self.wl, pol, roots=ROOTS)
        self.assertFalse(d.allowed)

    def test_hash_whitelisted(self):
        h = "a" * 64
        self.wl.add_hash(h)
        d = evaluate(r"C:\down\x.exe", self.wl, self.pol, roots=ROOTS, hash_of=lambda p: h)
        self.assertTrue(d.allowed)
        self.assertEqual(d.basis, "hash")

    def test_signature_valid_allowed(self):
        d = evaluate(r"C:\down\signed.exe", self.wl, self.pol, roots=ROOTS,
                     hash_of=lambda p: "b" * 64, signed_status=lambda p: "valid")
        self.assertTrue(d.allowed)
        self.assertEqual(d.basis, "signature")

    def test_unsigned_unknown_denied(self):
        d = evaluate(r"C:\down\evil.exe", self.wl, self.pol, roots=ROOTS,
                     hash_of=lambda p: "c" * 64, signed_status=lambda p: "unsigned")
        self.assertFalse(d.allowed)
        self.assertEqual(d.basis, "denied")

    def test_signed_ignored_when_option_off(self):
        pol = Policy(enabled=True, allow_system=True, allow_signed=False)
        d = evaluate(r"C:\down\signed.exe", self.wl, pol, roots=ROOTS,
                     signed_status=lambda p: "valid")
        self.assertFalse(d.allowed)

    def test_unreadable_file_hash_does_not_crash(self):
        def boom(p):
            raise OSError("verrouillé")
        d = evaluate(r"C:\down\locked.exe", self.wl, self.pol, roots=ROOTS, hash_of=boom,
                     signed_status=lambda p: "unsigned")
        self.assertFalse(d.allowed)   # pas d'exception, refus propre


class ClassifyPolicyTests(unittest.TestCase):
    EV = ProcEvent(pid=200, image=r"C:\down\unknown.exe", create_time=1.0)

    def test_denied_marks_alerting(self):
        v = classify(self.EV, _res(Verdict.UNKNOWN), policy_check=lambda e: Decision(False, "denied", "non autorisé"))
        self.assertTrue(v.denied)
        self.assertTrue(v.alerting)
        self.assertTrue(v.reasons[0].startswith("Zéro Confiance"))
        self.assertEqual(v.severity, "medium")   # un « inconnu » refusé monte en medium

    def test_allowed_not_denied(self):
        v = classify(self.EV, _res(Verdict.UNKNOWN), policy_check=lambda e: Decision(True, "path"))
        self.assertFalse(v.denied)

    def test_no_policy_backward_compatible(self):
        v = classify(self.EV, _res(Verdict.CLEAN))
        self.assertFalse(v.denied)
        self.assertFalse(v.alerting)

    def test_policy_exception_is_swallowed(self):
        def boom(e):
            raise RuntimeError("x")
        v = classify(self.EV, _res(Verdict.CLEAN), policy_check=boom)
        self.assertFalse(v.denied)   # l'erreur de politique n'altère pas le verdict

    def test_malicious_stays_high_even_if_allowed(self):
        v = classify(self.EV, _res(Verdict.MALICIOUS, "yara:X"),
                     policy_check=lambda e: Decision(True, "path"))
        self.assertEqual(v.severity, "high")
        self.assertTrue(v.alerting)


class SystemRootsTests(unittest.TestCase):
    def test_returns_existing_dirs(self):
        roots = system_roots()
        self.assertTrue(any("windows" in r for r in roots))


if __name__ == "__main__":
    unittest.main()
