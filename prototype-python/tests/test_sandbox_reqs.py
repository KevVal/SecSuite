"""Diagnostic des prérequis Windows Sandbox (évaluation pure, sans Windows)."""

import unittest

from secsuite.system.sandbox import blocking_reason, evaluate


def states(info, present=False):
    return {c.key: c.state for c in evaluate(info, present)}


class SandboxRequirementsTests(unittest.TestCase):
    def test_all_good(self):
        info = {"edition": "Professional", "virt": True, "feature": 1, "hypervisor": False}
        checks = evaluate(info, sandbox_present=True)
        self.assertEqual({c.key: c.state for c in checks}, {"edition": "ok", "virtualization": "ok", "feature": "ok"})
        self.assertEqual(blocking_reason(checks), "")

    def test_home_edition_blocks(self):
        s = states({"edition": "Core", "virt": True, "feature": 3})
        self.assertEqual(s["edition"], "bad")
        self.assertEqual(s["feature"], "bad")
        reason = blocking_reason(evaluate({"edition": "CoreN", "virt": True, "feature": 3}, False))
        self.assertIn("Famille", reason)

    def test_virtualization_disabled_in_bios(self):
        checks = evaluate({"edition": "Enterprise", "virt": False, "feature": 1}, True)
        virt = next(c for c in checks if c.key == "virtualization")
        self.assertEqual(virt.state, "bad")
        self.assertTrue("BIOS" in virt.fix.upper() or "VT-x" in virt.fix)

    def test_running_hypervisor_counts_as_virtualization_on(self):
        # Hyper-V actif : « virt » rapporté False à tort, mais la virtualisation EST active
        s = states({"edition": "Professional", "virt": False, "hypervisor": True, "feature": 1})
        self.assertEqual(s["virtualization"], "ok")

    def test_feature_disabled_but_edition_ok(self):
        checks = evaluate({"edition": "Education", "virt": True, "feature": 2}, sandbox_present=False)
        feat = next(c for c in checks if c.key == "feature")
        self.assertEqual(feat.state, "bad")
        self.assertIn("Activer", feat.fix)

    def test_exe_present_overrides_feature_state(self):
        # Si WindowsSandbox.exe existe, la fonctionnalité est forcément active (même si CIM n'a rien renvoyé)
        s = states({"edition": "Professional", "virt": True, "feature": None}, present=True)
        self.assertEqual(s["feature"], "ok")

    def test_unknowns_when_info_missing(self):
        s = states({})
        self.assertEqual(set(s.values()), {"unknown"})
        self.assertEqual(blocking_reason(evaluate({}, False)), "")   # inconnu n'est pas « bloquant »


if __name__ == "__main__":
    unittest.main()
