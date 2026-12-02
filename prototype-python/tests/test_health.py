# -*- coding: utf-8 -*-
import unittest

from secsuite.system.health import (HealthFacts, evaluate_protections, overall, summary_counts, worse)


def _by_key(items):
    return {it.key: it for it in items}


class WorseTests(unittest.TestCase):
    def test_order(self):
        self.assertEqual(worse("ok", "warn"), "warn")
        self.assertEqual(worse("danger", "info"), "danger")
        self.assertEqual(worse("ok", "ok"), "ok")


class ProtectionsTests(unittest.TestCase):
    def test_all_off_recommended_warn(self):
        f = HealthFacts(realtime=False, threat_monitor=False, auto_update_configured=True,
                        auto_update_enabled=False)
        items = _by_key(evaluate_protections(f))
        self.assertEqual(items["realtime"].status, "warn")
        self.assertEqual(items["threat"].status, "warn")
        self.assertEqual(items["updates"].status, "warn")

    def test_realtime_on_ok(self):
        items = _by_key(evaluate_protections(HealthFacts(realtime=True)))
        self.assertEqual(items["realtime"].status, "ok")
        self.assertEqual(items["realtime"].nav, "realtime")

    def test_updates_not_configured_is_info(self):
        items = _by_key(evaluate_protections(HealthFacts(auto_update_configured=False)))
        self.assertEqual(items["updates"].status, "info")

    def test_update_available_is_warn(self):
        items = _by_key(evaluate_protections(
            HealthFacts(auto_update_configured=True, auto_update_enabled=True, updates_available=True)))
        self.assertEqual(items["updates"].status, "warn")

    def test_updates_up_to_date_ok(self):
        items = _by_key(evaluate_protections(
            HealthFacts(auto_update_configured=True, auto_update_enabled=True, updates_available=False)))
        self.assertEqual(items["updates"].status, "ok")

    def test_optional_off_is_info_not_warn(self):
        f = HealthFacts(default_deny=False, fim_baseline=False, removable_autoscan=False,
                        schedule_enabled=False)
        items = _by_key(evaluate_protections(f))
        for k in ("defaultdeny", "fim", "removable", "schedule"):
            self.assertEqual(items[k].status, "info", k)

    def test_optional_on_is_ok(self):
        f = HealthFacts(default_deny=True, fim_baseline=True, removable_autoscan=True, schedule_enabled=True)
        items = _by_key(evaluate_protections(f))
        for k in ("defaultdeny", "fim", "removable", "schedule"):
            self.assertEqual(items[k].status, "ok", k)


class OverallTests(unittest.TestCase):
    def test_overall_is_worst(self):
        f = HealthFacts(realtime=False)   # realtime off → warn
        self.assertEqual(overall(evaluate_protections(f)), "warn")

    def test_overall_ok_when_recommended_on(self):
        f = HealthFacts(realtime=True, threat_monitor=True, auto_update_configured=True,
                        auto_update_enabled=True, default_deny=True, fim_baseline=True,
                        removable_autoscan=True, schedule_enabled=True)
        self.assertEqual(overall(evaluate_protections(f)), "ok")

    def test_summary_counts(self):
        f = HealthFacts(realtime=True, threat_monitor=True, auto_update_configured=True,
                        auto_update_enabled=True)
        counts = summary_counts(evaluate_protections(f))
        self.assertEqual(sum(counts.values()), len(evaluate_protections(f)))
        self.assertGreaterEqual(counts["ok"], 3)


if __name__ == "__main__":
    unittest.main()
