"""Rapport de diagnostic (support/diagnostic.py) : construit par ALLOW-LIST.

Le test central vérifie qu'aucune donnée identifiante ou personnelle « empoisonnée » dans les
entrées ne ressort dans le rapport final.
"""

import json
import platform
import unittest

from secsuite.support import diagnostic as D
from secsuite.support.diagnostic import Anomaly, build_report, collect_os, render_text, to_json
from secsuite.system.health import HealthItem
from secsuite.system.prereqs import Prereq, Status

# Valeurs qui NE DOIVENT JAMAIS apparaître dans le rapport.
POISON = [
    "EMILI-PC",                              # nom de machine
    "emiliuser",                             # nom d'utilisateur
    "SECRET-SERIAL-123",                     # numéro de série / HWID
    "192.168.1.42",                          # IP locale
    "AA:BB:CC:DD:EE:FF",                     # adresse MAC
    "hunter2-password",                      # secret glissé dans un detail
    r"C:\Users\emiliuser\PRIVE\tor.exe",     # chemin personnel (detail de prérequis)
    "jean.dupont@example.com",               # e-mail
]


def _poisoned_inputs():
    os_info = {
        "system": "Windows", "release": "11", "build": "10.0.26300",
        "edition": "Professional", "display_version": "24H2",
        # champs interdits :
        "hostname": "EMILI-PC", "node": "EMILI-PC", "user": "emiliuser",
        "serial": "SECRET-SERIAL-123", "ip": "192.168.1.42", "mac": "AA:BB:CC:DD:EE:FF",
    }
    health = [
        HealthItem("realtime", "Protection en temps réel", "ok",
                   "hunter2-password — jean.dupont@example.com", "realtime"),
        HealthItem("updates", "Mises à jour automatiques", "warn", "détail quelconque", "updates"),
    ]
    pr = Prereq("tor", "Tor", "f", "w", "u", [], lambda: None, optional=True)
    statuses = [Status(pr, found=True, detail=r"C:\Users\emiliuser\PRIVE\tor.exe")]
    anomalies = [Anomaly("menace_reseau", "danger", 3), Anomaly("integrite", "warn", 1)]
    return os_info, health, statuses, anomalies


class AllowListTests(unittest.TestCase):
    def setUp(self):
        self.os_info, self.health, self.statuses, self.anomalies = _poisoned_inputs()
        self.report = build_report(app_version="0.17.0", os_info=self.os_info,
                                   health_items=self.health, prereq_statuses=self.statuses,
                                   anomalies=self.anomalies)
        self.js = to_json(self.report)

    def test_no_poison_anywhere(self):
        for bad in POISON:
            with self.subTest(poison=bad):
                self.assertNotIn(bad, self.js)

    def test_top_level_keys_are_frozen(self):
        self.assertEqual(set(self.report), set(D.TOP_KEYS))
        self.assertEqual(self.report["format"], D.REPORT_FORMAT)
        self.assertEqual(self.report["version"], D.REPORT_VERSION)

    def test_os_keeps_only_allowed_fields(self):
        self.assertTrue(set(self.report["os"]).issubset(set(D._OS_FIELDS)))
        for forbidden in ("hostname", "node", "user", "serial", "ip", "mac"):
            self.assertNotIn(forbidden, self.report["os"])
        self.assertEqual(self.report["os"]["edition"], "Professional")

    def test_protections_drop_detail_and_nav(self):
        for p in self.report["protections"]:
            self.assertEqual(set(p), {"key", "label", "status"})
            self.assertNotIn("detail", p)
            self.assertNotIn("nav", p)

    def test_components_drop_detail(self):
        for c in self.report["components"]:
            self.assertEqual(set(c), {"key", "state"})
        self.assertEqual(self.report["components"][0], {"key": "tor", "state": "found"})

    def test_anomalies_reduced_to_type_severity_count(self):
        self.assertEqual(self.report["anomalies"][0],
                         {"kind": "menace_reseau", "severity": "danger", "count": 3})

    def test_os_with_only_forbidden_fields_is_empty(self):
        rep = build_report(app_version="x", os_info={"hostname": "EMILI-PC", "user": "emiliuser"},
                           health_items=[], prereq_statuses=[])
        self.assertEqual(rep["os"], {})

    def test_json_round_trips(self):
        self.assertEqual(json.loads(self.js)["app_version"], "0.17.0")


class CollectOsTests(unittest.TestCase):
    def test_collect_os_has_no_identifying_fields(self):
        info = collect_os()
        self.assertTrue(set(info).issubset(set(D._OS_FIELDS)))
        # Le nom de machine réel ne doit jamais se retrouver dans les valeurs.
        self.assertNotIn(platform.node(), set(info.values()))
        self.assertIn("system", info)


class RenderTests(unittest.TestCase):
    def test_render_is_readable_and_leak_free(self):
        os_info, health, statuses, anomalies = _poisoned_inputs()
        report = build_report(app_version="0.17.0", os_info=os_info, health_items=health,
                              prereq_statuses=statuses, anomalies=anomalies)
        text = render_text(report, component_names={"tor": "Tor"})
        self.assertIn("0.17.0", text)
        self.assertIn("Protection en temps réel", text)
        self.assertIn("Tor", text)
        for bad in POISON:
            with self.subTest(poison=bad):
                self.assertNotIn(bad, text)


if __name__ == "__main__":
    unittest.main()
