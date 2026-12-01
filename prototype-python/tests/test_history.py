# -*- coding: utf-8 -*-
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

from secsuite.scanner import history


def _epoch(y, mo, d, h, mi):
    return datetime(y, mo, d, h, mi).timestamp()


class ReportFormatTests(unittest.TestCase):
    def test_header_has_date_time_and_disks(self):
        rep = history.ScanReport(started=_epoch(2026, 11, 30, 21, 15), disks=["C:/"])
        head = rep.header()
        self.assertIn("30/11/2026", head)
        self.assertIn("21:15", head)
        self.assertIn("C:/", head)
        self.assertIn("|", head)

    def test_threat_line_format(self):
        rep = history.ScanReport(started=_epoch(2026, 11, 30, 21, 15), disks=["C:/"], threats=[
            history.ThreatEntry(path="C:/Windows/Threat/threat.exe", action="quarantined",
                                threat_type="Keylogger", info="Envoie des données vers l'adresse IP 156.168.20.14"),
        ])
        line = rep.threat_lines()[0]
        self.assertTrue(line.startswith("C:/Windows/Threat/threat.exe ["))
        self.assertIn("[Keylogger]", line)
        self.assertIn(" — Envoie des données vers l'adresse IP 156.168.20.14", line)
        # l'action est encadrée par des crochets, après le chemin et avant le type
        self.assertEqual(line.count("["), 2)
        self.assertEqual(line.count("]"), 2)

    def test_threat_line_without_info_omits_dash(self):
        rep = history.ScanReport(started=_epoch(2026, 11, 30, 21, 15), threats=[
            history.ThreatEntry(path="X:/a.exe", action="detected", threat_type="Suspect")])
        self.assertNotIn(" — ", rep.threat_lines()[0])

    def test_unknown_action_falls_back(self):
        rep = history.ScanReport(started=0.0, threats=[history.ThreatEntry(path="a", action="weird")])
        self.assertTrue(rep.threat_lines()[0])   # ne lève pas, produit une ligne


class PersistenceTests(unittest.TestCase):
    def test_save_list_load_roundtrip_sorted(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertFalse(history.has_any(d))
            r1 = history.ScanReport(started=_epoch(2026, 11, 29, 10, 0), disks=["C:/"], files_scanned=10)
            r2 = history.ScanReport(started=_epoch(2026, 11, 30, 10, 0), disks=["C:/", "D:/"],
                                    threats=[history.ThreatEntry(path="z", threat_type="Malveillant")])
            history.save(r1, d)
            history.save(r2, d)
            self.assertTrue(history.has_any(d))
            metas = history.list_reports(d)
            self.assertEqual(len(metas), 2)
            self.assertGreater(metas[0].started, metas[1].started)   # plus récent d'abord
            self.assertEqual(metas[0].threats, 1)
            loaded = history.load(metas[0].path)
            self.assertEqual(loaded.disks, ["C:/", "D:/"])
            self.assertEqual(loaded.threats[0].threat_type, "Malveillant")

    def test_collision_keeps_both(self):
        with tempfile.TemporaryDirectory() as d:
            same = _epoch(2026, 11, 30, 10, 0)
            history.save(history.ScanReport(started=same), d)
            history.save(history.ScanReport(started=same), d)
            self.assertEqual(len(list(Path(d).glob("scan-*.json"))), 2)


if __name__ == "__main__":
    unittest.main()
