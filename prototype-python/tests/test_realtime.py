# -*- coding: utf-8 -*-
import time
import unittest

from secsuite.realtime import classify
from secsuite.realtime.monitor import ProcEvent, RealtimeMonitor, RealtimeVerdict
from secsuite.realtime.sources import PollingSource, make_source
from secsuite.scanner.engine import ScanResult, Verdict


def _res(verdict, source="", details=None):
    return lambda path: ScanResult(path=path, verdict=verdict, source=source, details=details or [])


class ClassifyTests(unittest.TestCase):
    EV = ProcEvent(pid=100, ppid=4, image="C:/x/a.exe", create_time=1.0)

    def test_whitelisted_not_alerting(self):
        v = classify(self.EV, _res(Verdict.WHITELISTED, "whitelist:path"))
        self.assertEqual(v.verdict, "whitelisted")
        self.assertFalse(v.alerting)

    def test_malicious_alerts(self):
        v = classify(self.EV, _res(Verdict.MALICIOUS, "yara:Stealer", ["règle YARA"]))
        self.assertEqual(v.verdict, "malicious")
        self.assertEqual(v.severity, "high")
        self.assertTrue(v.alerting)
        self.assertIn("yara:Stealer", v.reasons)

    def test_unknown_with_capabilities_becomes_suspicious(self):
        caps = lambda path: ["injection de code dans d'autres processus", "capacités d'enregistreur de frappe"]
        v = classify(self.EV, _res(Verdict.UNKNOWN), capabilities=caps)
        self.assertEqual(v.verdict, "suspicious")
        self.assertTrue(v.alerting)
        self.assertIn("capacités d'enregistreur de frappe", v.reasons)

    def test_unknown_single_capability_stays_unknown(self):
        caps = lambda path: ["télécharge des fichiers depuis Internet"]
        v = classify(self.EV, _res(Verdict.UNKNOWN), capabilities=caps)
        self.assertEqual(v.verdict, "unknown")
        self.assertFalse(v.alerting)

    def test_empty_image(self):
        v = classify(ProcEvent(pid=1, image=""), _res(Verdict.CLEAN))
        self.assertEqual(v.verdict, "unknown")

    def test_scan_exception_is_error(self):
        def boom(path):
            raise OSError("verrouillé")
        v = classify(self.EV, boom)
        self.assertEqual(v.verdict, "error")
        self.assertFalse(v.alerting)


class PollingSourceTests(unittest.TestCase):
    def test_primes_then_yields_new_only(self):
        states = [
            [ProcEvent(1, 0, "a.exe", create_time=1.0)],                                  # existant au démarrage
            [ProcEvent(1, 0, "a.exe", create_time=1.0), ProcEvent(2, 1, "b.exe", create_time=2.0)],
            [ProcEvent(2, 1, "b.exe", create_time=2.0), ProcEvent(1, 0, "a.exe", create_time=9.0)],  # PID 1 réutilisé
        ]
        idx = {"i": 0}
        def lister():
            s = states[min(idx["i"], len(states) - 1)]
            idx["i"] += 1
            return list(s)
        src = PollingSource(interval=0.001, list_processes=lister)
        seen = []
        for ev in src:
            seen.append((ev.pid, ev.create_time))
            if len(seen) >= 2:
                src.stop()
                break
        self.assertIn((2, 2.0), seen)       # b.exe nouveau
        self.assertIn((1, 9.0), seen)       # PID 1 réutilisé = nouvel évènement
        self.assertNotIn((1, 1.0), seen)    # a.exe initial jamais émis (amorçage)

    def test_make_source_falls_back_to_polling(self):
        src, mode = make_source(prefer_etw=True, is_admin=False)
        self.assertEqual(mode, "polling")
        self.assertIsInstance(src, PollingSource)


class MonitorLoopTests(unittest.TestCase):
    def test_runs_classify_and_calls_back(self):
        events = [ProcEvent(10, 0, "a.exe"), ProcEvent(11, 0, "b.exe")]
        got = []
        mon = RealtimeMonitor(iter(events),
                              classify_fn=lambda ev: RealtimeVerdict(ev, Verdict.MALICIOUS.value, "high", []),
                              on_verdict=got.append)
        mon.run()   # source finie -> retourne
        self.assertEqual([v.event.pid for v in got], [10, 11])
        self.assertTrue(all(v.alerting for v in got))

    def test_classify_error_does_not_stop_loop(self):
        events = [ProcEvent(1), ProcEvent(2)]
        got = []
        def classify_fn(ev):
            if ev.pid == 1:
                raise RuntimeError("x")
            return RealtimeVerdict(ev, Verdict.CLEAN.value, "info", [])
        RealtimeMonitor(iter(events), classify_fn, got.append).run()
        self.assertEqual([v.event.pid for v in got], [2])   # pid 1 sauté, pid 2 traité


if __name__ == "__main__":
    unittest.main()
