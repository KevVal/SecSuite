"""Tests des services Windows (secsuite.pcinfo.services) : runner factice, parseur pur — jamais de vrai service."""

import unittest

from secsuite.pcinfo import services as S


class ParseTests(unittest.TestCase):
    def test_parse_list_and_single(self):
        sample = ('[{"Name":"BITS","DisplayName":"Transfert intelligent","State":"Running","StartMode":"Manual",'
                  '"ProcessId":3376,"Description":"desc"},'
                  '{"Name":"ALG","DisplayName":"Passerelle","State":"Stopped","StartMode":"Manual",'
                  '"ProcessId":0,"Description":null}]')
        rows = S.parse_services(sample)
        self.assertEqual([r.name for r in rows], ["ALG", "BITS"])   # trié par nom affiché
        bits = next(r for r in rows if r.name == "BITS")
        self.assertTrue(bits.running)
        self.assertEqual((bits.state, bits.start_mode, bits.pid), ("running", "manual", 3376))

    def test_parse_empty_and_bad(self):
        self.assertEqual(S.parse_services(""), [])
        self.assertEqual(S.parse_services("oops"), [])

    def test_list_services_uses_runner(self):
        rows = S.list_services(runner=lambda cmd: (0, '{"Name":"X","DisplayName":"X","State":"Running",'
                                                      '"StartMode":"Auto","ProcessId":1,"Description":"d"}'))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].start_mode, "auto")


class ControlTests(unittest.TestCase):
    def test_valid_name(self):
        self.assertTrue(S.valid_service_name("BITS"))
        self.assertTrue(S.valid_service_name("Brave.Update_1"))
        self.assertFalse(S.valid_service_name("bad name"))     # espace
        self.assertFalse(S.valid_service_name("evil;calc"))    # injection
        self.assertFalse(S.valid_service_name(""))

    def test_control_rejects_bad_action_or_name(self):
        with self.assertRaises(ValueError):
            S.control_service("BITS", "delete", runner=lambda c: (0, ""))
        with self.assertRaises(ValueError):
            S.control_service("bad name", "start", runner=lambda c: (0, ""))

    def test_control_runs_and_reports_error(self):
        seen = []
        S.control_service("BITS", "stop", runner=lambda c: (seen.append(" ".join(c)), (0, ""))[1])
        self.assertTrue(any("Stop-Service" in c and "'BITS'" in c for c in seen))
        with self.assertRaises(OSError):
            S.control_service("BITS", "start", runner=lambda c: (1, "Accès refusé"))


if __name__ == "__main__":
    unittest.main()
