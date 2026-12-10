"""Tests du client d'activation PUBLIC (hwid + vérification de statut). Aucun accès réseau réel."""

import os
import tempfile
import unittest
from pathlib import Path

from secsuite.licensing import client, hwid, store


class HwidTests(unittest.TestCase):
    def test_deterministic(self):
        s = {"smbios_uuid": "ABC", "baseboard_serial": "B1", "disk0_serial": "D1", "machine_guid": "G1"}
        self.assertEqual(hwid.compute_hwid(s), hwid.compute_hwid(dict(s)))
        self.assertEqual(len(hwid.compute_hwid(s)), 64)  # hex SHA-256

    def test_order_matters(self):
        a = {"smbios_uuid": "X", "baseboard_serial": "Y", "disk0_serial": "", "machine_guid": ""}
        b = {"smbios_uuid": "Y", "baseboard_serial": "X", "disk0_serial": "", "machine_guid": ""}
        self.assertNotEqual(hwid.compute_hwid(a), hwid.compute_hwid(b))

    def test_normalization_trim_upper(self):
        a = {"smbios_uuid": "  abc-123 "}
        b = {"smbios_uuid": "ABC-123"}
        self.assertEqual(hwid.compute_hwid(a), hwid.compute_hwid(b))

    def test_generic_values_filtered(self):
        generic = {"smbios_uuid": "To be filled by O.E.M.", "baseboard_serial": "Default string",
                   "disk0_serial": "00000000-0000-0000-0000-000000000000", "machine_guid": "None"}
        empty = {k: "" for k in hwid.ORDER}
        self.assertEqual(hwid.compute_hwid(generic), hwid.compute_hwid(empty))

    def test_clean_sources_complete(self):
        cleaned = hwid.clean_sources({"smbios_uuid": "u"})
        self.assertEqual(set(cleaned), set(hwid.ORDER))
        self.assertEqual(cleaned["smbios_uuid"], "U")
        self.assertEqual(cleaned["machine_guid"], "")

    def test_reliability(self):
        self.assertTrue(hwid.is_reliable({"smbios_uuid": "A", "baseboard_serial": "B",
                                          "disk0_serial": "", "machine_guid": ""}))
        self.assertFalse(hwid.is_reliable({"smbios_uuid": "A", "baseboard_serial": "",
                                           "disk0_serial": "", "machine_guid": ""}))

    def test_salt_changes_hash(self):
        s = {"smbios_uuid": "A"}
        self.assertNotEqual(hwid.compute_hwid(s, salt="x"), hwid.compute_hwid(s, salt="y"))

    def test_raw_values_not_in_hash(self):
        s = {"smbios_uuid": "SECRET-SERIAL-123"}
        self.assertNotIn("SECRET-SERIAL-123", hwid.compute_hwid(s))


class ParseTests(unittest.TestCase):
    def test_active(self):
        self.assertEqual(client.parse_response({"status": "active"})["status"], "active")

    def test_blocked_with_message(self):
        r = client.parse_response({"status": "BLOCKED", "message": "m", "support_url": "u"})
        self.assertEqual(r["status"], "blocked")
        self.assertEqual(r["message"], "m")
        self.assertEqual(r["support_url"], "u")

    def test_unknown_status(self):
        self.assertEqual(client.parse_response({"status": "weird"})["status"], "unknown")

    def test_garbage(self):
        self.assertEqual(client.parse_response("nope")["status"], "unknown")
        self.assertEqual(client.parse_response(None)["status"], "unknown")


class EvaluateTests(unittest.TestCase):
    def test_blocked_locks(self):
        self.assertTrue(client.evaluate(client.LicenseState(status="blocked")))

    def test_active_unknown_offline_dont_lock(self):
        for s in ("active", "unknown", "offline", "disabled", ""):
            self.assertFalse(client.evaluate(client.LicenseState(status=s)), s)

    def test_state_roundtrip(self):
        st = client.LicenseState(status="active", last_check=12.0, message="hi")
        self.assertEqual(client.LicenseState.from_dict(st.to_dict()).status, "active")
        self.assertEqual(client.LicenseState.from_dict(st.to_dict()).last_check, 12.0)


class RunCheckTests(unittest.TestCase):
    def setUp(self):
        self._url = os.environ.get("SECSUITE_LICENSE_URL")
        self._real = client.check_status

    def tearDown(self):
        if self._url is None:
            os.environ.pop("SECSUITE_LICENSE_URL", None)
        else:
            os.environ["SECSUITE_LICENSE_URL"] = self._url
        client.check_status = self._real

    def test_disabled_without_url(self):
        os.environ.pop("SECSUITE_LICENSE_URL", None)
        st = client.LicenseState(status="active")
        out = client.run_check(st, "1.0", hwid="h", now=100.0)
        self.assertEqual(out.status, "active")  # inchangé

    def test_offline_is_fail_open(self):
        os.environ["SECSUITE_LICENSE_URL"] = "https://example.invalid"
        client.check_status = lambda *a, **k: {"status": "offline", "message": "", "support_url": ""}
        st = client.LicenseState(status="active", last_check=50.0)
        out = client.run_check(st, "1.0", hwid="h", now=100.0)
        self.assertEqual(out.status, "active")           # pas de verrou hors ligne
        self.assertFalse(client.evaluate(out))
        self.assertEqual(out.last_seen_online, 100.0)

    def test_blocked_sets_blocked_since(self):
        os.environ["SECSUITE_LICENSE_URL"] = "https://example.invalid"
        client.check_status = lambda *a, **k: {"status": "blocked", "message": "x", "support_url": "s"}
        out = client.run_check(client.LicenseState(status="active"), "1.0", hwid="h", now=100.0)
        self.assertTrue(client.evaluate(out))
        self.assertEqual(out.blocked_since, 100.0)
        self.assertEqual(out.support_url, "s")

    def test_unblock_clears_blocked_since(self):
        os.environ["SECSUITE_LICENSE_URL"] = "https://example.invalid"
        client.check_status = lambda *a, **k: {"status": "active", "message": "", "support_url": ""}
        out = client.run_check(client.LicenseState(status="blocked", blocked_since=5.0), "1.0",
                               hwid="h", now=100.0)
        self.assertFalse(client.evaluate(out))
        self.assertEqual(out.blocked_since, 0.0)


class StoreTests(unittest.TestCase):
    def test_load_missing_is_neutral(self):
        with tempfile.TemporaryDirectory() as d:
            st = store.load_state(Path(d))
            self.assertEqual(st.status, "unknown")
            self.assertFalse(client.evaluate(st))   # absence de fichier ne verrouille jamais

    def test_roundtrip_blocked_persists(self):
        with tempfile.TemporaryDirectory() as d:
            dd = Path(d)
            st = client.LicenseState(status="blocked", message="m", support_url="s", blocked_since=42.0)
            store.save_state(st, dd)
            back = store.load_state(dd)
            self.assertEqual(back.status, "blocked")
            self.assertEqual(back.message, "m")
            self.assertEqual(back.support_url, "s")
            self.assertEqual(back.blocked_since, 42.0)
            self.assertTrue(client.evaluate(back))   # blocage survit au redémarrage (même hors ligne)

    def test_corrupt_file_is_neutral(self):
        with tempfile.TemporaryDirectory() as d:
            dd = Path(d)
            store.state_path(dd).write_text("{ not json", encoding="utf-8")
            st = store.load_state(dd)
            self.assertEqual(st.status, "unknown")
            self.assertFalse(client.evaluate(st))

    def test_no_raw_hwid_in_file(self):
        with tempfile.TemporaryDirectory() as d:
            dd = Path(d)
            store.save_state(client.LicenseState(status="active"), dd)
            raw = store.state_path(dd).read_text(encoding="utf-8")
            self.assertNotIn("machine_hwid", raw)   # l'empreinte n'est jamais persistée en clair


if __name__ == "__main__":
    unittest.main()
