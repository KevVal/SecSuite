"""Tests du changeur d'adresse MAC (logique pure, sans accès registre ni administrateur)."""

import tempfile
import unittest
from pathlib import Path

from secsuite.network import macchanger as M


class TestMacUtils(unittest.TestCase):
    def test_parse_formats(self):
        want = bytes([0x02, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E])
        for s in ["02-1A-2B-3C-4D-5E", "02:1a:2b:3c:4d:5e", "021A.2B3C.4D5E", "021a2b3c4d5e"]:
            self.assertEqual(M.parse_mac(s), want, s)
        with self.assertRaises(ValueError):
            M.parse_mac("02-1A-2B-3C-4D")
        with self.assertRaises(ValueError):
            M.parse_mac("ZZ1A2B3C4D5E")

    def test_format_and_registry(self):
        mac = bytes([0x02, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E])
        self.assertEqual(M.fmt_mac(mac), "02-1A-2B-3C-4D-5E")
        self.assertEqual(M.to_registry(mac), "021A2B3C4D5E")

    def test_validate(self):
        with self.assertRaises(ValueError):
            M.validate(bytes([1, 0, 0, 0, 0, 1]))  # multicast
        with self.assertRaises(ValueError):
            M.validate(b"\x00" * 6)
        self.assertIsNone(M.validate(bytes([2, 0, 0, 0, 0, 1])))  # unicast + local
        self.assertIsNotNone(M.validate(bytes([0, 0x1A, 0, 0, 0, 1])))  # pas de bit local -> avertissement

    def test_random_respects_flags(self):
        base = bytes([0x00, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E])
        for _ in range(200):
            r = M.random_mac(base, keep_oui=False, local=True)
            self.assertFalse(M.is_multicast(r))
            self.assertTrue(M.is_locally_administered(r))
            k = M.random_mac(base, keep_oui=True, local=False)
            self.assertEqual(k[0:3], base[0:3])  # OUI conservé exactement


class TestBackup(unittest.TestCase):
    def _adapter(self, instance_id: str, override: str | None) -> M.Adapter:
        return M.Adapter(
            reg_subkey="0001", instance_id=instance_id, description="Test NIC",
            connection_name="Ethernet", current_mac="00-11-22-33-44-55",
            permanent_mac="00-11-22-33-44-55", registry_override=override,
            connected=True, physical=True,
        )

    def test_capture_never_overwrites_without_force(self):
        store = M.MacBackup(path=Path(tempfile.gettempdir()) / "unused.json")
        self.assertTrue(store.capture(self._adapter("{A}", None)))
        self.assertFalse(store.capture(self._adapter("{a}", "021122334455")))
        self.assertIsNone(store.get("{A}")["original_registry_value"])
        self.assertTrue(store.capture(self._adapter("{A}", "021122334455"), force=True))
        self.assertEqual(len(store.data["entries"]), 1)
        self.assertEqual(store.get("{A}")["original_registry_value"], "021122334455")

    def test_roundtrip_file(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "backup.json"
            store = M.MacBackup.load(path)
            store.capture(self._adapter("{B}", None))
            store.save()
            again = M.MacBackup.load(path)
            self.assertEqual(len(again.data["entries"]), 1)
            self.assertEqual(again.data["entries"][0]["original_mac"], "00-11-22-33-44-55")

    def test_norm(self):
        self.assertEqual(M._norm(" 02aabb "), "02AABB")
        self.assertIsNone(M._norm(""))
        self.assertIsNone(M._norm(None))


if __name__ == "__main__":
    unittest.main()


class TestWifiAndVerification(unittest.TestCase):
    """Registre et cartes simulés (unittest.mock) : jamais d'écriture réelle."""

    def adapter(self, wireless=True, override=None, current="D4-54-8B-96-8C-73"):
        return M.Adapter("0000", "{GUID}", "Intel(R) Wireless-AC 9560", "Wi-Fi", current, "D4-54-8B-96-8C-73",
                         override, True, True, wireless)

    def test_wifi_compatible_and_effective(self):
        self.assertEqual(M.fmt_mac(M.wifi_compatible(M.parse_mac("D4-54-8B-57-5F-D9"))), "D6-54-8B-57-5F-D9")
        self.assertEqual(M.wifi_compatible(bytes([0x03, 0, 0, 0, 0, 1]))[0], 0x02)   # multicast retiré
        self.assertFalse(self.adapter(override="D4548B575FD9").override_effective)   # ignorée par le pilote
        self.assertTrue(self.adapter(override="D6548B575FD9", current="D6-54-8B-57-5F-D9").override_effective)

    def test_wifi_refuses_manufacturer_prefix(self):
        with self.assertRaises(ValueError) as cm:
            M.apply_mac(self.adapter(), M.parse_mac("D4-54-8B-57-5F-D9"), restart=False,
                        backup=M.MacBackup(path=Path(tempfile.mkdtemp()) / "b.json", data={"version": 1, "entries": []}))
        self.assertIn("D6-54-8B-57-5F-D9", str(cm.exception))

    def test_ignored_address_is_rolled_back(self):
        from unittest import mock
        reg = {"0000": None}
        with mock.patch.object(M, "read_registry_override", side_effect=lambda k: reg[k]), \
                mock.patch.object(M, "set_registry_override", side_effect=lambda k, v: reg.__setitem__(k, v)), \
                mock.patch.object(M, "restart_adapter"), \
                mock.patch.object(M, "live_mac", return_value="D4-54-8B-96-8C-73"), \
                mock.patch.object(M, "_log"):
            store = M.MacBackup(path=Path(tempfile.mkdtemp()) / "b.json", data={"version": 1, "entries": []})
            with self.assertRaises(M.MacNotApplied):
                M.apply_mac(self.adapter(), M.parse_mac("D6-54-8B-57-5F-D9"), backup=store, wait=0.1)
        self.assertIsNone(reg["0000"])   # aucune valeur « fantôme » laissée dans le registre

    def test_applied_address_is_verified(self):
        from unittest import mock
        reg = {"0000": None}
        with mock.patch.object(M, "read_registry_override", side_effect=lambda k: reg[k]), \
                mock.patch.object(M, "set_registry_override", side_effect=lambda k, v: reg.__setitem__(k, v)), \
                mock.patch.object(M, "restart_adapter"), \
                mock.patch.object(M, "live_mac", return_value="D6-54-8B-57-5F-D9"), \
                mock.patch.object(M, "_log"):
            store = M.MacBackup(path=Path(tempfile.mkdtemp()) / "b.json", data={"version": 1, "entries": []})
            M.apply_mac(self.adapter(), M.parse_mac("D6-54-8B-57-5F-D9"), backup=store, wait=0.1)
        self.assertEqual(reg["0000"], "D6548B575FD9")
