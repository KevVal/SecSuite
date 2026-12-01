"""Inventaire : marque de la mémoire (codes JEDEC / références) et profil des disques (type, format, bus)."""

import unittest

from secsuite import i18n
from secsuite.pcinfo import inventory as I

i18n.set_language("fr")


class RamVendorTests(unittest.TestCase):
    def test_plain_name_kept(self):
        self.assertEqual(I.ram_vendor("Kingston", "KF432C16BB/8")[0], "Kingston")

    def test_jedec_code(self):
        self.assertEqual(I.ram_vendor("80CE", "M471A1K43DB1-CWE")[0], "Samsung")
        self.assertEqual(I.ram_vendor("802C", "")[0], "Micron")

    def test_part_prefix_when_code_unknown(self):
        self.assertEqual(I.ram_vendor("0000", "F4-3600C16-8GVKC")[0], "G.Skill")
        self.assertEqual(I.ram_vendor("", "CMK16GX4M2B3200C16")[0], "Corsair")

    def test_unknown_is_not_guessed(self):  # cas réel : code 01BA, référence non reconnue
        self.assertEqual(I.ram_vendor("01BA", "M4S08S681LJJJ43-12"), (None, "M4S08S681LJJJ43-12"))


class DiskProfileTests(unittest.TestCase):
    def p(self, model, bus, media="", spindle=None, portable=False):
        return I.disk_profile({"Model": model}, {"BusType": bus, "MediaType": media, "SpindleSpeed": spindle}, portable)

    def test_nvme(self):
        d = self.p("WD Green SN350 1TB", "NVMe", "SSD", 0)
        self.assertEqual((d["kind"], d["form"], d["probable"]), ("SSD NVMe", "M.2 2280", True))
        d = self.p("Kioxia BG4 2230 NVMe", "NVMe", "SSD", 0)
        self.assertEqual((d["form"], d["probable"]), ("M.2 2230", False))  # longueur citée dans le modèle

    def test_nvme_behind_raid(self):  # Intel RST : le bus annoncé est RAID
        d = self.p("Micron MTFDHBA512QFD", "RAID", "SSD", 0)
        self.assertEqual(d["kind"], "SSD NVMe")
        self.assertIn("RAID", d["bus"])

    def test_sata_ssd_and_hdd(self):
        self.assertEqual(self.p("Samsung SSD 870 EVO 1TB", "SATA", "SSD", 0)["form"], "2,5 pouces")
        self.assertEqual(self.p("ST2000DM008", "SATA", "HDD", 7200)["form"], "3,5 pouces")
        self.assertEqual(self.p("ST1000LM035", "SATA", "HDD", 5400)["form"], "2,5 pouces")
        self.assertEqual(self.p("WDC WD10EZEX", "SATA", "HDD", 7200, portable=True)["form"], "2,5 pouces")

    def test_usb(self):
        self.assertEqual(self.p("Seagate Expansion", "USB", "HDD", None)["form"], "Externe (USB)")

    def test_match_physical_by_order(self):
        data = {"disks": [{"Model": "A"}, {"Model": "B"}], "physical_disks": [{"FriendlyName": "x"}, {"FriendlyName": "y"}]}
        self.assertEqual([p["FriendlyName"] for _, p in I.match_physical(data)], ["x", "y"])


if __name__ == "__main__":
    unittest.main()
