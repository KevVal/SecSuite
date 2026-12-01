"""Guide illustré des composants : diagnostic XMP / EXPO et cohérence des fiches."""

import unittest

from secsuite.guides import hardware as H


def inv(kind, speed, rated, cpu="Intel(R) Core(TM) i7-12700K"):
    return {"ram": [{"SMBIOSMemoryType": kind, "ConfiguredClockSpeed": speed, "Speed": rated}],
            "cpu": [{"Name": cpu, "Manufacturer": "AuthenticAMD" if "AMD" in cpu else "GenuineIntel"}]}


class XmpTests(unittest.TestCase):
    def test_profile_enabled(self):
        state, msg, p = H.xmp_status(inv(26, 3600, 3600))
        self.assertEqual(state, "on")
        self.assertEqual(p["profile"], "XMP")
        self.assertIn("3600", msg.format(**p))

    def test_profile_not_enabled(self):
        state, msg, p = H.xmp_status(inv(26, 2133, 3600))
        self.assertEqual(state, "off")
        self.assertIn("3600", msg.format(**p))

    def test_standard_jedec(self):  # ex. portable DDR4-2667 : rien à activer
        self.assertEqual(H.xmp_status(inv(26, 2667, 2667))[0], "standard")

    def test_amd_ddr5_is_expo(self):
        state, _, p = H.xmp_status(inv(34, 6000, 6000, cpu="AMD Ryzen 7 7800X3D"))
        self.assertEqual((state, p["profile"]), ("on", "EXPO"))
        self.assertEqual(H.xmp_status(inv(26, 3600, 3600, cpu="AMD Ryzen 5 5600X"))[2]["profile"], "DOCP / XMP")

    def test_soldered_and_unknown(self):
        self.assertEqual(H.xmp_status(inv(35, 6400, 6400))[0], "soldered")
        self.assertEqual(H.xmp_status({})[0], "unknown")
        self.assertEqual(H.xmp_status(None)[0], "unknown")
        self.assertEqual(H.xmp_status(inv(26, 0, 0))[0], "unknown")

    def test_messages_are_declared(self):
        for state_inv in (inv(26, 3600, 3600), inv(26, 2133, 3600), inv(26, 2667, 2667), inv(35, 6400, 6400), {}):
            self.assertIn(H.xmp_status(state_inv)[1], H.XMP_MESSAGES)


class ContentTests(unittest.TestCase):
    def test_every_drawn_component_has_a_sheet(self):
        from secsuite.ui.hardware_view import SHAPES
        self.assertEqual({s[0] for s in SHAPES}, set(H.HARDWARE))

    def test_sheets_well_formed(self):
        for key, c in H.HARDWARE.items():
            self.assertTrue(c["name"] and c["summary"] and c["sections"], key)
            if c["table"]:
                _, headers, rows = c["table"]
                self.assertTrue(all(len(r) == len(headers) for r in rows), key)


if __name__ == "__main__":
    unittest.main()
