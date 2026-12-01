"""Type de réseau : analyse des sorties Windows (FR / EN) et classement domestique / public."""

import unittest

from secsuite.network import netprofile as N


class NetProfileTests(unittest.TestCase):
    def test_parse_profiles_enum_as_int_or_text(self):
        out = N.parse_profiles('[{"InterfaceAlias":"Wi-Fi","Name":"Bbox-EK-Plus 2","NetworkCategory":0,"IPv4Connectivity":4},'
                               '{"InterfaceAlias":"Ethernet","Name":"Bureau","NetworkCategory":"DomainAuthenticated"}]')
        self.assertEqual([(p["interface"], p["category"]) for p in out], [("Wi-Fi", "Public"), ("Ethernet", "DomainAuthenticated")])
        self.assertEqual(N.parse_profiles('{"InterfaceAlias":"Wi-Fi","Name":"x","NetworkCategory":1}')[0]["category"], "Private")
        self.assertEqual(N.parse_profiles("garbage"), [])

    def test_parse_wlan_french_and_english(self):
        fr = "    État                  : connecté\n    SSID                  : Bbox-EK-Plus\n    Authentification : WPA3-Personnel  (H2E)\n"
        en = "    State                  : connected\n    SSID                   : Starbucks\n    Authentication         : Open\n"
        self.assertEqual(N.parse_wlan(fr), {"ssid": "Bbox-EK-Plus", "auth": "WPA3-Personnel  (H2E)", "connected": True})
        self.assertEqual(N.parse_wlan(en)["auth"], "Open")

    def test_classification(self):
        cafe = N.classify(N.NetInfo("Wi-Fi", "Starbucks", "Private", wifi=True, auth="Ouvert"), set())
        self.assertEqual(cafe.kind, "public")           # Wi-Fi ouvert : public même si Windows le dit privé
        box = N.classify(N.NetInfo("Wi-Fi", "Bbox-EK-Plus", "Public", wifi=True, auth="WPA3-Personnel"), set())
        self.assertEqual((box.kind, box.isp_box), ("public", True))
        self.assertTrue(any("Bbox" in r for r in box.reasons))
        trusted = N.classify(N.NetInfo("Wi-Fi", "Bbox-EK-Plus", "Public", wifi=True, auth="WPA3-Personnel"), {"Bbox-EK-Plus"})
        self.assertEqual(trusted.kind, "private")
        self.assertEqual(N.classify(N.NetInfo("Ethernet", "LAN", "Private"), set()).kind, "private")
        self.assertEqual(N.classify(N.NetInfo("Ethernet", "Corp", "DomainAuthenticated"), set()).kind, "domain")
        self.assertEqual(N.classify(N.NetInfo(), set()).kind, "offline")


if __name__ == "__main__":
    unittest.main()
