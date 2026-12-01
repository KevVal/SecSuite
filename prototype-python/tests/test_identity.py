import unittest
from unittest import mock

from secsuite.darkweb import identity as I


class IdentityTests(unittest.TestCase):
    def test_luhn(self):
        self.assertTrue(I.luhn_valid("4111 1111 1111 1111"))   # numéro de test public Visa
        self.assertFalse(I.luhn_valid("4111 1111 1111 1112"))
        self.assertEqual(I.card_network("5555555555554444"), "Mastercard")

    def test_card_networks(self):
        # Numéros de test publics des réseaux (documentations Stripe / PayPal), tous valides Luhn
        cases = {
            "4111111111111111": "Visa", "4000056655665556": "Visa",
            "5555555555554444": "Mastercard", "2223003122003222": "Mastercard",
            "378282246310005": "American Express", "371449635398431": "American Express",
            "6011111111111117": "Discover", "6445644564456445": "Discover", "6500000000000002": "Discover",
            "6221260000000000": "Discover",
            "3566002020360505": "JCB", "3528000000000007": "JCB",
            "30569309025904": "Diners Club", "36227206271667": "Diners Club", "3095000000000000": "Diners Club",
            "6200000000000005": "UnionPay", "6229250000000000": "Discover", "6229260000000000": "UnionPay",
            "6759649826438453": "Maestro", "5018000000000009": "Maestro", "6304000000000000": "Maestro",
            "9999999999999995": "Autre réseau", "": "Autre réseau", "4": "Visa",
        }
        for number, expected in cases.items():
            self.assertEqual(I.card_network(number), expected, number)
        self.assertEqual(I.card_network("3782 822463 10005"), "American Express")  # espaces ignorés

    def test_every_network_has_a_logo(self):
        from secsuite.ui import brands
        for net in ("Visa", "Mastercard", "American Express", "Discover", "JCB", "Diners Club", "UnionPay",
                    "Maestro"):
            self.assertIsNotNone(brands.find(net), net)

    def test_nir(self):
        # NIR fictif construit pour le test : clé = 97 - (n mod 97)
        body = "1850775123456"
        key = 97 - int(body) % 97
        self.assertTrue(I.nir_valid(f"{body}{key:02d}"))
        self.assertFalse(I.nir_valid(f"{body}{(key + 1) % 100:02d}"))
        corse = "185072A123456"
        n = int(corse.replace("2A", "19")) - 1000000
        self.assertTrue(I.nir_valid(f"{corse}{97 - n % 97:02d}"))

    def test_card_never_sent(self):
        with mock.patch("urllib.request.urlopen") as net:
            r = I.check("card", "4111111111111111")
            net.assert_not_called()
        self.assertEqual(r.sent_to, [])
        self.assertNotIn("41111111", r.summary)  # numéro masqué

    def test_email_breaches_parsing(self):
        def fake(url, headers=None):
            return 200, {"breaches": [["Adobe", "LinkedIn"]]}
        with mock.patch.object(I, "get_secret", return_value=None):
            found, used = I.email_breaches("Alice@Example.org", fetch=fake)
        self.assertEqual((found, used), (["Adobe", "LinkedIn"], ["XposedOrNot"]))

    def test_email_not_found(self):
        with mock.patch.object(I, "get_secret", return_value=None):
            self.assertEqual(I.email_breaches("a@b.fr", fetch=lambda u, h=None: (404, None))[0], [])

    def test_invalid_email(self):
        with self.assertRaises(I.IdentityError):
            I.email_breaches("pas-un-email")


if __name__ == "__main__":
    unittest.main()
