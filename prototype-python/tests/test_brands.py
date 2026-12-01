"""Base de logos intégrée : reconnaissance des marques et indépendance logo / état favori."""

import unittest

from secsuite.ui import brands, logos


class BrandMatchTests(unittest.TestCase):
    def check(self, text, expected):
        b = brands.find(text)
        self.assertEqual(b.id if b else None, expected, text)

    def test_names(self):
        for text, expected in [("Google", "google"), ("Steam", "steam"), ("Amazon", "amazon"),
                               ("Compte Amazon Prime", "amazon"), ("Netflix", "netflix"),
                               ("Battle.net", "battlenet"), ("BoursoBank", "boursobank"),
                               ("Crédit Agricole", "creditagricole"), ("Société Générale", "socgen")]:
            self.check(text, expected)

    def test_longest_alias_wins(self):
        self.check("Uber Eats", "ubereats")
        self.check("Uber", "uber")
        self.check("Amazon Prime Video", "primevideo")
        self.check("Orange Bank", "orangebank")
        self.check("Orange", "orange")
        self.check("La Banque Postale", "labanquepostale")

    def test_domains(self):
        self.check("accounts.google.com", "google")
        self.check("https://store.steampowered.com/login?x=1", "steam")
        self.check("www.amazon.fr", "amazon")
        self.check("amazon.es", "amazon")  # domaine non listé : reconnu par le nom
        self.check("https://www.coinbase.com", "coinbase")

    def test_cards(self):
        for text, expected in [("Mastercard", "mastercard"), ("Visa", "visa"), ("American Express", "amex"),
                               ("AMEX", "amex"), ("Carte N26", "n26"), ("Coinbase Card", "coinbase"),
                               ("Blockchain.com", "blockchain"), ("Revolut Metal", "revolut")]:
            self.check(text, expected)
        self.assertEqual(brands.find("Ma carte perso", "Visa").id, "visa")  # repli sur le réseau
        self.assertIsNone(brands.find("Autre réseau"))

    def test_no_false_positive(self):
        for text in ("Ma note", "Ça marche", "Codes de secours", "", "Divers"):
            self.assertIsNone(brands.find(text), text)

    def test_ids_unique(self):
        ids = [b.id for b in brands.BRANDS]
        self.assertEqual(len(ids), len(set(ids)))


@unittest.skipUnless(logos.PILLOW_OK, "Pillow requis")
class LogoTileTests(unittest.TestCase):
    def setUp(self):
        logos.clear_cache()

    def _logo_part(self, img, favorite):
        x = logos.STAR_W + logos.GAP if favorite is not None else 0
        return img.crop((x, 0, img.width, img.height)).tobytes()

    def test_logo_unchanged_by_favorite(self):
        for name, brand in (("Google", brands.get("google")), ("Mon site perso", None)):
            off, id_off = logos.compose(name, None, False, brand=brand)
            on, id_on = logos.compose(name, None, True, brand=brand)
            self.assertEqual(id_off, id_on)
            self.assertEqual(self._logo_part(off, False), self._logo_part(on, True), name)
            self.assertNotEqual(off.tobytes(), on.tobytes())  # seule l'étoile change

    def test_every_brand_renders(self):
        for b in brands.BRANDS:
            img, ident = logos.compose(b.name, None, None, brand=b)
            self.assertEqual(ident, ("brand", b.id))
            self.assertEqual(img.size, (22, 22))

    def test_corrupt_png_falls_back(self):
        img, ident = logos.compose("Google", b"\x89PNG pas une image", None, brand=brands.get("google"))
        self.assertEqual(ident, ("brand", "google"))


if __name__ == "__main__":
    unittest.main()
