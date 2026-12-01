import base64
import hashlib
import os
import tempfile
import unittest
from pathlib import Path

from secsuite.webcheck import SiteLists, check
from secsuite.webcheck.domains import onion_lookalike, onion_v3_valid, parse, registered_domain


def make_onion(prefix: str = "") -> str:
    """Génère une adresse v3 valide à partir d'une clé aléatoire (aucune adresse réelle)."""
    while True:
        pub = os.urandom(32)
        csum = hashlib.sha3_256(b".onion checksum" + pub + b"\x03").digest()[:2]
        label = base64.b32encode(pub + csum + b"\x03").decode().lower()
        if label.startswith(prefix):
            return label + ".onion"


class DomainTests(unittest.TestCase):
    def test_registered_domain(self):
        self.assertEqual(registered_domain("www.impots.gouv.fr"), "impots.gouv.fr")
        self.assertEqual(registered_domain("a.b.paypal.com"), "paypal.com")
        self.assertEqual(registered_domain("shop.amazon.co.uk"), "amazon.co.uk")

    def test_parse_userinfo_trick(self):
        a = parse("https://paypal.com@evil.example/login")
        self.assertEqual(a.host, "evil.example")
        self.assertTrue(a.has_userinfo)

    def test_onion_checksum(self):
        good = make_onion()
        self.assertTrue(onion_v3_valid(good))
        bad = ("a" if good[0] != "a" else "b") + good[1:]
        self.assertFalse(onion_v3_valid(bad))

    def test_onion_lookalike(self):
        official = make_onion()
        self.assertIsNone(onion_lookalike(official, {official}))
        clone = official[:6] + make_onion()[6:]
        self.assertEqual(onion_lookalike(clone, {official}), official)


class CheckerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "feed_openphish.txt").write_text("https://phish.example.net/login\n")
        (self.root / "feed_phishing_database.txt").write_text("bad-domain.example\n")
        self.lists = SiteLists(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def level(self, url):
        return check(url, self.lists).level

    def test_trusted(self):
        for u in ("https://www.paypal.com", "impots.gouv.fr", "https://www.service-public.fr/x"):
            self.assertEqual(self.level(u), "trusted", u)

    def test_feeds(self):
        self.assertEqual(self.level("https://phish.example.net/login"), "scam")
        self.assertEqual(self.level("http://www.bad-domain.example/a"), "scam")

    def test_heuristics(self):
        self.assertEqual(self.level("http://paypal-secure-login.xyz/verify"), "scam")
        self.assertIn(self.level("https://amaz0n.fr"), ("suspicious", "scam"))
        self.assertIn(self.level("https://paypal.com@evil.example"), ("suspicious", "scam"))
        self.assertEqual(self.level("https://boulangerie-dupont.fr"), "safe")

    def test_user_lists(self):
        self.lists.add("scam_domains", "arnaque.example")
        self.assertEqual(self.level("https://shop.arnaque.example"), "scam")
        self.lists.remove("scam_domains", "arnaque.example")
        self.lists.add("trusted_domains", "boulangerie-dupont.fr")
        self.assertEqual(SiteLists(self.root).user["scam_domains"], set())
        self.assertEqual(self.level("https://boulangerie-dupont.fr"), "trusted")

    def test_onion_verdicts(self):
        official = make_onion()
        self.lists.add("trusted_onions", official, "Officiel")
        self.assertEqual(self.level(f"http://{official}/"), "trusted")
        self.assertEqual(self.level(official[:6] + make_onion()[6:]), "scam")
        self.assertEqual(self.level("abcdefghijklmnop.onion"), "scam")  # v2 obsolète
        self.assertEqual(self.level(make_onion()), "safe")  # valide mais inconnue
        scam = make_onion()
        self.lists.add("scam_onions", scam)
        self.assertEqual(self.level(scam), "scam")


if __name__ == "__main__":
    unittest.main()


class CompletedBaseTests(unittest.TestCase):
    """Bases catégorisées (phishing / malware / arnaque), sites reconnus (Tranco), plateformes de contenu."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        r = Path(self.tmp.name)
        (r / "feed_openphish.txt").write_text("https://sites.google.com/view/faux-paypal\n")
        (r / "feed_phishing_database.txt").write_text("sites.google.com\nevil-login.example\n")
        (r / "feed_phishing_army.txt").write_text("# commentaire\n0.0.0.0 army-phish.example\n")
        (r / "feed_hagezi_tif.txt").write_text("*.c2-server.example\n")
        (r / "feed_hagezi_fake.txt").write_text("||fausse-boutique.example^\n")
        (r / "feed_tranco.txt").write_text("google.com\nlemonde.fr\ngithub.io\n")
        self.lists = SiteLists(r)

    def tearDown(self):
        self.tmp.cleanup()

    def test_categories_and_formats(self):
        self.assertEqual(check("http://c2-server.example", self.lists).level, "scam")
        self.assertIn("malveillants", check("http://c2-server.example", self.lists).signals[0].text)
        self.assertIn("Faux site", check("https://fausse-boutique.example", self.lists).signals[0].text)
        self.assertEqual(check("army-phish.example", self.lists).level, "scam")

    def test_popular_site_is_known_but_never_trusted_blindly(self):
        v = check("https://www.lemonde.fr", self.lists)
        self.assertEqual(v.level, "known")
        self.assertIn("2", v.signals[0].text)          # rang 2 dans ce faux classement
        v = check("https://monsite.github.io/login", self.lists)
        self.assertNotEqual(v.level, "known")          # hébergeur de contenu : pas de bonus de popularité
        self.assertTrue(any("n'importe qui" in s.text for s in v.signals))

    def test_platform_entry_does_not_flag_every_page(self):
        self.assertNotEqual(check("https://sites.google.com/view/club-de-foot", self.lists).level, "scam")
        self.assertEqual(check("https://sites.google.com/view/faux-paypal", self.lists).level, "scam")  # URL exacte
        self.assertNotEqual(check("https://sites.google.com/view/club-de-foot", self.lists).level, "trusted")
