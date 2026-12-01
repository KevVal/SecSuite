"""Saisie de l'expiration MM/AA : insertion automatique du « / »."""

import unittest

from secsuite.darkweb.identity import format_expiry_input as f


class ExpiryInputTests(unittest.TestCase):
    def test_typing(self):
        steps = [("0", "0"), ("04", "04/"), ("04/2", "04/2"), ("04/27", "04/27"), ("04/271", "04/27")]
        for typed, expected in steps:
            self.assertEqual(f(typed), expected, typed)

    def test_digits_only(self):
        self.assertEqual(f("0427"), "04/27")
        self.assertEqual(f("12a3"), "12/3")

    def test_single_digit_month(self):
        self.assertEqual(f("4"), "04/")
        self.assertEqual(f("1"), "1")  # 10, 11 ou 12 possibles

    def test_backspace_removes_slash(self):
        self.assertEqual(f("04", deleting=True), "04")
        self.assertEqual(f("0", deleting=True), "0")
        self.assertEqual(f("04/2", deleting=True), "04/2")

    def test_paste_four_digit_year(self):
        self.assertEqual(f("04/2027"), "04/27")
        self.assertEqual(f("4/2027"), "04/27")


if __name__ == "__main__":
    unittest.main()
