import unittest

from secsuite.vault import generate_password
from secsuite.vault.strength import estimate, reused


class StrengthTests(unittest.TestCase):
    def test_ordering(self):
        self.assertEqual(estimate("").score, 0)
        self.assertLessEqual(estimate("123456").score, 1)
        self.assertLessEqual(estimate("aaaaaaaaaaaaaaaa").score, 1)  # répétitions pénalisées
        self.assertGreaterEqual(estimate(generate_password(20)).score, 4)

    def test_reused(self):
        r = reused({"a": "x", "b": "x", "c": "y"})
        self.assertEqual(r, {"a": ["b"], "b": ["a"]})
        self.assertEqual(reused({"a": "x", "b": "y"}), {})


if __name__ == "__main__":
    unittest.main()
