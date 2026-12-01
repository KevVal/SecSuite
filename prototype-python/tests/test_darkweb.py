import hashlib
import unittest

from secsuite.darkweb import password_pwned_count


class HibpTests(unittest.TestCase):
    def setUp(self):
        digest = hashlib.sha1(b"password").hexdigest().upper()
        self.prefix, self.suffix = digest[:5], digest[5:]
        self.sent = []

    def fetch(self, body):
        def _fetch(prefix):
            self.sent.append(prefix)
            return body
        return _fetch

    def test_k_anonymity_only_prefix_sent(self):
        password_pwned_count("password", self.fetch(""))
        self.assertEqual(self.sent, [self.prefix])
        self.assertEqual(len(self.sent[0]), 5)

    def test_found(self):
        body = f"0000000000000000000000000000000000A:3\r\n{self.suffix}:9545824\r\n"
        self.assertEqual(password_pwned_count("password", self.fetch(body)), 9545824)

    def test_not_found(self):
        body = "0000000000000000000000000000000000A:3\r\n"
        self.assertEqual(password_pwned_count("password", self.fetch(body)), 0)

    def test_padding_entry_counts_as_zero(self):
        self.assertEqual(password_pwned_count("password", self.fetch(f"{self.suffix}:0")), 0)


if __name__ == "__main__":
    unittest.main()
