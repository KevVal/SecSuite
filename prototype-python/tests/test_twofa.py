# -*- coding: utf-8 -*-
import os
import tempfile
import unittest

from secsuite.twofa import totp, qrcode
from secsuite.twofa.store import TwoFAStore, TwoFAError
from secsuite.twofa.totp import Account


class TotpTests(unittest.TestCase):
    SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"   # base32 de "12345678901234567890"

    def test_rfc6238_vectors(self):
        for t, exp in [(59, "94287082"), (1111111109, "07081804"), (1234567890, "89005924"),
                       (2000000000, "69279037")]:
            self.assertEqual(totp.totp(self.SECRET, 8, 30, "SHA1", now=t), exp)

    def test_sha256_sha512_vectors(self):
        sec32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA"            # 20 → le vecteur SHA256 utilise 32 octets
        # vérifie surtout que les algos ne lèvent pas et donnent 8 chiffres
        self.assertEqual(len(totp.totp(sec32, 8, 30, "SHA256", now=59)), 8)
        self.assertEqual(len(totp.totp(sec32, 8, 30, "SHA512", now=59)), 8)

    def test_bad_secret(self):
        with self.assertRaises(totp.OtpError):
            totp.totp("not base32 !!!", 6)

    def test_parse_and_build_uri_roundtrip(self):
        a = totp.parse_uri("otpauth://totp/Nexus%20Mods:user@mail.com?secret=" + self.SECRET +
                           "&issuer=Nexus%20Mods&digits=6&period=30&algorithm=SHA1")
        self.assertEqual(a.issuer, "Nexus Mods")
        self.assertEqual(a.label, "user@mail.com")
        self.assertEqual(a.digits, 6)
        a2 = totp.parse_uri(totp.build_uri(a))
        self.assertEqual((a2.issuer, a2.label, a2.secret, a2.digits, a2.period),
                         (a.issuer, a.label, a.secret, a.digits, a.period))

    def test_hotp_rejected(self):
        with self.assertRaises(totp.OtpError):
            totp.parse_uri("otpauth://hotp/x?secret=" + self.SECRET + "&counter=0")

    def test_time_remaining(self):
        self.assertAlmostEqual(totp.time_remaining(30, now=59), 1.0, places=6)
        self.assertAlmostEqual(totp.time_remaining(30, now=30), 30.0, places=6)


class StoreTests(unittest.TestCase):
    def test_create_add_reload_wrongpw(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "twofa.json")
            s = TwoFAStore(p)
            self.assertFalse(s.exists())
            s.create("maître")
            s.add(Account(issuer="Nexus Mods", label="me", secret="GEZDGNBVGY3TQOJQ"))
            self.assertTrue(s.unlocked)
            s2 = TwoFAStore(p)
            with self.assertRaises(TwoFAError):
                s2.unlock("faux")
            s2.unlock("maître")
            self.assertEqual(len(s2.accounts), 1)
            self.assertEqual(s2.accounts[0].issuer, "Nexus Mods")
            s2.remove(0)
            TwoFAStore(p).unlock("maître")

    def test_locked_operations_raise(self):
        with tempfile.TemporaryDirectory() as d:
            s = TwoFAStore(os.path.join(d, "twofa.json"))
            with self.assertRaises(TwoFAError):
                s.add(Account(secret="GEZDGNBVGY3TQOJQ"))

    def test_separate_format_name(self):
        # le fichier 2FA ne doit PAS se faire passer pour un coffre de mots de passe
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "twofa.json")
            TwoFAStore(p).create("x")
            import json
            doc = json.loads(open(p, encoding="utf-8").read())
            self.assertEqual(doc["format"], "secsuite-2fa")


class QrTests(unittest.TestCase):
    def test_rs_generator_matches_published(self):
        # exposants alpha des polynômes générateurs Reed-Solomon (valeurs du standard)
        gen7 = [qrcode._LOG[c] for c in qrcode._rs_generator(7)]
        self.assertEqual(gen7, [0, 87, 229, 146, 149, 238, 102, 21])
        gen10 = [qrcode._LOG[c] for c in qrcode._rs_generator(10)]
        self.assertEqual(gen10, [0, 251, 67, 46, 61, 118, 70, 64, 94, 32, 45])

    def test_gf_inverse_consistency(self):
        for a in range(1, 256):
            self.assertEqual(qrcode._gf_mul(a, qrcode._EXP[255 - qrcode._LOG[a]]), 1)

    def test_byte_capacities_match_spec(self):
        # capacités octets connues (mode OCTET)
        self.assertEqual(qrcode._capacity_bytes(1, "M"), 14)
        self.assertEqual(qrcode._capacity_bytes(2, "M"), 26)
        self.assertEqual(qrcode._capacity_bytes(3, "M"), 42)
        self.assertEqual(qrcode._capacity_bytes(1, "L"), 17)
        self.assertEqual(qrcode._capacity_bytes(10, "L"), 271)

    def test_encode_structure(self):
        mat = qrcode.encode("otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ&issuer=x", "M")
        n = len(mat)
        self.assertEqual(n % 4, 1)                    # taille = 4*version+17
        self.assertTrue(all(len(row) == n for row in mat))
        # repères aux trois coins : motif 7x7 avec centre 3x3 sombre
        for (r, c) in [(0, 0), (0, n - 7), (n - 7, 0)]:
            self.assertEqual(mat[r][c], 1)
            self.assertEqual(mat[r + 1][c + 1], 0)    # anneau blanc
            self.assertEqual(mat[r + 3][c + 3], 1)    # centre sombre
        # synchro : alternance sur la ligne 6 entre les repères
        self.assertEqual(mat[6][8], 1)
        self.assertEqual(mat[6][9], 0)

    def test_quiet_zone(self):
        mat = qrcode.matrix_with_quiet_zone("hello", "M", quiet=4)
        self.assertTrue(all(v == 0 for v in mat[0]))          # bord entièrement clair
        self.assertTrue(all(row[0] == 0 for row in mat))

    def test_too_large_raises(self):
        with self.assertRaises(ValueError):
            qrcode.encode("x" * 500, "M")


if __name__ == "__main__":
    unittest.main()
