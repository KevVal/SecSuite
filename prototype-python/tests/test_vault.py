import base64
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from secsuite.vault import KdfParams, Vault, VaultFormatError, WrongPasswordError, generate_password
from secsuite.vault.legacy import migrate, read_legacy

FAST = KdfParams(iterations=1, memory_cost=8 * 1024, lanes=1)  # tests rapides uniquement


class VaultTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "vault.json"

    def tearDown(self):
        self.tmp.cleanup()

    def test_roundtrip(self):
        v = Vault.create(self.path, "maitre-123", FAST)
        v.set("netflix.com", "alice@example.org", "s3cr3t", "perso")
        v.save()
        v2 = Vault.open(self.path, "maitre-123")
        self.assertEqual(v2.entries["netflix.com"].password, "s3cr3t")
        self.assertEqual(v2.entries["netflix.com"].note, "perso")

    def test_reload_reflects_external_write(self):
        # Scénario : la page 2FA ajoute une note « Clés de secours » via une AUTRE instance du coffre.
        page = Vault.create(self.path, "maitre-123", FAST)      # instance « page coffre » (déverrouillée)
        other = Vault.open(self.path, "maitre-123")             # autre composant (page 2FA)
        other.set_note("Clés de secours — Nexus", "code1\ncode2")
        other.save()
        self.assertNotIn("Clés de secours — Nexus", page.notes)  # pas encore visible (copie en mémoire)
        page.reload()
        self.assertIn("Clés de secours — Nexus", page.notes)
        self.assertEqual(page.notes["Clés de secours — Nexus"].content, "code1\ncode2")

    def test_no_plaintext_on_disk(self):
        v = Vault.create(self.path, "maitre-123", FAST)
        v.set("site", "user", "MOT-DE-PASSE-UNIQUE")
        v.save()
        raw = self.path.read_text()
        self.assertNotIn("MOT-DE-PASSE-UNIQUE", raw)
        self.assertNotIn("user", json.loads(raw)["ciphertext"])

    def test_wrong_password(self):
        Vault.create(self.path, "bon", FAST)
        with self.assertRaises(WrongPasswordError):
            Vault.open(self.path, "mauvais")

    def test_tampered_ciphertext_detected(self):
        Vault.create(self.path, "bon", FAST).save()
        doc = json.loads(self.path.read_text())
        ct = bytearray(base64.b64decode(doc["ciphertext"]))
        ct[0] ^= 0x01
        doc["ciphertext"] = base64.b64encode(bytes(ct)).decode()
        self.path.write_text(json.dumps(doc))
        with self.assertRaises(WrongPasswordError):
            Vault.open(self.path, "bon")

    def test_tampered_header_detected(self):
        # Baisser les paramètres KDF dans l'en-tête doit être détecté (AAD)
        Vault.create(self.path, "bon", KdfParams(iterations=2, memory_cost=8 * 1024, lanes=1))
        doc = json.loads(self.path.read_text())
        doc["kdf"]["iterations"] = 1
        self.path.write_text(json.dumps(doc))
        with self.assertRaises(WrongPasswordError):
            Vault.open(self.path, "bon")

    def test_unique_nonce_per_save(self):
        v = Vault.create(self.path, "bon", FAST)
        n1 = json.loads(self.path.read_text())["nonce"]
        v.save()
        n2 = json.loads(self.path.read_text())["nonce"]
        self.assertNotEqual(n1, n2)

    def test_corrupt_file(self):
        self.path.write_text("pas du json")
        with self.assertRaises(VaultFormatError):
            Vault.open(self.path, "x")

    def test_create_refuses_overwrite(self):
        Vault.create(self.path, "a", FAST)
        with self.assertRaises(FileExistsError):
            Vault.create(self.path, "b", FAST)

    def test_empty_master_rejected(self):
        with self.assertRaises(ValueError):
            Vault.create(self.path, "", FAST)

    def test_cards(self):
        from datetime import date
        v = Vault.create(self.path, "m", FAST)
        c = v.set_card(" Visa perso ", "  Jean   Dupont ", "4111 1111 1111 1111", "7/2029", "123", "n")
        self.assertEqual((c.holder, c.number, c.expiry, c.masked), ("Jean Dupont", "4111111111111111", "07/29", "•••• 1111"))
        self.assertEqual(c.grouped, "4111 1111 1111 1111")
        v.save()
        self.assertNotIn("4111111111111111", self.path.read_text())
        v2 = Vault.open(self.path, "m")
        self.assertEqual(v2.cards["Visa perso"].cvv, "123")
        self.assertTrue(v2.cards["Visa perso"].is_expired(date(2029, 8, 1)))
        self.assertFalse(v2.cards["Visa perso"].is_expired(date(2029, 7, 31)))
        for bad in (("J", "4111111111111112", "07/29", "123"), ("J", "4111111111111111", "13/29", "123"),
                    ("J", "4111111111111111", "07/29", "12"), ("", "4111111111111111", "07/29", "123")):
            with self.assertRaises(ValueError):
                v.set_card("x", *bad)
        v2.delete_card("Visa perso")
        self.assertEqual(v2.cards, {})

    def test_vault_without_cards_section_still_opens(self):
        # coffre créé avant l'ajout des cartes (fixture Python d'origine)
        old = Path(__file__).resolve().parents[2] / "core-engine/password-vault/tests/fixtures/python_v1.json"
        self.assertEqual(Vault.open(old, "fixture-pass").cards, {})

    def test_notes_favorites_reprompt_roundtrip(self):
        v = Vault.create(self.path, "maitre-123", FAST)
        v.set("Banque", "moi", "pw", url="https://banque.example", favorite=True, reprompt=True)
        v.set("Banque", "moi", "pw2")  # options conservées si non précisées
        v.set_note("Wi-Fi", "SSID : maison\nClé : SECRET-NOTE", reprompt=True)
        v.set_card("Visa", "A B", "4111111111111111", "07/29", "123", favorite=True)
        v.save()
        self.assertNotIn("SECRET-NOTE", self.path.read_text())
        v2 = Vault.open(self.path, "maitre-123")
        e = v2.entries["Banque"]
        self.assertEqual((e.password, e.url, e.favorite, e.reprompt), ("pw2", "https://banque.example", True, True))
        self.assertTrue(v2.notes["Wi-Fi"].reprompt)
        self.assertTrue(v2.notes["Wi-Fi"].updated)
        self.assertEqual([(k, key) for k, key, _ in v2.favorites()], [("entries", "Banque"), ("cards", "Visa")])
        self.assertFalse(v2.toggle_favorite("cards", "Visa"))

    def test_verify_master(self):
        v = Vault.create(self.path, "maitre-123", FAST)
        self.assertTrue(v.verify_master("maitre-123"))
        self.assertFalse(v.verify_master("maitre-124"))
        self.assertFalse(v.verify_master(""))

    def test_rename_keeps_options(self):
        v = Vault.create(self.path, "m", FAST)
        v.set("Battle", "u", "p", favorite=True)
        v.set("Autre", "u", "p")
        v.rename("entries", "Battle", "Battle.net")
        self.assertTrue(v.entries["Battle.net"].favorite)
        with self.assertRaises(ValueError):
            v.rename("entries", "Autre", "Battle.net")

    def test_unknown_future_fields_ignored(self):
        v = Vault.create(self.path, "m", FAST)
        from secsuite.vault import crypto
        payload = json.dumps({"entries": {"s": {"user": "u", "password": "p", "champ_futur": 1}},
                              "notes": {"n": {"content": "c", "autre": True}}}).encode()
        self.path.write_text(crypto.encrypt_document(v._key, v._salt, v._params, payload))
        v2 = Vault.open(self.path, "m")
        self.assertEqual((v2.entries["s"].user, v2.notes["n"].content), ("u", "c"))

    def test_generator_charsets(self):
        from secsuite.vault.store import charset_size
        p = generate_password(10, False, lower=False, upper=False, digits=True)
        self.assertTrue(p.isdigit() and len(p) == 10)
        p = generate_password(40, True, lower=False, upper=True, digits=False)
        self.assertTrue(all(c.isupper() or not c.isalnum() for c in p))
        self.assertEqual(charset_size(True, True, True, True), 26 + 26 + 10 + 23)
        with self.assertRaises(ValueError):
            generate_password(12, False, lower=False, upper=False, digits=False)

    def test_crack_estimates(self):
        from secsuite.vault.strength import crack_report, format_duration, random_entropy
        self.assertEqual(format_duration(0.5), "instantané")
        self.assertEqual(format_duration(90), "1 minute")
        weak, strong = crack_report(random_entropy(6, 10)), crack_report(random_entropy(20, 85))
        self.assertEqual(weak[-1][1], "instantané")
        self.assertIn("Univers", strong[-1][1])

    def test_generate_password(self):
        pwds = {generate_password(24) for _ in range(50)}
        self.assertEqual(len(pwds), 50)
        for p in pwds:
            self.assertEqual(len(p), 24)
            self.assertTrue(any(c.isdigit() for c in p) and any(c.isupper() for c in p))
        with self.assertRaises(ValueError):
            generate_password(3)


RUST_FIXTURE = Path(__file__).resolve().parents[2] / "core-engine/password-vault/tests/fixtures/rust_v1.json"


@unittest.skipUnless(RUST_FIXTURE.is_file(), "fixture Rust absente (cargo run --example write_fixture)")
class RustCompatibilityTests(unittest.TestCase):
    def test_opens_vault_written_by_rust(self):
        v = Vault.open(RUST_FIXTURE, "fixture-pass")
        e = v.entries["proton.me"]
        self.assertEqual((e.user, e.password, e.note), ("carol", "Rust-é-Pass!", "écrit par Rust"))

    def test_card_written_by_rust(self):
        c = Vault.open(RUST_FIXTURE, "fixture-pass").cards["Visa test"]
        self.assertEqual((c.holder, c.number, c.expiry, c.cvv), ("Carol Dupont", "4111111111111111", "07/29", "123"))

    def test_notes_and_options_written_by_rust(self):
        v = Vault.open(RUST_FIXTURE, "fixture-pass")
        e = v.entries["Banque"]
        self.assertEqual((e.url, e.favorite, e.reprompt), ("https://banque.example", True, True))
        n = v.notes["Wi-Fi maison"]
        self.assertEqual((n.content, n.favorite, n.updated), ("SSID : maison\nClé : rust-wifi-é", True,
                                                               "2026-11-18T10:00:00"))

    def test_rust_fixture_wrong_password(self):
        with self.assertRaises(WrongPasswordError):
            Vault.open(RUST_FIXTURE, "faux")


class LegacyMigrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.salt = os.urandom(16)
        (self.dir / "sel.dat").write_bytes(self.salt)

    def tearDown(self):
        self.tmp.cleanup()

    def _write_gui_format(self, master, data):
        key = master.encode() + self.salt
        for _ in range(50000):
            key = hashlib.sha256(key).digest()
        nonce = os.urandom(12)
        blob = nonce + AESGCM(key).encrypt(nonce, json.dumps(data).encode(), None)
        (self.dir / "coffre_fort.dat").write_text(base64.b64encode(blob).decode())

    def test_migrate_gui_format(self):
        self._write_gui_format("ancien", {"google.com": {"user": "bob", "pass": "pw", "note": "n"}})
        dest = self.dir / "vault.json"
        vault, fmt = migrate(self.dir / "coffre_fort.dat", self.dir / "sel.dat", "ancien", dest, FAST)
        self.assertEqual(fmt, "gui-sha256-gcm")
        self.assertEqual(Vault.open(dest, "ancien").entries["google.com"].user, "bob")

    def test_migrate_cli_cfb_format(self):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
        from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
        from secsuite.vault.legacy import CFB
        key = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=self.salt, iterations=100000).derive(b"cli")
        iv = os.urandom(16)
        enc = Cipher(algorithms.AES(key), CFB(iv)).encryptor()
        ct = enc.update(json.dumps({"s": {"user": "u", "pass": "p"}}).encode()) + enc.finalize()
        (self.dir / "coffre_fort.dat").write_text(base64.b64encode(iv + ct).decode())
        data, fmt = read_legacy(self.dir / "coffre_fort.dat", self.dir / "sel.dat", "cli")
        self.assertEqual(fmt, "cli-pbkdf2-cfb")
        self.assertEqual(data["s"]["pass"], "p")

    def test_plaintext_legacy_detected(self):
        data = {"x": {"user": "u", "pass": "p"}}
        (self.dir / "coffre_fort.dat").write_text(base64.b64encode(json.dumps(data).encode()).decode())
        _, fmt = read_legacy(self.dir / "coffre_fort.dat", self.dir / "sel.dat", "peu-importe")
        self.assertEqual(fmt, "plaintext-base64")

    def test_legacy_wrong_password(self):
        self._write_gui_format("ancien", {"a": {"user": "u", "pass": "p"}})
        with self.assertRaises(WrongPasswordError):
            read_legacy(self.dir / "coffre_fort.dat", self.dir / "sel.dat", "faux")


if __name__ == "__main__":
    unittest.main()
