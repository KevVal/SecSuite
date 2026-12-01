"""Import des exports d'autres gestionnaires (données fictives uniquement ; numéros de carte de test publics)."""

import json
import tempfile
import unittest
from pathlib import Path

from secsuite.vault import KdfParams, Vault
from secsuite.vault.importers import (ImportFormatError, load_file, mask_card_numbers, merge_into,
                                      normalize_expiry, parse_csv, parse_json)

FAST = KdfParams(iterations=1, memory_cost=8 * 1024, lanes=1)
VISA = "4111111111111111"         # numéro de test public
MC = "5555555555554444"           # numéro de test public


class DetectionTests(unittest.TestCase):
    def test_norton_with_metadata_preamble(self):
        text = ("Format,Version,Product,Product Version,Exported Date\n"
                "CSV,1,Norton Password Manager,8.0,2026-11-18\n"
                "Item Type,User Name,Password,Site Name,Login URL,Notes,Secure,Favorite\n"
                "Login,alice@example.org,Pw-1,Amazon,https://www.amazon.fr/ap/signin,,false,true\n"
                "Login,bob,Pw-2,Battle,https://battle.net,,true,false\n")
        r = parse_csv(text)
        self.assertEqual(r.source, "Norton Password Manager")
        self.assertEqual([(i.title, i.user, i.url) for i in r.logins],
                         [("Amazon", "alice@example.org", "https://www.amazon.fr/ap/signin"),
                          ("Battle", "bob", "https://battle.net")])
        self.assertTrue(r.logins[0].favorite and not r.logins[0].reprompt)
        self.assertTrue(r.logins[1].reprompt, "« Secure » de Norton = mot de passe du coffre requis")

    def test_keepassxc_skips_recycle_bin(self):
        text = ('"Group","Title","Username","Password","URL","Notes","TOTP","Icon","Last Modified","Created"\n'
                '"Root/Web","Darty","u1","p1","https://darty.com","n","otpauth://totp/x","0","2026","2025"\n'
                '"Root/Recycle Bin","Ancien","u2","p2","","","","0","2026","2025"\n')
        r = parse_csv(text)
        self.assertEqual(r.source, "KeePassXC / KeePass")
        self.assertEqual(len(r.logins), 1)
        self.assertIn("TOTP : otpauth://totp/x", r.logins[0].note)
        self.assertTrue(any("corbeille" in s for s in r.skipped))

    def test_nordpass_mixed_types(self):
        header = ("name,url,additional_urls,username,password,note,cardholdername,cardnumber,cvc,pin,expirydate,"
                  "zipcode,folder,full_name,phone_number,email,address1,address2,city,country,state,type\n")
        rows = (f"Netflix,https://netflix.com,,a@b.c,pw,,,,,,,,,,,,,,,,,password\n"
                f"Carte perso,,,,,,ALICE DUPONT,{VISA[:4]} {VISA[4:8]} {VISA[8:12]} {VISA[12:]},123,,07/29,,,,,,,,,,,credit_card\n"
                f"Code wifi,,,,,SSID maison,,,,,,,,,,,,,,,,note\n"
                f"Perso,,,,,,,,,,,,,,,,,,,,,folder\n"
                f"Moi,,,,,,,,,,,,,Alice,0600000000,a@b.c,1 rue X,,Paris,FR,,identity\n")
        r = parse_csv(header + rows)
        self.assertEqual(r.source, "NordPass")
        self.assertEqual((len(r.logins), len(r.cards), len(r.notes)), (1, 1, 1))
        c = r.cards[0]
        self.assertEqual((c.title, c.holder, c.number, c.expiry, c.cvv), ("Carte perso", "ALICE DUPONT", VISA, "07/29", "123"))
        self.assertEqual(len(r.skipped), 2)  # dossier + identité

    def test_bitwarden_csv(self):
        text = ("folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n"
                ",1,login,GitHub,,,1,https://github.com,dev,gh-pw,\n"
                ",,note,Codes secours,abc-def,,0,,,,\n")
        r = parse_csv(text)
        self.assertEqual(r.source, "Bitwarden")
        self.assertTrue(r.logins[0].favorite and r.logins[0].reprompt)
        self.assertEqual(r.notes[0].content, "abc-def")

    def test_bitwarden_json_with_card(self):
        data = {"encrypted": False, "items": [
            {"type": 1, "name": "Proton", "favorite": True, "reprompt": 0,
             "login": {"username": "x", "password": "y", "uris": [{"uri": "https://proton.me"}]}},
            {"type": 3, "name": "Mastercard", "card": {"cardholderName": "A B", "number": MC, "expMonth": "3",
                                                       "expYear": "2030", "code": "999"}},
            {"type": 2, "name": "Note", "notes": "texte"},
            {"type": 4, "name": "Identité"}]}
        r = parse_json(json.dumps(data))
        self.assertEqual((len(r.logins), len(r.cards), len(r.notes), len(r.skipped)), (1, 1, 1, 1))
        self.assertEqual(r.cards[0].expiry, "03/30")
        self.assertEqual(r.logins[0].url, "https://proton.me")

    def test_bitwarden_encrypted_json_refused(self):
        with self.assertRaises(ImportFormatError):
            parse_json('{"encrypted": true, "items": []}')

    def test_lastpass_secure_note_and_card(self):
        extra = f"NoteType:Credit Card\nName on Card:Alice\nType:\nNumber:{VISA}\nSecurity Code:321\nExpiration Date:January,2029\nNotes:perso"
        text = ("url,username,password,totp,extra,name,grouping,fav\n"
                "https://site.example,u,p,,,Site,Web,1\n"
                f'http://sn,,,,"{extra}",Ma carte,,0\n'
                'http://sn,,,,"Code portail 1234",Portail,,0\n')
        r = parse_csv(text)
        self.assertEqual(r.source, "LastPass")
        self.assertEqual((len(r.logins), len(r.cards), len(r.notes)), (1, 1, 1))
        self.assertEqual((r.cards[0].number, r.cards[0].cvv), (VISA, "321"))
        self.assertTrue(r.logins[0].favorite)

    def test_chrome_and_firefox(self):
        r = parse_csv("name,url,username,password,note\nexample.com,https://example.com/login,u,p,\n")
        self.assertEqual(r.source, "Chrome / Edge / Brave")
        r = parse_csv('"url","username","password","httpRealm","formActionOrigin","guid","timeCreated",'
                      '"timeLastUsed","timePasswordChanged"\n"https://www.mozilla.org","u","p","","","{x}","1","1","1"\n')
        self.assertEqual(r.source, "Firefox")
        self.assertEqual(r.logins[0].title, "mozilla.org", "titre déduit de l'URL")

    def test_french_excel_semicolon_cp1252(self):
        raw = "Titre;Identifiant;Mot de passe;Adresse web;Remarques\nImpôts;moi;pässwörd;https://impots.gouv.fr;é\n"
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "export.csv"
            p.write_bytes(raw.encode("cp1252"))
            r = load_file(p)
        self.assertEqual(r.logins[0].title, "Impôts")
        self.assertEqual(r.logins[0].password, "pässwörd")

    def test_unknown_file_refused(self):
        with self.assertRaises(ImportFormatError):
            parse_csv("a,b,c\n1,2,3\n")


class SafetyTests(unittest.TestCase):
    def test_card_number_never_left_in_title(self):
        # Erreur fréquente : numéro de carte tapé dans le titre d'un identifiant
        text = f"name,url,username,password,note\nVisa {VISA[:4]} {VISA[4:8]} {VISA[8:12]} {VISA[12:]},,u,p,\n"
        r = parse_csv(text)
        title = r.logins[0].title
        self.assertNotIn(VISA, title.replace(" ", ""))
        self.assertEqual(title, "Visa •••• 1111")
        self.assertIn(VISA[:4], r.logins[0].note, "valeur d'origine conservée dans la note chiffrée")
        self.assertTrue(r.warnings)

    def test_card_detected_by_content_without_type(self):
        text = f"title,cardholder,card number,cvv,expiration\nMa CB,Alice,{MC},123,2029-07\n"
        r = parse_csv(text)
        self.assertEqual(len(r.cards), 1)
        self.assertEqual(r.cards[0].expiry, "07/29")

    def test_card_title_default_is_masked(self):
        r = parse_csv(f"type,cardnumber,cvc,expirydate\ncredit_card,{VISA},123,07/29\n")
        self.assertEqual(r.cards[0].title, "Visa •••• 1111")

    def test_invalid_card_number_not_imported(self):
        r = parse_csv("type,name,cardnumber\ncredit_card,X,4111111111111112\n")
        self.assertEqual(r.cards, [])
        self.assertTrue(r.skipped)

    def test_mask_ignores_non_card_numbers(self):
        self.assertEqual(mask_card_numbers("Tél 06 12 34 56 78")[0], "Tél 06 12 34 56 78")
        self.assertEqual(mask_card_numbers(f"n° {VISA}"), ("n° •••• 1111", True))

    def test_expiry_formats(self):
        for value, expected in (("07/29", "07/29"), ("7/2029", "07/29"), ("07 / 29", "07/29"), ("2029-07", "07/29"),
                                ("0729", "07/29"), ("13/29", ""), ("", "")):
            self.assertEqual(normalize_expiry(value), expected, value)
        self.assertEqual(normalize_expiry("", "3", "2031"), "03/31")


class MergeTests(unittest.TestCase):
    def test_merge_keeps_homonyms_and_skips_duplicates(self):
        with tempfile.TemporaryDirectory() as d:
            v = Vault.create(Path(d) / "v.json", "m", FAST)
            v.set("Darty", "a@x.fr", "p1")
            text = ("name,url,username,password\nDarty,,a@x.fr,p1\nDarty,,b@x.fr,p2\nDarty,,c@x.fr,p3\n")
            rep = merge_into(v, parse_csv(text))
            self.assertEqual((rep.logins, rep.duplicates), (2, 1))
            self.assertEqual(sorted(v.entries), ["Darty", "Darty (b@x.fr)", "Darty (c@x.fr)"])
            self.assertEqual(v.entries["Darty"].password, "p1", "l'existant n'est jamais écrasé")
            v.save()
            self.assertEqual(len(Vault.open(Path(d) / "v.json", "m").entries), 3)


if __name__ == "__main__":
    unittest.main()
