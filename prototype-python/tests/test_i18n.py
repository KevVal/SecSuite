"""Traductions : catalogues complets, paramètres conservés, détection et repli de langue."""

import json
import re
import unittest

from secsuite import i18n
from secsuite.i18n import extract


class CatalogTests(unittest.TestCase):
    def test_every_key_translated_in_every_language(self):
        missing = {code: keys for code, keys in extract.missing().items() if keys}
        self.assertEqual(missing, {}, "textes sans traduction (python -m secsuite.i18n.extract)")

    def test_placeholders_preserved(self):
        for code in i18n.LANGUAGES:
            cat = json.loads((i18n.LOCALES_DIR / f"{code}.json").read_text(encoding="utf-8"))
            for fr, out in cat.items():
                self.assertEqual(sorted(re.findall(r"\{(\w+)\}", fr)), sorted(re.findall(r"\{(\w+)\}", out)),
                                 f"{code}: {fr!r} → {out!r}")

    def test_no_empty_translation(self):
        for code in i18n.LANGUAGES:
            cat = json.loads((i18n.LOCALES_DIR / f"{code}.json").read_text(encoding="utf-8"))
            self.assertFalse([k for k, v in cat.items() if not v.strip()], code)


class TrTests(unittest.TestCase):
    def tearDown(self):
        i18n.set_language("fr")

    def test_translation_and_parameters(self):
        i18n.set_language("en")
        self.assertEqual(i18n.tr("Coffre-fort"), "Vault")
        self.assertEqual(i18n.tr("{n} processus", n=3), "3 processes")
        i18n.set_language("ja")
        self.assertEqual(i18n.tr("Coffre-fort"), "保管庫")
        i18n.set_language("fr")
        self.assertEqual(i18n.tr("{n} processus", n=3), "3 processus")

    def test_whitespace_kept_outside_key(self):
        i18n.set_language("de")
        self.assertEqual(i18n.tr("  (masqué)"), "  (ausgeblendet)")

    def test_unknown_text_falls_back_to_source(self):
        i18n.set_language("ru")
        self.assertEqual(i18n.tr("Texte jamais traduit"), "Texte jamais traduit")
        self.assertEqual(i18n.tr("Intel Core i5 10300H"), "Intel Core i5 10300H")


class DetectionTests(unittest.TestCase):
    def test_match(self):
        self.assertEqual(i18n.match(["pt-BR"]), "pt")
        self.assertEqual(i18n.match(["zh-Hant-TW"]), "zh")
        self.assertEqual(i18n.match(["ja-JP"]), "ja")
        self.assertEqual(i18n.match(["en_US"]), "en")
        # Maghreb : Windows en arabe mais français dans la liste → français ; sinon anglais
        self.assertEqual(i18n.match(["ar-TN", "fr-FR"]), "fr")
        self.assertEqual(i18n.match(["ar-SD"]), "en")
        self.assertEqual(i18n.match([]), "en")

    def test_resolve_explicit_choice(self):
        self.assertEqual(i18n.resolve("es"), "es")
        self.assertIn(i18n.resolve("auto"), i18n.LANGUAGES)
        self.assertIn(i18n.resolve("klingon"), i18n.LANGUAGES)


if __name__ == "__main__":
    unittest.main()


class TrParamNameTests(unittest.TestCase):
    def test_placeholder_named_text(self):
        # Régression : tr("{text}  (copier)", text=…) levait « multiple values for argument 'text' »
        self.assertEqual(i18n.tr("{text}  (copier)", text="Edge"), "Edge  (copier)")
