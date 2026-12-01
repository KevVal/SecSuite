"""Garde-fou : chaque module du paquet (UI comprise) doit s'importer sans erreur de syntaxe."""

import importlib
import pkgutil
import unittest

import secsuite


class ImportAllTests(unittest.TestCase):
    def test_every_module_imports(self):
        names = [m.name for m in pkgutil.walk_packages(secsuite.__path__, "secsuite.")
                 if not m.name.endswith("__main__")]  # point d'entrée CLI : s'exécute à l'import
        self.assertIn("secsuite.ui.pages.vault_page", names)
        for name in names:
            with self.subTest(module=name):
                importlib.import_module(name)


if __name__ == "__main__":
    unittest.main()
