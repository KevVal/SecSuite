# -*- coding: utf-8 -*-
import unittest

from secsuite.system import idle
from secsuite.system import drives


class IdlePureTests(unittest.TestCase):
    def test_is_idle_requires_all_conditions(self):
        self.assertTrue(idle.is_idle(idle.IdleFacts(input_idle_s=120, fullscreen_app=False, audio_playing=False)))
        self.assertFalse(idle.is_idle(idle.IdleFacts(input_idle_s=10)))                 # entrée récente
        self.assertFalse(idle.is_idle(idle.IdleFacts(input_idle_s=120, fullscreen_app=True)))
        self.assertFalse(idle.is_idle(idle.IdleFacts(input_idle_s=120, audio_playing=True)))

    def test_activity_reason_priority(self):
        self.assertIsNone(idle.activity_reason(idle.IdleFacts(input_idle_s=120)))
        self.assertIsNotNone(idle.activity_reason(idle.IdleFacts(input_idle_s=1)))       # clavier/souris
        self.assertIsNotNone(idle.activity_reason(idle.IdleFacts(input_idle_s=120, fullscreen_app=True)))
        self.assertIsNotNone(idle.activity_reason(idle.IdleFacts(input_idle_s=120, audio_playing=True)))


class DrivesTests(unittest.TestCase):
    def test_display_normalises_to_slash(self):
        self.assertEqual(drives.display("C:\\"), "C:/")
        self.assertEqual(drives.display("D:\\"), "D:/")

    def test_drives_of_type_filters(self):
        types = {"C:\\": drives.DRIVE_FIXED, "D:\\": drives.DRIVE_REMOVABLE}
        # on n'appelle pas le vrai Windows : on injecte le type et on filtre les lettres existantes
        import os
        existing = {r for r in types if os.path.exists(r)}
        got = drives.drives_of_type((drives.DRIVE_FIXED,), drive_type=lambda r: types.get(r, 0))
        self.assertEqual(set(got), {r for r in existing if types[r] == drives.DRIVE_FIXED})


if __name__ == "__main__":
    unittest.main()
