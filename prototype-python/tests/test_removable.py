# -*- coding: utf-8 -*-
import unittest

from secsuite.system.removable import RemovableDrive, RemovableWatcher, list_removable


class _FakeEnum:
    """Énumérateur scriptable : renvoie successivement les listes fournies, puis répète la dernière."""

    def __init__(self, sequence):
        self.sequence = [list(s) for s in sequence]
        self.i = 0

    def __call__(self):
        s = self.sequence[min(self.i, len(self.sequence) - 1)]
        self.i += 1
        return list(s)


E = RemovableDrive("E:", "USB")
F = RemovableDrive("F:", "SD")


class DriveModelTests(unittest.TestCase):
    def test_root(self):
        self.assertEqual(E.root, "E:\\")

    def test_list_removable_uses_enumerator(self):
        self.assertEqual(list_removable(lambda: [E]), [E])


class WatcherTests(unittest.TestCase):
    def test_seed_then_no_insert_for_existing(self):
        inserts = []
        w = RemovableWatcher(inserts.append, enumerator=_FakeEnum([[E], [E]]))
        w.seed()                       # E déjà présent → connu
        self.assertEqual(w.poll_once(), [])   # toujours E → rien de neuf
        self.assertEqual(inserts, [])

    def test_new_drive_fires(self):
        inserts = []
        w = RemovableWatcher(inserts.append, enumerator=_FakeEnum([[], [E]]))
        w.seed()                       # aucun au départ
        new = w.poll_once()            # E apparaît
        self.assertEqual(new, [E])
        self.assertEqual(inserts, [E])

    def test_fires_once_then_stable(self):
        inserts = []
        w = RemovableWatcher(inserts.append, enumerator=_FakeEnum([[], [E], [E]]))
        w.seed()
        w.poll_once()                  # insertion
        w.poll_once()                  # toujours là → pas de nouvelle alerte
        self.assertEqual(inserts, [E])

    def test_removed_then_reinserted_fires_again(self):
        inserts = []
        w = RemovableWatcher(inserts.append, enumerator=_FakeEnum([[E], [], [E]]))
        w.seed()                       # E connu
        w.poll_once()                  # E retiré
        w.poll_once()                  # E ré-inséré → nouvelle alerte
        self.assertEqual(inserts, [E])

    def test_multiple_new_drives(self):
        inserts = []
        w = RemovableWatcher(inserts.append, enumerator=_FakeEnum([[], [E, F]]))
        w.seed()
        new = w.poll_once()
        self.assertEqual({d.letter for d in new}, {"E:", "F:"})
        self.assertEqual(len(inserts), 2)

    def test_poll_failure_contained_in_run(self):
        # Un énumérateur qui lève ne doit pas remonter d'exception via poll_once direct
        def boom():
            raise OSError("périphérique illisible")
        w = RemovableWatcher(lambda d: None, enumerator=boom)
        with self.assertRaises(OSError):
            w.poll_once()              # poll_once ne masque pas ; c'est _run (thread) qui avale


if __name__ == "__main__":
    unittest.main()
