"""Surveillance des disques amovibles (clés USB, cartes SD) : détecte l'insertion pour déclencher une analyse.

Sondage léger de la liste des lecteurs (sans droits administrateur) : à chaque tour, les lettres de lecteur
amovibles apparues depuis le tour précédent sont signalées. Les lecteurs déjà présents au démarrage ne
déclenchent rien (amorçage). L'énumérateur est INJECTABLE → entièrement testable sans vrai périphérique.
"""

from __future__ import annotations

import string
import threading
from dataclasses import dataclass
from typing import Callable

DRIVE_REMOVABLE = 2


@dataclass(frozen=True)
class RemovableDrive:
    letter: str          # ex. « E: »
    label: str = ""      # nom de volume (si disponible)

    @property
    def root(self) -> str:
        return self.letter + "\\"


# Énumérateur : () -> liste des disques amovibles actuellement montés.
Enumerator = Callable[[], "list[RemovableDrive]"]


def _win_enumerate() -> "list[RemovableDrive]":
    import ctypes
    out: list[RemovableDrive] = []
    try:
        k32 = ctypes.windll.kernel32
    except (AttributeError, OSError):
        return out
    mask = int(k32.GetLogicalDrives())
    for i, c in enumerate(string.ascii_uppercase):
        if not (mask >> i) & 1:
            continue
        root = f"{c}:\\"
        try:
            if k32.GetDriveTypeW(ctypes.c_wchar_p(root)) == DRIVE_REMOVABLE:
                out.append(RemovableDrive(f"{c}:", _volume_label(k32, root)))
        except OSError:
            continue
    return out


def _volume_label(k32, root: str) -> str:
    import ctypes
    buf = ctypes.create_unicode_buffer(261)
    try:
        ok = k32.GetVolumeInformationW(ctypes.c_wchar_p(root), buf, 260, None, None, None, None, 0)
        return buf.value if ok else ""
    except OSError:
        return ""


def list_removable(enumerator: Enumerator | None = None) -> "list[RemovableDrive]":
    return (enumerator or _win_enumerate)()


class RemovableWatcher:
    """Surveille l'apparition de nouveaux disques amovibles et appelle `on_insert(drive)` pour chacun.

    `on_insert` est appelé depuis le thread de surveillance : l'UI doit reporter l'action dans son thread
    (file d'attente). `seed()` mémorise les disques déjà présents pour ne pas les analyser au lancement."""

    def __init__(self, on_insert: Callable[[RemovableDrive], None], enumerator: Enumerator | None = None,
                 interval: float = 3.0):
        self._on_insert = on_insert
        self._enum = enumerator or _win_enumerate
        self._interval = interval
        self._seen: set[str] = set()
        self._seeded = False
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def seed(self) -> None:
        """Marque les disques déjà montés comme connus (aucune analyse au démarrage)."""
        self._seen = {d.letter for d in self._enum()}
        self._seeded = True

    def poll_once(self) -> "list[RemovableDrive]":
        """Un tour de sondage : renvoie les disques nouvellement insérés et met à jour l'état connu."""
        current = self._enum()
        letters = {d.letter for d in current}
        new = [d for d in current if d.letter not in self._seen]
        self._seen = letters
        for d in new:
            self._on_insert(d)
        return new

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        if not self._seeded:
            self.seed()
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="removable-watch", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.wait(self._interval):
            try:
                self.poll_once()
            except Exception:  # noqa: BLE001 — un tour raté ne doit pas tuer la surveillance
                continue

    def stop(self) -> None:
        self._stop.set()

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()
