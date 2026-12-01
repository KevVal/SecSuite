"""Cache des verdicts : un fichier inchangé depuis la dernière analyse n'est pas relu.

Clé : chemin normalisé. Validité : même taille, même date de modification (ns), même n° de fichier
(index NTFS) et entrée de moins de MAX_AGE. On garde l'EMPREINTE et l'empreinte des règles YARA qui l'ont
déclaré propre : la whitelist et la blocklist (par empreinte) s'appliquent donc toujours, sans lecture ;
YARA n'est rejoué que si les règles ont changé.

Ce qui n'est JAMAIS mis en cache : menaces, fichiers suspects, erreurs, fichiers verrouillés (toujours
ré-analysés). Limite assumée : un programme qui modifie un fichier puis remet sa date de modification
(« timestomping ») passe inaperçu jusqu'à l'expiration de l'entrée → option « Ignorer le cache ».
Le fichier vit dans le dossier de données de l'utilisateur, comme la whitelist : il n'ajoute pas de
surface d'attaque (un programme capable de le modifier peut aussi modifier la whitelist).
"""

from __future__ import annotations

import json
import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path

MAX_AGE = 7 * 24 * 3600
MAX_ENTRIES = 300_000
VERSION = 1


@dataclass
class CacheEntry:
    size: int
    mtime_ns: int
    ino: int
    sha256: str
    yara_fp: str | None   # empreinte des règles YARA qui ont déclaré le fichier propre (None = YARA non passé)
    stamp: float


def _key(path: str | Path) -> str:
    return os.path.normcase(os.path.abspath(str(path)))


class ScanCache:
    def __init__(self, storage: Path | None = None, max_age: float = MAX_AGE, max_entries: int = MAX_ENTRIES,
                 clock=time.time):
        self.storage = Path(storage) if storage else None
        self.max_age, self.max_entries, self.clock = max_age, max_entries, clock
        self._data: dict[str, CacheEntry] = {}
        self._lock = threading.Lock()
        self.dirty = False

    @classmethod
    def load(cls, storage: Path, **kw) -> "ScanCache":
        c = cls(storage, **kw)
        try:
            raw = json.loads(Path(storage).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return c
        if not isinstance(raw, dict) or raw.get("version") != VERSION:
            return c
        now = c.clock()
        for k, v in (raw.get("entries") or {}).items():
            try:
                e = CacheEntry(int(v[0]), int(v[1]), int(v[2]), str(v[3]), v[4] if v[4] else None, float(v[5]))
            except (TypeError, ValueError, IndexError):
                continue
            if now - e.stamp <= c.max_age and len(e.sha256) == 64:
                c._data[k] = e
        return c

    def save(self) -> None:
        if not self.storage or not self.dirty:
            return
        with self._lock:
            items = sorted(self._data.items(), key=lambda kv: kv[1].stamp, reverse=True)[:self.max_entries]
            payload = {"version": VERSION,
                       "entries": {k: [e.size, e.mtime_ns, e.ino, e.sha256, e.yara_fp or "", round(e.stamp, 1)]
                                   for k, e in items}}
            self.dirty = False
        self.storage.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.storage.with_name(self.storage.name + ".tmp")
        tmp.write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")
        os.replace(tmp, self.storage)

    def lookup(self, path: str | Path, st: os.stat_result) -> CacheEntry | None:
        with self._lock:
            e = self._data.get(_key(path))
        if e is None:
            return None
        if (e.size, e.mtime_ns, e.ino) != (st.st_size, st.st_mtime_ns, st.st_ino) \
                or self.clock() - e.stamp > self.max_age:
            return None
        return e

    def put(self, path: str | Path, st: os.stat_result, sha256: str, yara_fp: str | None) -> None:
        with self._lock:
            self._data[_key(path)] = CacheEntry(st.st_size, st.st_mtime_ns, st.st_ino, sha256, yara_fp, self.clock())
            self.dirty = True

    def forget(self, path: str | Path) -> None:
        with self._lock:
            if self._data.pop(_key(path), None) is not None:
                self.dirty = True

    def clear(self) -> None:
        with self._lock:
            self._data.clear()
            self.dirty = True

    def __len__(self) -> int:
        return len(self._data)
