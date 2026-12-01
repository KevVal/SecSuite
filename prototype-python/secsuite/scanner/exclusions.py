"""Exclusions d'analyse : dossiers (avec leur contenu) et motifs de noms.

Différent de la whitelist : la whitelist dit « ce fichier est de confiance » (il est vu, puis autorisé) ;
une exclusion dit « ne pas parcourir » (le dossier n'est même pas listé : gain de temps sur les gros
dossiers de jeux, de machines virtuelles, de builds…).

Un dossier exclu couvre ses sous-dossiers, mais « C:\\Jeux » n'exclut PAS « C:\\Jeux2 ».
Motifs (fnmatch, insensibles à la casse) : appliqués au NOM du fichier (« *.vhdx ») ou, s'ils contiennent
un séparateur, au chemin complet (« *\\node_modules\\* »).
"""

from __future__ import annotations

import fnmatch
import json
import os
from pathlib import Path


def _norm(path: str | Path) -> str:
    return os.path.normcase(os.path.abspath(str(path))).rstrip("\\/")


class Exclusions:
    def __init__(self, folders: set[str] | None = None, patterns: set[str] | None = None,
                 storage: Path | None = None, builtin: set[str] | None = None):
        self.folders = {_norm(f) for f in (folders or set())}
        self.patterns = {p.strip() for p in (patterns or set()) if p.strip()}
        self.builtin = {_norm(f) for f in (builtin or set())}   # jamais affichées ni enregistrées (quarantaine…)
        self.storage = Path(storage) if storage else None

    @classmethod
    def load(cls, storage: Path, builtin: set[str] | None = None) -> "Exclusions":
        storage = Path(storage)
        try:
            data = json.loads(storage.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = {}
        if not isinstance(data, dict):
            data = {}
        return cls(set(data.get("folders", [])), set(data.get("patterns", [])), storage, builtin)

    def save(self) -> None:
        if not self.storage:
            raise ValueError("Aucun fichier de stockage défini pour les exclusions.")
        self.storage.parent.mkdir(parents=True, exist_ok=True)
        self.storage.write_text(json.dumps({"folders": sorted(self.folders), "patterns": sorted(self.patterns)},
                                           indent=2, ensure_ascii=False), encoding="utf-8")

    def add_folder(self, path: str | Path) -> None:
        self.folders.add(_norm(path))

    def add_pattern(self, pattern: str) -> None:
        pattern = pattern.strip()
        if not pattern or pattern in ("*", "*.*"):
            raise ValueError("Motif trop large : il exclurait tous les fichiers.")
        self.patterns.add(pattern)

    def remove(self, item: str) -> None:
        self.patterns.discard(item)
        self.folders.discard(_norm(item) if item else item)

    def _under(self, norm: str) -> bool:
        for f in self.folders | self.builtin:
            if norm == f or norm.startswith(f + os.sep):
                return True
        return False

    def excludes_dir(self, path: str | Path) -> bool:
        norm = _norm(path)
        return self._under(norm) or self._match(norm, dir_only=True)

    def excludes_file(self, path: str | Path) -> bool:
        norm = _norm(path)
        return self._under(norm) or self._match(norm)

    def _match(self, norm: str, dir_only: bool = False) -> bool:
        name = os.path.basename(norm)
        for p in self.patterns:
            pat = os.path.normcase(p)
            if any(sep in pat for sep in ("\\", "/")):
                pat = pat.replace("/", os.sep)
                # « *\node_modules\* » doit aussi couper le dossier node_modules lui-même pendant le parcours
                if fnmatch.fnmatch(norm, pat) or (dir_only and fnmatch.fnmatch(norm + os.sep, pat)):
                    return True
            elif not dir_only and fnmatch.fnmatch(name, pat):
                return True
        return False
