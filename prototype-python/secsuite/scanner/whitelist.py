"""Gestionnaire de whitelist (SHA-256 + chemins absolus).

Chargée une fois en mémoire (sets) : la vérification est O(1) et intervient AVANT
toute analyse lourde (YARA, réseau), conformément au CLAUDE.md §5.3.
La vérification Authenticode (certificat de signature) est prévue dans core-engine (Rust).
"""

from __future__ import annotations

import json
import os
from pathlib import Path


def _norm_path(path: str | Path) -> str:
    return os.path.normcase(os.path.abspath(path))


class Whitelist:
    def __init__(self, hashes: set[str] | None = None, paths: set[str] | None = None,
                 storage: Path | None = None):
        self.hashes = {h.lower() for h in (hashes or set())}
        self.paths = {_norm_path(p) for p in (paths or set())}
        self.storage = Path(storage) if storage else None

    @classmethod
    def load(cls, storage: Path) -> "Whitelist":
        storage = Path(storage)
        if not storage.is_file():
            return cls(storage=storage)
        data = json.loads(storage.read_text(encoding="utf-8"))
        return cls(set(data.get("sha256", [])), set(data.get("paths", [])), storage)

    def save(self) -> None:
        if not self.storage:
            raise ValueError("Aucun fichier de stockage défini pour la whitelist.")
        self.storage.parent.mkdir(parents=True, exist_ok=True)
        self.storage.write_text(
            json.dumps({"sha256": sorted(self.hashes), "paths": sorted(self.paths)}, indent=2),
            encoding="utf-8",
        )

    def add_hash(self, sha256: str) -> None:
        sha256 = sha256.strip().lower()
        if len(sha256) != 64 or any(c not in "0123456789abcdef" for c in sha256):
            raise ValueError("Empreinte SHA-256 invalide.")
        self.hashes.add(sha256)

    def add_path(self, path: str | Path) -> None:
        self.paths.add(_norm_path(path))

    def remove_hash(self, sha256: str) -> None:
        self.hashes.discard(sha256.strip().lower())

    def remove_path(self, path: str | Path) -> None:
        self.paths.discard(_norm_path(path))

    def allows_path(self, path: str | Path) -> bool:
        return _norm_path(path) in self.paths

    def allows_hash(self, sha256: str) -> bool:
        return sha256.lower() in self.hashes
