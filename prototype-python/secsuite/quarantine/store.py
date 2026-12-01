"""Quarantaine : isole un fichier menaçant en le rendant inexécutable, avec restauration possible.

Fonctionnement :
  1. Le contenu est lu (accès robuste), chiffré en AES-256-GCM avec une clé aléatoire propre
     à l'élément → le fichier en quarantaine n'est plus exécutable ni détectable comme tel.
  2. Le fichier chiffré est écrit et RELU pour vérification.
  3. Seulement ensuite, l'original est supprimé. En cas d'échec, rien n'est perdu.

Le CLAUDE.md impose une validation explicite de l'utilisateur : ce module ne décide jamais
seul, c'est l'interface qui l'appelle après confirmation.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..system import FileAccessError, force_delete, open_for_read
from ..i18n import tr


class QuarantineError(Exception):
    pass


@dataclass
class QuarantineItem:
    id: str
    original_path: str
    sha256: str
    size: int
    detection: str
    source: str
    quarantined_at: float
    key: str      # hex : clé AES propre à l'élément (neutralisation, pas confidentialité)
    nonce: str


class Quarantine:
    def __init__(self, root: Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.index_path = self.root / "index.json"

    # --- Index -----------------------------------------------------------------
    def _load(self) -> dict[str, QuarantineItem]:
        if not self.index_path.is_file():
            return {}
        data = json.loads(self.index_path.read_text(encoding="utf-8"))
        return {i["id"]: QuarantineItem(**i) for i in data}

    def _store(self, items: dict[str, QuarantineItem]) -> None:
        tmp = self.index_path.with_suffix(".tmp")
        tmp.write_text(json.dumps([asdict(i) for i in items.values()], indent=2), encoding="utf-8")
        os.replace(tmp, self.index_path)

    def items(self) -> list[QuarantineItem]:
        return sorted(self._load().values(), key=lambda i: i.quarantined_at, reverse=True)

    def _blob(self, item_id: str) -> Path:
        return self.root / f"{item_id}.qbin"

    # --- Opérations ------------------------------------------------------------
    def add(self, path: str | Path, detection: str = "", source: str = "") -> QuarantineItem:
        path = Path(path).resolve()
        try:
            with open_for_read(path) as f:
                content = f.read()
        except FileAccessError as exc:
            raise QuarantineError(tr('Lecture impossible : {strerror}', strerror=exc.strerror)) from exc

        key, nonce = AESGCM.generate_key(256), os.urandom(12)
        item = QuarantineItem(
            id=uuid.uuid4().hex, original_path=str(path), sha256=hashlib.sha256(content).hexdigest(),
            size=len(content), detection=detection, source=source, quarantined_at=time.time(),
            key=key.hex(), nonce=nonce.hex(),
        )
        blob = self._blob(item.id)
        blob.write_bytes(AESGCM(key).encrypt(nonce, content, item.original_path.encode()))
        if self._decrypt(item) != content:  # vérification avant de toucher à l'original
            blob.unlink(missing_ok=True)
            raise QuarantineError(tr("Vérification de la copie en quarantaine échouée."))

        try:
            force_delete(path)
        except OSError as exc:
            blob.unlink(missing_ok=True)
            raise QuarantineError(tr("Impossible de retirer l'original ({v}). Fichier laissé en place.", v=exc.strerror or exc)) from exc

        items = self._load()
        items[item.id] = item
        self._store(items)
        return item

    def _decrypt(self, item: QuarantineItem) -> bytes:
        return AESGCM(bytes.fromhex(item.key)).decrypt(
            bytes.fromhex(item.nonce), self._blob(item.id).read_bytes(), item.original_path.encode())

    def restore(self, item_id: str, destination: str | Path | None = None, overwrite: bool = False) -> Path:
        items = self._load()
        item = items.get(item_id)
        if item is None:
            raise QuarantineError(tr("Élément introuvable dans la quarantaine."))
        dest = Path(destination or item.original_path)
        if dest.exists() and not overwrite:
            raise QuarantineError(tr("Un fichier existe déjà à l'emplacement d'origine : {dest}", dest=dest))
        content = self._decrypt(item)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(content)
        self._blob(item_id).unlink(missing_ok=True)
        del items[item_id]
        self._store(items)
        return dest

    def export_copy(self, item_id: str, destination: str | Path) -> Path:
        """Copie déchiffrée SANS sortir l'élément de la quarantaine (analyse en sandbox). L'appelant supprime la copie."""
        item = self._load().get(item_id)
        if item is None:
            raise QuarantineError(tr("Élément introuvable dans la quarantaine."))
        dest = Path(destination)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(self._decrypt(item))
        return dest

    def delete(self, item_id: str) -> None:
        items = self._load()
        if items.pop(item_id, None) is None:
            raise QuarantineError(tr("Élément introuvable dans la quarantaine."))
        self._blob(item_id).unlink(missing_ok=True)
        self._store(items)


def delete_file(path: str | Path) -> None:
    """Suppression définitive d'un fichier détecté (après confirmation de l'utilisateur)."""
    try:
        force_delete(path)
    except OSError as exc:
        raise QuarantineError(tr('Suppression impossible : {v}', v=exc.strerror or exc)) from exc
