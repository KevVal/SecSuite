"""Coffre 2FA chiffré : comptes TOTP protégés par un mot de passe maître (Argon2id + AES-256-GCM).

Réutilise les PRIMITIVES du coffre-fort (`vault.crypto`) mais avec un format propre « secsuite-2fa » : fichier
indépendant (`twofa.json`), aucun impact sur le format du coffre de mots de passe. Les secrets ne quittent jamais
la machine ; ils ne sont déchiffrés qu'en mémoire après déverrouillage.
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..vault.crypto import DEFAULT_KDF, KdfParams, NONCE_LEN, derive_key, new_salt, _b64d, _b64e
from .totp import Account

FORMAT_NAME = "secsuite-2fa"
FORMAT_VERSION = 1


class TwoFAError(Exception):
    """Mot de passe maître incorrect, fichier altéré ou format non supporté."""


@dataclass
class _Header:
    salt: bytes
    params: KdfParams

    def as_dict(self) -> dict:
        return {"format": FORMAT_NAME, "version": FORMAT_VERSION,
                "kdf": {"name": "argon2id", **asdict(self.params), "salt": _b64e(self.salt)},
                "cipher": {"name": "aes-256-gcm"}}

    def aad(self) -> bytes:
        return json.dumps(self.as_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")


def _encrypt(key: bytes, header: _Header, plaintext: bytes) -> str:
    nonce = os.urandom(NONCE_LEN)
    ct = AESGCM(key).encrypt(nonce, plaintext, header.aad())
    doc = header.as_dict()
    doc["nonce"] = _b64e(nonce)
    doc["ciphertext"] = _b64e(ct)
    return json.dumps(doc, indent=2)


def _parse(document: str) -> _Header:
    try:
        doc = json.loads(document)
        if doc.get("format") != FORMAT_NAME or doc.get("version") != FORMAT_VERSION:
            raise TwoFAError("Format du coffre 2FA non supporté.")
        kdf = doc["kdf"]
        return _Header(_b64d(kdf["salt"]), KdfParams(int(kdf["iterations"]), int(kdf["memory_cost"]),
                                                     int(kdf["lanes"])))
    except TwoFAError:
        raise
    except (ValueError, KeyError, TypeError) as exc:
        raise TwoFAError(f"Fichier 2FA corrompu : {exc}") from exc


def _decrypt(key: bytes, document: str) -> bytes:
    header = _parse(document)
    try:
        doc = json.loads(document)
        nonce, ct = _b64d(doc["nonce"]), _b64d(doc["ciphertext"])
    except (ValueError, KeyError) as exc:
        raise TwoFAError(f"Fichier 2FA corrompu : {exc}") from exc
    try:
        return AESGCM(key).decrypt(nonce, ct, header.aad())
    except InvalidTag as exc:
        raise TwoFAError("Mot de passe maître incorrect ou coffre 2FA altéré.") from exc


class TwoFAStore:
    """Comptes 2FA chiffrés dans un fichier. Verrouillé tant que `unlock()`/`create()` n'a pas réussi."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._key: bytes | None = None
        self._salt: bytes | None = None
        self._params: KdfParams = DEFAULT_KDF
        self.accounts: list[Account] = []

    def exists(self) -> bool:
        return self.path.exists()

    @property
    def unlocked(self) -> bool:
        return self._key is not None

    def create(self, master_password: str) -> None:
        """Initialise un coffre vide avec ce mot de passe maître (échoue s'il existe déjà)."""
        if self.exists():
            raise TwoFAError("Le coffre 2FA existe déjà.")
        self._salt = new_salt()
        self._params = DEFAULT_KDF
        self._key = derive_key(master_password, self._salt, self._params)
        self.accounts = []
        self._write()

    def unlock(self, master_password: str) -> None:
        """Déchiffre le coffre existant ; lève TwoFAError si le mot de passe est faux."""
        if not self.exists():
            raise TwoFAError("Aucun coffre 2FA à ouvrir.")
        document = self.path.read_text(encoding="utf-8")
        header = _parse(document)
        key = derive_key(master_password, header.salt, header.params)
        data = _decrypt(key, document)      # lève si mauvais mot de passe
        payload = json.loads(data.decode("utf-8"))
        self._key, self._salt, self._params = key, header.salt, header.params
        self.accounts = [Account.from_dict(a) for a in payload.get("accounts", [])]

    def lock(self) -> None:
        self._key = None
        self.accounts = []

    def _write(self) -> None:
        if self._key is None or self._salt is None:
            raise TwoFAError("Coffre 2FA verrouillé.")
        payload = json.dumps({"accounts": [a.to_dict() for a in self.accounts]}).encode("utf-8")
        header = _Header(self._salt, self._params)
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_text(_encrypt(self._key, header, payload), encoding="utf-8")
        os.replace(tmp, self.path)          # écriture atomique

    def add(self, account: Account) -> None:
        if self._key is None:
            raise TwoFAError("Coffre 2FA verrouillé.")
        self.accounts.append(account)
        self._write()

    def remove(self, index: int) -> None:
        if self._key is None:
            raise TwoFAError("Coffre 2FA verrouillé.")
        if 0 <= index < len(self.accounts):
            del self.accounts[index]
            self._write()

    def update(self, index: int, account: Account) -> None:
        if self._key is None:
            raise TwoFAError("Coffre 2FA verrouillé.")
        if 0 <= index < len(self.accounts):
            self.accounts[index] = account
            self._write()
