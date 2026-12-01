"""Primitives cryptographiques du coffre-fort.

Conforme au CLAUDE.md :
  - Dérivation de la clé maître : Argon2id
  - Chiffrement authentifié : AES-256-GCM (nonce 96 bits aléatoire à chaque écriture)
L'en-tête (version + paramètres KDF + sel) est passé en données associées (AAD) :
toute altération de l'en-tête fait échouer le déchiffrement.
"""

from __future__ import annotations

import base64
import json
import os
from dataclasses import asdict, dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

FORMAT_NAME = "secsuite-vault"
FORMAT_VERSION = 1
KEY_LEN = 32
NONCE_LEN = 12
SALT_LEN = 16


class WrongPasswordError(Exception):
    """Mot de passe maître incorrect ou fichier altéré."""


class VaultFormatError(Exception):
    """Fichier de coffre-fort illisible ou d'un format non supporté."""


@dataclass(frozen=True)
class KdfParams:
    iterations: int = 3          # passes Argon2 (time cost)
    memory_cost: int = 64 * 1024  # en KiB -> 64 MiB
    lanes: int = 4


DEFAULT_KDF = KdfParams()


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def derive_key(master_password: str, salt: bytes, params: KdfParams = DEFAULT_KDF) -> bytes:
    if not master_password:
        raise ValueError("Le mot de passe maître ne peut pas être vide.")
    kdf = Argon2id(
        salt=salt,
        length=KEY_LEN,
        iterations=params.iterations,
        lanes=params.lanes,
        memory_cost=params.memory_cost,
    )
    return kdf.derive(master_password.encode("utf-8"))


def new_salt() -> bytes:
    return os.urandom(SALT_LEN)


def _header(salt: bytes, params: KdfParams) -> dict:
    return {
        "format": FORMAT_NAME,
        "version": FORMAT_VERSION,
        "kdf": {"name": "argon2id", **asdict(params), "salt": _b64e(salt)},
        "cipher": {"name": "aes-256-gcm"},
    }


def _aad(header: dict) -> bytes:
    return json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")


def encrypt_document(key: bytes, salt: bytes, params: KdfParams, plaintext: bytes) -> str:
    """Retourne le contenu JSON complet du fichier coffre-fort."""
    header = _header(salt, params)
    nonce = os.urandom(NONCE_LEN)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, _aad(header))
    doc = dict(header)
    doc["nonce"] = _b64e(nonce)
    doc["ciphertext"] = _b64e(ciphertext)
    return json.dumps(doc, indent=2)


def parse_header(document: str) -> tuple[dict, bytes, KdfParams]:
    try:
        doc = json.loads(document)
        if doc.get("format") != FORMAT_NAME or doc.get("version") != FORMAT_VERSION:
            raise VaultFormatError("Format de coffre-fort non supporté.")
        kdf = doc["kdf"]
        if kdf.get("name") != "argon2id" or doc["cipher"].get("name") != "aes-256-gcm":
            raise VaultFormatError("Algorithmes non supportés.")
        params = KdfParams(int(kdf["iterations"]), int(kdf["memory_cost"]), int(kdf["lanes"]))
        salt = _b64d(kdf["salt"])
    except VaultFormatError:
        raise
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise VaultFormatError(f"Fichier de coffre-fort corrompu : {exc}") from exc
    return doc, salt, params


def decrypt_document(key: bytes, document: str) -> bytes:
    doc, salt, params = parse_header(document)
    try:
        nonce = _b64d(doc["nonce"])
        ciphertext = _b64d(doc["ciphertext"])
    except (ValueError, KeyError) as exc:
        raise VaultFormatError(f"Fichier de coffre-fort corrompu : {exc}") from exc
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, _aad(_header(salt, params)))
    except InvalidTag as exc:
        raise WrongPasswordError("Mot de passe maître incorrect ou coffre-fort altéré.") from exc
