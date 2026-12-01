"""Migration des anciens coffres-forts (coffre_fort.dat + sel.dat) vers le format v1.

Trois formats historiques coexistaient dans le même fichier :
  1. AV_gui.py              : clé = SHA-256 itéré 50 000 fois, AES-256-GCM (nonce 12 o)
  2. password_manager.py    : clé = PBKDF2-SHA256 100 000 it., AES-256-CFB (IV 16 o, NON authentifié)
  3. AV_gui.py sans 'cryptography' : JSON simplement encodé en base64 (EN CLAIR)
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

try:  # CFB est déprécié : utilisé ici UNIQUEMENT pour lire les anciens coffres
    from cryptography.hazmat.decrepit.ciphers.modes import CFB
except ImportError:
    from cryptography.hazmat.primitives.ciphers.modes import CFB
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from .crypto import KdfParams, DEFAULT_KDF, WrongPasswordError
from .store import Vault


def _try_gui_gcm(master: str, salt: bytes, blob: bytes) -> dict | None:
    key = master.encode() + salt
    for _ in range(50000):
        key = hashlib.sha256(key).digest()
    try:
        return json.loads(AESGCM(key).decrypt(blob[:12], blob[12:], None))
    except (InvalidTag, ValueError):
        return None


def _try_cli_cfb(master: str, salt: bytes, blob: bytes) -> dict | None:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=100000)
    key = kdf.derive(master.encode())
    dec = Cipher(algorithms.AES(key), CFB(blob[:16])).decryptor()
    try:
        data = json.loads((dec.update(blob[16:]) + dec.finalize()).decode())
        return data if isinstance(data, dict) else None
    except (UnicodeDecodeError, ValueError):
        return None


def _try_plain(blob: bytes) -> dict | None:
    try:
        data = json.loads(blob.decode())
        return data if isinstance(data, dict) else None
    except (UnicodeDecodeError, ValueError):
        return None


def read_legacy(vault_file: Path, salt_file: Path, master: str) -> tuple[dict, str]:
    """Retourne (entrées, nom_du_format_détecté)."""
    blob = base64.b64decode(Path(vault_file).read_text().strip())
    salt = Path(salt_file).read_bytes()
    for name, attempt in (
        ("gui-sha256-gcm", lambda: _try_gui_gcm(master, salt, blob)),
        ("cli-pbkdf2-cfb", lambda: _try_cli_cfb(master, salt, blob)),
        ("plaintext-base64", lambda: _try_plain(blob)),
    ):
        data = attempt()
        if data is not None:
            return data, name
    raise WrongPasswordError("Impossible de déchiffrer l'ancien coffre-fort avec ce mot de passe.")


def migrate(vault_file: Path, salt_file: Path, master: str, destination: Path,
            params: KdfParams = DEFAULT_KDF) -> tuple[Vault, str]:
    data, fmt = read_legacy(vault_file, salt_file, master)
    vault = Vault.create(destination, master, params)
    for site, info in data.items():
        vault.set(site, info.get("user", ""), info.get("pass", ""), info.get("note", ""))
    vault.save()
    return vault, fmt
