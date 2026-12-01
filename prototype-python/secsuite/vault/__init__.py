"""Coffre-fort de mots de passe — Argon2id + AES-256-GCM (préfigure core-engine/password-vault)."""

from .crypto import KdfParams, VaultFormatError, WrongPasswordError
from .store import Entry, Vault, generate_password

__all__ = ["Entry", "KdfParams", "Vault", "VaultFormatError", "WrongPasswordError", "generate_password"]
