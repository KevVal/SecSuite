"""Gestionnaire 2FA (TOTP, type Google Authenticator) : moteur de codes, coffre chiffré et QR.

Logique sans Tkinter (testable). Secrets stockés chiffrés (Argon2id + AES-256-GCM), jamais envoyés à
l'extérieur. Chaque compte peut être exporté en QR « otpauth:// » standard, à scanner avec une application
d'authentification mobile (Google Authenticator, Authy, Microsoft Authenticator…).
"""

from .totp import Account, OtpError, build_uri, generate, parse_uri, time_remaining
from .store import TwoFAStore, TwoFAError

__all__ = ["Account", "OtpError", "TwoFAStore", "TwoFAError", "build_uri", "generate", "parse_uri",
           "time_remaining"]
