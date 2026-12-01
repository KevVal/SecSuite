"""Moteur TOTP / HOTP (RFC 6238 / RFC 4226) et URI « otpauth:// », sans dépendance (hmac/hashlib stdlib).

Un compte 2FA = un secret en Base32 + des paramètres (chiffres, période, algorithme). `generate()` produit le
code à 6 (ou 8) chiffres de la fenêtre de temps courante, exactement comme Google Authenticator.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time
import urllib.parse
from dataclasses import dataclass, field

ALGORITHMS = {"SHA1": hashlib.sha1, "SHA256": hashlib.sha256, "SHA512": hashlib.sha512}


class OtpError(ValueError):
    """Secret ou URI otpauth invalide."""


@dataclass
class Account:
    """Compte 2FA (données en clair, uniquement en mémoire une fois le coffre déverrouillé)."""
    issuer: str = ""            # ex. « Nexus Mods »
    label: str = ""            # nom du compte (e-mail / identifiant)
    secret: str = ""           # clé partagée en Base32
    digits: int = 6
    period: int = 30
    algorithm: str = "SHA1"
    kind: str = "totp"         # totp (le seul géré pour l'instant ; hotp non supporté)

    def to_dict(self) -> dict:
        return {"issuer": self.issuer, "label": self.label, "secret": self.secret, "digits": self.digits,
                "period": self.period, "algorithm": self.algorithm, "kind": self.kind}

    @classmethod
    def from_dict(cls, d: dict) -> "Account":
        return cls(issuer=str(d.get("issuer", "")), label=str(d.get("label", "")),
                   secret=str(d.get("secret", "")), digits=int(d.get("digits", 6) or 6),
                   period=int(d.get("period", 30) or 30),
                   algorithm=str(d.get("algorithm", "SHA1") or "SHA1").upper(), kind=str(d.get("kind", "totp")))

    @property
    def title(self) -> str:
        if self.issuer and self.label:
            return f"{self.issuer} ({self.label})"
        return self.issuer or self.label or "—"


def normalize_secret(secret: str) -> str:
    """Nettoie un secret Base32 (espaces, minuscules) sans le valider."""
    return (secret or "").replace(" ", "").replace("-", "").upper()


def decode_secret(secret: str) -> bytes:
    """Base32 → octets. Ajoute le remplissage « = » manquant. Lève OtpError si invalide."""
    s = normalize_secret(secret)
    if not s:
        raise OtpError("Secret vide.")
    s += "=" * ((8 - len(s) % 8) % 8)
    try:
        return base64.b32decode(s, casefold=True)
    except (ValueError, Exception) as exc:   # binascii.Error dérive d'Exception
        raise OtpError("Secret Base32 invalide.") from exc


def hotp(secret: str, counter: int, digits: int = 6, algorithm: str = "SHA1") -> str:
    """Code HOTP (RFC 4226) pour un compteur donné."""
    key = decode_secret(secret)
    digest_mod = ALGORITHMS.get((algorithm or "SHA1").upper())
    if digest_mod is None:
        raise OtpError(f"Algorithme non supporté : {algorithm}")
    mac = hmac.new(key, struct.pack(">Q", counter), digest_mod).digest()
    offset = mac[-1] & 0x0F
    code = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(code % (10 ** digits)).zfill(digits)


def totp(secret: str, digits: int = 6, period: int = 30, algorithm: str = "SHA1", now: float | None = None) -> str:
    """Code TOTP (RFC 6238) de la fenêtre de temps courante."""
    now = time.time() if now is None else now
    counter = int(now // max(1, period))
    return hotp(secret, counter, digits, algorithm)


def generate(account: Account, now: float | None = None) -> str:
    return totp(account.secret, account.digits, account.period, account.algorithm, now)


def time_remaining(period: int = 30, now: float | None = None) -> float:
    """Secondes restantes avant la prochaine fenêtre (pour l'anneau de décompte)."""
    now = time.time() if now is None else now
    period = max(1, period)
    return period - (now % period)


def parse_uri(uri: str) -> Account:
    """« otpauth://totp/Issuer:label?secret=…&issuer=…&digits=…&period=…&algorithm=… » → Account."""
    try:
        parsed = urllib.parse.urlparse(uri.strip())
    except ValueError as exc:
        raise OtpError("URI otpauth illisible.") from exc
    if parsed.scheme != "otpauth":
        raise OtpError("Ce n'est pas une URI otpauth://.")
    kind = (parsed.netloc or "").lower()
    if kind not in ("totp", "hotp"):
        raise OtpError("Type otpauth non reconnu.")
    if kind == "hotp":
        raise OtpError("Les comptes HOTP (compteur) ne sont pas pris en charge, seulement TOTP.")
    params = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()}
    secret = params.get("secret", "")
    decode_secret(secret)        # valide le secret
    label_path = urllib.parse.unquote(parsed.path.lstrip("/"))
    issuer, label = "", label_path
    if ":" in label_path:
        issuer, label = label_path.split(":", 1)
        issuer, label = issuer.strip(), label.strip()
    issuer = params.get("issuer", issuer) or issuer
    digits = int(params["digits"]) if params.get("digits", "").isdigit() else 6
    period = int(params["period"]) if params.get("period", "").isdigit() else 30
    algorithm = (params.get("algorithm", "SHA1") or "SHA1").upper()
    if algorithm not in ALGORITHMS:
        algorithm = "SHA1"
    if digits not in (6, 7, 8):
        digits = 6
    return Account(issuer=issuer, label=label, secret=normalize_secret(secret), digits=digits, period=period,
                   algorithm=algorithm, kind="totp")


def build_uri(account: Account) -> str:
    """Account → URI « otpauth:// » standard (pour le QR scanné par une appli mobile)."""
    label = f"{account.issuer}:{account.label}" if account.issuer and account.label else (account.label or account.issuer)
    path = urllib.parse.quote(label, safe="")
    params = {"secret": normalize_secret(account.secret), "digits": str(account.digits), "period": str(account.period),
              "algorithm": account.algorithm}
    if account.issuer:
        params["issuer"] = account.issuer
    return f"otpauth://totp/{path}?" + urllib.parse.urlencode(params)
