"""Vérification de fuite de mot de passe via Have I Been Pwned (k-Anonymity).

Seuls les 5 premiers caractères du SHA-1 quittent la machine ; le mot de passe et son
empreinte complète ne sont jamais transmis. L'en-tête Add-Padding masque en plus la
taille réelle de la réponse.
"""

from __future__ import annotations

import hashlib
import urllib.error
import urllib.request
from typing import Callable

from ..config import USER_AGENT

RANGE_URL = "https://api.pwnedpasswords.com/range/{prefix}"


class HibpError(Exception):
    pass


def _fetch_range(prefix: str) -> str:
    req = urllib.request.Request(
        RANGE_URL.format(prefix=prefix),
        headers={"User-Agent": USER_AGENT, "Add-Padding": "true"},
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.read().decode("utf-8")
    except (urllib.error.URLError, TimeoutError) as exc:
        raise HibpError(f"Service Have I Been Pwned injoignable : {exc}") from exc


def password_pwned_count(password: str, fetch: Callable[[str], str] = _fetch_range) -> int:
    """Nombre d'apparitions du mot de passe dans des fuites connues (0 = aucune)."""
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    for line in fetch(prefix).splitlines():
        candidate, _, count = line.strip().partition(":")
        if candidate == suffix:
            return int(count)  # les lignes de padding ont un compteur à 0
    return 0
