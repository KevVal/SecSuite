"""Analyse d'adresses : extraction du domaine, adresses .onion (validation v3)."""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

# Suffixes à deux niveaux les plus courants (sans dépendre de la Public Suffix List complète)
MULTI_SUFFIXES = {
    "gouv.fr", "asso.fr", "com.fr", "co.uk", "org.uk", "gov.uk", "ac.uk", "co.jp", "com.au", "com.br",
    "co.nz", "co.in", "com.mx", "com.tr", "co.za", "com.cn", "gc.ca", "qc.ca",
}


@dataclass
class ParsedAddress:
    raw: str
    scheme: str           # "" si non précisé
    host: str             # nom d'hôte en minuscules, sans port
    registered: str       # domaine enregistré (ex. impots.gouv.fr, paypal.com)
    path: str
    is_ip: bool
    is_onion: bool
    has_userinfo: bool    # présence de "@" avant l'hôte (technique de masquage)


def parse(address: str) -> ParsedAddress:
    raw = address.strip()
    if not raw:
        raise ValueError("Adresse vide.")
    text = raw if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", raw) else "//" + raw
    parts = urlsplit(text)
    host = (parts.hostname or "").rstrip(".").lower()
    if not host:
        raise ValueError("Adresse invalide.")
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False
    return ParsedAddress(
        raw=raw,
        scheme=(parts.scheme or "").lower(),
        host=host,
        registered=host if is_ip else registered_domain(host),
        path=parts.path + (("?" + parts.query) if parts.query else ""),
        is_ip=is_ip,
        is_onion=host.endswith(".onion"),
        has_userinfo="@" in (parts.netloc or ""),
    )


def registered_domain(host: str) -> str:
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    if ".".join(labels[-2:]) in MULTI_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


# --- Adresses .onion ---------------------------------------------------------
ONION_V3_RE = re.compile(r"^[a-z2-7]{56}$")
ONION_V2_RE = re.compile(r"^[a-z2-7]{16}$")


def onion_label(host: str) -> str:
    """Partie identifiante d'un hôte .onion (sans sous-domaine ni suffixe)."""
    return host.removesuffix(".onion").split(".")[-1]


def onion_version(host: str) -> int | None:
    label = onion_label(host)
    if ONION_V3_RE.match(label):
        return 3
    if ONION_V2_RE.match(label):
        return 2
    return None


def onion_v3_valid(host: str) -> bool:
    """Vérifie la somme de contrôle d'une adresse v3 (rend-spec-v3 §6) : détecte les fautes de frappe
    et les adresses fabriquées à la main."""
    label = onion_label(host)
    if not ONION_V3_RE.match(label):
        return False
    try:
        decoded = base64.b32decode(label.upper())
    except ValueError:
        return False
    pubkey, checksum, version = decoded[:32], decoded[32:34], decoded[34:]
    if version != b"\x03":
        return False
    expected = hashlib.sha3_256(b".onion checksum" + pubkey + version).digest()[:2]
    return checksum == expected


def onion_lookalike(host: str, trusted: set[str], prefix: int = 6, suffix: int = 4) -> str | None:
    """Renvoie l'adresse de confiance imitée si `host` partage son début ou sa fin sans être identique.

    Les clones de phishing du dark web génèrent des adresses « vanity » reprenant les premiers
    caractères de l'adresse officielle pour tromper un contrôle visuel rapide.
    """
    label = onion_label(host)
    for t in trusted:
        tl = onion_label(t)
        if tl == label:
            return None
        if tl[:prefix] == label[:prefix] or tl[-suffix:] == label[-suffix:]:
            return t
    return None


def levenshtein(a: str, b: str, limit: int = 3) -> int:
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]
