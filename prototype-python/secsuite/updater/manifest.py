"""Manifeste de mise à jour : parsing, comparaison de versions et vérification de signature (Ed25519).

PUR et testable. La signature porte sur la forme CANONIQUE du manifeste (toutes les clés sauf `signature`, en
JSON trié compact) : ainsi, modifier l'URL, la version ou l'empreinte invalide la signature.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

# Champs signés = tout sauf la signature elle-même.
_SIGNED_FIELDS = ("version", "url", "sha256", "notes", "min_version")


class ManifestError(Exception):
    """Manifeste illisible, incomplet ou signature invalide."""


@dataclass
class Manifest:
    version: str
    url: str
    sha256: str
    notes: str = ""
    min_version: str = ""      # version minimale requise pour accepter cette mise à jour (optionnel)
    signature: str = ""        # Ed25519 (base64) de la charge canonique


def parse_version(v: str) -> tuple[int, ...]:
    """« 1.2.3 » → (1, 2, 3). Tolère un préfixe « v » et des suffixes ignorés. Jamais d'exception : () si vide."""
    if not v:
        return ()
    v = str(v).strip().lstrip("vV")
    nums = re.findall(r"\d+", v.split("-")[0].split("+")[0])
    return tuple(int(n) for n in nums) if nums else ()


def is_newer(candidate: str, current: str) -> bool:
    """La version `candidate` est-elle strictement plus récente que `current` ?"""
    return parse_version(candidate) > parse_version(current)


def canonical_payload(data: dict) -> bytes:
    """Octets signés : les champs signés présents, en JSON trié compact (déterministe)."""
    payload = {k: data[k] for k in _SIGNED_FIELDS if k in data and data[k] != ""}
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def verify_signature(data: dict, public_key_b64: str) -> bool:
    """Vérifie la signature Ed25519 (base64) du manifeste avec la clé publique (base64). False si invalide."""
    import base64
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    sig = data.get("signature") or ""
    if not sig or not public_key_b64:
        return False
    try:
        pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64))
        pub.verify(base64.b64decode(sig), canonical_payload(data))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def is_local_url(url: str) -> bool:
    """Source locale (test sans partage) : chemin de fichier local ou file://."""
    u = str(url)
    low = u.lower()
    return low.startswith("file://") or (len(u) >= 2 and u[1] == ":") or u.startswith("\\\\") or u.startswith("/")


def load_manifest(text: str, public_key_b64: str | None = None, allow_local: bool = False) -> Manifest:
    """Parse le JSON du manifeste. Si `public_key_b64` est fourni, EXIGE une signature Ed25519 valide.
    `allow_local` autorise une URL locale (file:// / chemin) pour tester sans hébergement — la signature reste
    exigée, donc la sécurité est identique."""
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise ManifestError(f"Manifeste illisible : {exc}") from exc
    if not isinstance(data, dict):
        raise ManifestError("Manifeste invalide.")
    for field in ("version", "url", "sha256"):
        if not data.get(field):
            raise ManifestError(f"Champ manquant dans le manifeste : {field}")
    if not re.fullmatch(r"[0-9a-fA-F]{64}", str(data["sha256"])):
        raise ManifestError("Empreinte SHA-256 invalide.")
    if not str(data["url"]).lower().startswith("https://") and not (allow_local and is_local_url(data["url"])):
        raise ManifestError("L'URL de mise à jour doit être en HTTPS.")
    if public_key_b64:
        if not verify_signature(data, public_key_b64):
            raise ManifestError("Signature du manifeste invalide : mise à jour refusée.")
    return Manifest(version=str(data["version"]), url=str(data["url"]), sha256=str(data["sha256"]).lower(),
                    notes=str(data.get("notes", "")), min_version=str(data.get("min_version", "")),
                    signature=str(data.get("signature", "")))


def should_update(manifest: Manifest, current_version: str) -> bool:
    """Doit-on proposer la mise à jour ? (version plus récente ET version actuelle >= min_version requise)."""
    if not is_newer(manifest.version, current_version):
        return False
    if manifest.min_version and parse_version(current_version) < parse_version(manifest.min_version):
        return False   # saut trop grand : l'auteur exige une version intermédiaire d'abord
    return True
