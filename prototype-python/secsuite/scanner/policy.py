"""Mode Default-Deny (« Zéro Confiance ») : n'autorise que les binaires de confiance.

Un exécutable est AUTORISÉ si l'une de ces conditions est vraie :
  1. son chemin absolu est dans la whitelist ;
  2. (option) il réside dans un dossier système Windows de confiance (Windows, Program Files) ;
  3. son empreinte SHA-256 est dans la whitelist ;
  4. (option) il est signé par un éditeur reconnu (Authenticode « valid », sans révocation réseau).
Sinon il est REFUSÉ.

Avant le pilote noyau (Phase 4), l'application est en MODE UTILISATEUR : un refus est DÉTECTÉ (et le
processus peut être terminé à son démarrage), mais le blocage AVANT exécution relève du Ring 0. Les
vérifications vont du moins cher (chemin, dossier système) au plus cher (empreinte, signature), conformément
au CLAUDE.md §5.3.

Logique pure : les fonctions d'empreinte et de signature sont INJECTÉES → entièrement testable.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Callable


def system_roots() -> "list[str]":
    """Dossiers système de confiance (normalisés), présents sur la machine."""
    out: list[str] = []
    for var in ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"):
        val = os.environ.get(var)
        if val:
            out.append(os.path.normcase(os.path.abspath(val)))
    # dédoublonnage en gardant l'ordre
    seen: set[str] = set()
    uniq = []
    for p in out:
        if p not in seen:
            seen.add(p)
            uniq.append(p)
    return uniq


def _under(path: str, roots: "list[str]") -> bool:
    try:
        norm = os.path.normcase(os.path.abspath(path))
    except (OSError, ValueError):
        return False
    for root in roots:
        if norm == root or norm.startswith(root + os.sep):
            return True
    return False


@dataclass
class Policy:
    enabled: bool = False
    allow_system: bool = True     # autoriser les binaires des dossiers système Windows
    allow_signed: bool = True     # autoriser les binaires signés par un éditeur reconnu

    @classmethod
    def from_prefs(cls, data) -> "Policy":
        if not isinstance(data, dict):
            return cls()
        return cls(enabled=bool(data.get("enabled", False)),
                   allow_system=bool(data.get("allow_system", True)),
                   allow_signed=bool(data.get("allow_signed", True)))

    def to_dict(self) -> dict:
        return {"enabled": self.enabled, "allow_system": self.allow_system,
                "allow_signed": self.allow_signed}


@dataclass
class Decision:
    allowed: bool
    basis: str          # "path" | "system" | "hash" | "signature" | "denied" | "missing"
    reason: str = ""


# hash_of(path) -> sha256 hex ; signed_status(path) -> "valid"|"invalid"|"unsigned"|"unknown"
HashFn = Callable[[str], str]
SignFn = Callable[[str], str]


def evaluate(image: str, whitelist, policy: Policy, *, hash_of: HashFn | None = None,
             signed_status: SignFn | None = None, roots: "list[str] | None" = None) -> Decision:
    """Décide si `image` est autorisé selon la politique Zéro Confiance. N'exécute RIEN."""
    if not image or not os.path.isabs(image):
        return Decision(False, "missing", "chemin du binaire inconnu")
    if whitelist is not None and whitelist.allows_path(image):
        return Decision(True, "path", "chemin autorisé")
    if policy.allow_system and _under(image, roots if roots is not None else system_roots()):
        return Decision(True, "system", "dossier système de confiance")
    if hash_of is not None and whitelist is not None:
        try:
            if whitelist.allows_hash(hash_of(image)):
                return Decision(True, "hash", "empreinte autorisée")
        except OSError:
            pass   # fichier illisible : on ne peut pas confirmer par l'empreinte
    if policy.allow_signed and signed_status is not None:
        try:
            if signed_status(image) == "valid":
                return Decision(True, "signature", "signature valide")
        except OSError:
            pass
    return Decision(False, "denied", "non autorisé par la politique Zéro Confiance")
