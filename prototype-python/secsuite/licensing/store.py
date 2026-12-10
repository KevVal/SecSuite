"""Persistance locale de l'état d'activation (côté CLIENT PUBLIC).

L'état (`LicenseState`) est conservé dans `%APPDATA%\\SecuritySuiteAIO\\license.json` afin que la
décision de « fail-open » survive à un redémarrage hors ligne : si le dernier statut EXPLICITE connu
était `blocked`, l'app reste verrouillée même sans réseau ; sinon elle fonctionne normalement.

Le fichier ne contient AUCUN secret (ni l'empreinte brute, ni de jeton) : seulement le dernier statut
renvoyé par le serveur, les horodatages et le message/URL de support affichés à l'utilisateur.

`state_path`/`load_state`/`save_state` sont isolés du réseau et testables avec un répertoire injecté.
"""

from __future__ import annotations

import json
from pathlib import Path

from .. import config
from .client import LicenseState


def state_path(data_dir: Path | None = None) -> Path:
    base = Path(data_dir) if data_dir is not None else config.data_dir()
    return base / "license.json"


def load_state(data_dir: Path | None = None) -> LicenseState:
    """Relit l'état persisté. Fichier absent/illisible → état neutre (`unknown`, non verrouillé)."""
    try:
        data = json.loads(state_path(data_dir).read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return LicenseState()
    return LicenseState.from_dict(data if isinstance(data, dict) else {})


def save_state(state: LicenseState, data_dir: Path | None = None) -> None:
    """Écrit l'état de façon atomique (fichier temporaire puis remplacement)."""
    path = state_path(data_dir)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(state.to_dict(), ensure_ascii=False, indent=1), encoding="utf-8")
        tmp.replace(path)
    except OSError:
        pass
