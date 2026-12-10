"""Activation de licence — côté CLIENT PUBLIC uniquement.

Ce paquet ne contient QUE le client : calcul de l'empreinte machine (hwid) et vérification du statut
d'activation auprès d'une URL publique. Il ne connaît AUCUNE route /admin/*, aucun jeton administrateur
et aucune configuration serveur (tout cela vit dans admin-local/, hors du dépôt).

Vie privée : seul le hachage d'empreinte + la version de l'app sont transmis (pas de nom d'hôte, pas de
specs, pas de géolocalisation). Le contrôle est DIVULGUÉ à l'utilisateur (1er lancement + Paramètres) et
fonctionne en « fail-open » : hors ligne ou serveur injoignable n'a JAMAIS pour effet de bloquer l'app.
"""

from .hwid import APP_SALT, compute_hwid, machine_hwid
from .client import (
    DISCLOSURE_TEXT,
    LicenseState,
    check_status,
    evaluate,
    license_url,
    parse_response,
    run_check,
)
from .store import load_state, save_state, state_path

__all__ = [
    "APP_SALT", "compute_hwid", "machine_hwid",
    "DISCLOSURE_TEXT", "LicenseState", "check_status", "evaluate", "license_url",
    "parse_response", "run_check",
    "load_state", "save_state", "state_path",
]
