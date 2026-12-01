"""Réglages de mise à jour renseignés par l'AUTEUR avant de distribuer l'application (valeurs NON secrètes).

La clé PRIVÉE de signature n'est JAMAIS ici (elle reste sur la machine de l'auteur, chemin `signing_key_path()`).
Tout se configure aussi par variables d'environnement / `.env` (pratique pour ne pas modifier le code).

Mise en place (une fois) :
  1. `python tools/gen_update_keys.py` → crée la paire ; garde `update_signing_key.pem` (privée) en lieu sûr.
  2. Colle la clé PUBLIQUE affichée dans `PUBLIC_KEY` ci-dessous (ou variable SECSUITE_UPDATE_PUBKEY).
  3. Renseigne `MANIFEST_URL` et `DOWNLOAD_BASE` (ex. une release GitHub).
  4. Dans l'app (page « Mises à jour »), bouton « Déployer la mise à jour » pour publier ; téléverse ensuite
     `latest.json` + l'exe généré à l'URL choisie. Les utilisateurs reçoivent la mise à jour automatiquement.
"""

from __future__ import annotations

import os
from pathlib import Path

def _file_url(p) -> str:
    return "file:///" + str(p).replace("\\", "/")


def _default_manifest_url() -> str:
    from .. import config
    return _file_url(config.releases_dir() / "latest.json")


def _default_download_base() -> str:
    from .. import config
    return _file_url(config.releases_dir())


# DÉPÔT GitHub « utilisateur/repo » (NON secret) : l'AUTEUR le renseigne AVANT de distribuer, puis reconstruit.
# Dès qu'il est défini, les installations tirent les mises à jour depuis la dernière release GitHub de ce dépôt.
GITHUB_REPO = os.environ.get("SECSUITE_GITHUB_REPO", "KevVal/SecSuite")


def _github_base() -> str:
    return f"https://github.com/{GITHUB_REPO}/releases/latest/download"


# URL du manifeste interrogé par TOUTES les installations. Ordre : variable d'env → GitHub (si GITHUB_REPO) →
# dossier LOCAL partagé (test sans hébergement).
MANIFEST_URL = (os.environ.get("SECSUITE_UPDATE_URL")
                or (f"{_github_base()}/latest.json" if GITHUB_REPO else _default_manifest_url()))

# Base où l'exécutable de mise à jour est hébergé (même logique).
DOWNLOAD_BASE = (os.environ.get("SECSUITE_UPDATE_BASE")
                 or (_github_base() if GITHUB_REPO else _default_download_base()))


def github_token_path():
    """Chemin du JETON d'accès GitHub (côté auteur uniquement, jamais dans l'app distribuée)."""
    from .. import config
    return config.data_dir() / "github_token.txt"


def github_token() -> str:
    """Jeton d'accès GitHub : variable d'env, sinon fichier local de l'auteur."""
    env = os.environ.get("SECSUITE_GITHUB_TOKEN")
    if env:
        return env.strip()
    try:
        return github_token_path().read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def save_github_token(token: str) -> None:
    path = github_token_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(token.strip(), encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass

# Clé PUBLIQUE Ed25519 (base64) qui vérifie la signature des manifestes. REMPLIE par gen_update_keys.
PUBLIC_KEY = os.environ.get("SECSUITE_UPDATE_PUBKEY", "iUjncCOMRGKLfg4uWhEHKJv7TjTz7zOH5sf6oGm8hnY=")


def signing_key_path() -> Path:
    """Chemin de la clé PRIVÉE de signature (côté auteur uniquement). Sa présence = « mode auteur »."""
    from .. import config
    return config.data_dir() / "update_signing_key.pem"


def is_configured() -> bool:
    """La réception des mises à jour est-elle configurée (URL + clé publique) ?"""
    return bool(MANIFEST_URL and PUBLIC_KEY)


def allow_local() -> bool:
    """La source configurée est-elle locale (test sans partage) ?"""
    from .manifest import is_local_url
    return bool(MANIFEST_URL) and is_local_url(MANIFEST_URL)


def is_author() -> bool:
    """La clé privée de signature est présente → l'utilisateur est l'auteur (peut déployer)."""
    try:
        return signing_key_path().is_file()
    except OSError:
        return False
