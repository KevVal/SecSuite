"""Côté UTILISATEUR : télécharge le manifeste et l'exécutable de mise à jour, en vérifiant l'intégrité.

- HTTPS obligatoire.
- Manifeste : signature Ed25519 vérifiée (via la clé publique embarquée) avant toute action.
- Exécutable : SHA-256 vérifié après téléchargement ; rejeté si différent.
Aucune donnée personnelle n'est envoyée (User-Agent générique).
"""

from __future__ import annotations

import hashlib
import ssl
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Callable

from .manifest import Manifest, ManifestError, is_local_url, load_manifest

_USER_AGENT = "SecuritySuiteAIO-updater/1.0"
_MAX_MANIFEST = 64 * 1024
_MAX_EXE = 200 * 1024 * 1024


def _local_path(url: str) -> Path:
    """Convertit une URL/chemin local (file:// ou chemin) en Path."""
    if url.lower().startswith("file://"):
        return Path(urllib.request.url2pathname(urllib.parse.urlparse(url).path))
    return Path(url)


def _open(url: str, timeout: float, allow_local: bool):
    if allow_local and is_local_url(url):
        return open(_local_path(url), "rb")
    if not url.lower().startswith("https://"):
        raise ManifestError("Seul HTTPS est autorisé pour les mises à jour.")
    req = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
    ctx = ssl.create_default_context()
    return urllib.request.urlopen(req, timeout=timeout, context=ctx)


def fetch_manifest(url: str, public_key_b64: str | None, timeout: float = 15.0,
                   allow_local: bool = False) -> Manifest:
    """Télécharge et VÉRIFIE le manifeste. Lève ManifestError si signature/transport invalides."""
    with _open(url, timeout, allow_local) as resp:
        raw = resp.read(_MAX_MANIFEST + 1)
    if len(raw) > _MAX_MANIFEST:
        raise ManifestError("Manifeste trop volumineux.")
    return load_manifest(raw.decode("utf-8", "replace"), public_key_b64, allow_local=allow_local)


def download_update(manifest: Manifest, dest: str | Path, timeout: float = 120.0,
                    progress: Callable[[int, int], None] | None = None, allow_local: bool = False) -> Path:
    """Télécharge (ou copie en local) l'exécutable annoncé et VÉRIFIE son SHA-256 (sinon supprime et lève)."""
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    h = hashlib.sha256()
    read = 0
    resp = _open(manifest.url, timeout, allow_local)
    try:
        total = 0
        headers = getattr(resp, "headers", None)
        if headers is not None:
            total = int(headers.get("Content-Length") or 0)
        if total and total > _MAX_EXE:
            raise ManifestError("Mise à jour trop volumineuse.")
        with open(dest, "wb") as f:
            while True:
                chunk = resp.read(1024 * 256)
                if not chunk:
                    break
                read += len(chunk)
                if read > _MAX_EXE:
                    dest.unlink(missing_ok=True)
                    raise ManifestError("Mise à jour trop volumineuse.")
                f.write(chunk)
                h.update(chunk)
                if progress:
                    progress(read, total)
    finally:
        resp.close()
    if h.hexdigest().lower() != manifest.sha256.lower():
        dest.unlink(missing_ok=True)
        raise ManifestError("Empreinte SHA-256 de la mise à jour incorrecte : fichier rejeté.")
    return dest
