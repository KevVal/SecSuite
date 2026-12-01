"""Côté AUTEUR : « Déployer la mise à jour ». Signe un manifeste avec la clé PRIVÉE Ed25519 et prépare les
fichiers à publier (manifeste `latest.json` + exécutable renommé par version). Les utilisateurs ne téléchargent
QUE lorsqu'un nouveau manifeste est déployé (modèle pull).

La clé privée ne quitte jamais la machine de l'auteur et n'est JAMAIS embarquée dans l'application distribuée
(seule la clé publique l'est). `tools/gen_update_keys.py` crée la paire.
"""

from __future__ import annotations

import base64
import hashlib
import json
import shutil
from dataclasses import dataclass
from pathlib import Path

from .manifest import canonical_payload, is_local_url


class DeployError(Exception):
    pass


@dataclass
class ReleaseResult:
    manifest_path: Path
    exe_path: Path
    version: str
    sha256: str


def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def load_private_key(pem_path: str | Path):
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    try:
        data = Path(pem_path).read_bytes()
    except OSError as exc:
        raise DeployError(f"Clé privée introuvable : {exc}") from exc
    try:
        return load_pem_private_key(data, password=None)
    except (ValueError, TypeError) as exc:
        raise DeployError(f"Clé privée illisible : {exc}") from exc


def sign_payload(private_key, data: dict) -> str:
    """Signe la forme canonique du manifeste → signature base64."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    if not isinstance(private_key, Ed25519PrivateKey):
        raise DeployError("La clé fournie n'est pas une clé Ed25519.")
    return base64.b64encode(private_key.sign(canonical_payload(data))).decode("ascii")


def build_signed_manifest(version: str, url: str, sha256: str, private_key, notes: str = "",
                          min_version: str = "") -> dict:
    data: dict = {"version": version, "url": url, "sha256": sha256}
    if notes:
        data["notes"] = notes
    if min_version:
        data["min_version"] = min_version
    data["signature"] = sign_payload(private_key, data)
    return data


def deploy(exe_path: str | Path, version: str, download_base_url: str, out_dir: str | Path,
           private_key_pem: str | Path, notes: str = "", min_version: str = "") -> ReleaseResult:
    """Prépare une mise à jour signée dans `out_dir` : copie l'exe en `SecSuite-<version>.exe` et écrit `latest.json`
    signé. `download_base_url` = base où l'exe sera hébergé (ex. une release GitHub). L'auteur téléverse ensuite
    `latest.json` et l'exe à l'emplacement attendu."""
    exe_path = Path(exe_path)
    if not exe_path.is_file():
        raise DeployError(f"Exécutable introuvable : {exe_path}")
    if not download_base_url.lower().startswith("https://") and not is_local_url(download_base_url):
        raise DeployError("L'URL de téléchargement doit être en HTTPS (ou un chemin local pour un test).")
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    asset_name = f"SecSuite-{version}.exe"
    staged_exe = out / asset_name
    shutil.copy2(exe_path, staged_exe)
    digest = sha256_file(staged_exe)
    url = download_base_url.rstrip("/") + "/" + asset_name
    key = load_private_key(private_key_pem)
    manifest = build_signed_manifest(version, url, digest, key, notes=notes, min_version=min_version)
    manifest_path = out / "latest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    return ReleaseResult(manifest_path=manifest_path, exe_path=staged_exe, version=version, sha256=digest)
