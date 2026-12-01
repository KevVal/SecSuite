"""Intégration des mises à jour dans l'application : vérifier, télécharger, installer.

Côté UTILISATEUR. S'appuie sur les réglages (`settings.py`) renseignés par l'auteur. Rien ne se télécharge
tant que l'auteur n'a pas déployé un manifeste annonçant une version plus récente.
"""

from __future__ import annotations

from pathlib import Path
from typing import Callable

from .. import config
from ..version import __version__
from . import settings
from .apply import apply_update, can_write, relaunch
from .client import download_update, fetch_manifest
from .manifest import Manifest, should_update


def updates_dir() -> Path:
    d = config.data_dir() / "updates"
    d.mkdir(parents=True, exist_ok=True)
    return d


def target_exe() -> Path:
    """Exécutable à remplacer = celui en cours d'exécution (installé/projet), sinon un nom par défaut."""
    import sys
    if getattr(sys, "frozen", False):
        return Path(sys.executable)
    return config.app_dir() / ("SecSuite.exe" if config.is_installed() else "SecSuite_Dev.exe")


def check_for_update() -> Manifest | None:
    """Renvoie le manifeste si une mise à jour plus récente est disponible, sinon None. Lève en cas d'erreur
    réseau / signature (à présenter par l'appelant)."""
    if not settings.is_configured():
        return None
    manifest = fetch_manifest(settings.MANIFEST_URL, settings.PUBLIC_KEY, allow_local=settings.allow_local())
    return manifest if should_update(manifest, __version__) else None


def download(manifest: Manifest, progress: Callable[[int, int], None] | None = None) -> Path:
    dest = updates_dir() / f"SecSuite-{manifest.version}.exe"
    return download_update(manifest, dest, progress=progress, allow_local=settings.allow_local())


def install(staged_exe: str | Path, relaunch_after: bool = True) -> str:
    """Applique la mise à jour. Renvoie « ok » si remplacé, « elevate » s'il faut les droits administrateur
    (l'exe est dans un emplacement protégé comme C:\\Program Files)."""
    target = target_exe()
    if not can_write(target):
        return "elevate"
    apply_update(staged_exe, target)
    if relaunch_after:
        relaunch(target)
    return "ok"


def elevate_and_install(staged_exe: str | Path) -> bool:
    """Relance l'exe en ADMINISTRATEUR (UAC) avec --apply-update pour remplacer l'exe protégé. L'appelant doit
    ensuite QUITTER l'application pour libérer le fichier. Renvoie True si l'UAC a été lancée."""
    import ctypes
    import os
    import sys
    if os.name != "nt":
        return False
    target = target_exe()
    runner = sys.executable if getattr(sys, "frozen", False) else str(target)
    params = f'--apply-update "{Path(staged_exe)}" "{target}"'
    try:
        rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", runner, params, None, 1)
        return int(rc) > 32
    except OSError:
        return False
