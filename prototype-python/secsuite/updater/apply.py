"""Applique une mise à jour déjà téléchargée et VÉRIFIÉE : remplace l'exécutable puis relance.

Sous Windows, on peut RENOMMER l'exécutable en cours d'exécution : on bascule donc l'ancien en `.old`, on met le
nouveau à sa place, on relance, et on nettoie le `.old` au prochain démarrage. Si l'écriture est refusée (install
en C:\\Program Files sans droits), l'appelant doit relancer l'opération en administrateur.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path


def cleanup_old(target_exe: str | Path) -> None:
    """Supprime un éventuel `<exe>.old` laissé par une mise à jour précédente (appelé au démarrage)."""
    old = Path(str(target_exe) + ".old")
    try:
        if old.exists():
            old.unlink()
    except OSError:
        pass


def apply_update(new_exe: str | Path, target_exe: str | Path) -> Path:
    """Remplace `target_exe` par `new_exe`. Lève PermissionError si l'emplacement n'est pas accessible en écriture
    (→ l'appelant élève les droits). Renvoie le chemin de l'exécutable mis à jour."""
    new_exe, target = Path(new_exe), Path(target_exe)
    if not new_exe.is_file():
        raise FileNotFoundError(f"Mise à jour introuvable : {new_exe}")
    old = Path(str(target) + ".old")
    if old.exists():
        old.unlink()
    if target.exists():
        os.replace(target, old)          # renommer l'exe en cours est autorisé sous Windows
    try:
        shutil.move(str(new_exe), str(target))
    except OSError:
        if old.exists():                 # restaurer en cas d'échec
            os.replace(old, target)
        raise
    return target


def relaunch(target_exe: str | Path) -> None:
    """Relance l'application mise à jour et laisse l'instance courante se terminer. Sous Windows, via explorer.exe
    pour repartir SANS droits administrateur (même si l'applicateur était élevé)."""
    if os.name == "nt":
        try:
            subprocess.Popen(["explorer.exe", str(target_exe)], close_fds=True)
            return
        except OSError:
            pass
    flags = 0x00000008 if os.name == "nt" else 0   # DETACHED_PROCESS
    try:
        subprocess.Popen([str(target_exe)], close_fds=True, creationflags=flags)
    except OSError:
        pass


def can_write(target_exe: str | Path) -> bool:
    """L'emplacement de l'exe est-il accessible en écriture (sinon : élévation nécessaire) ?"""
    parent = Path(target_exe).parent
    probe = parent / ".secsuite-write-test"
    try:
        probe.write_text("x", encoding="ascii")
        probe.unlink()
        return True
    except OSError:
        return False
