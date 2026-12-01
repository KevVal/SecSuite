"""Énumération des lecteurs (pour la planification : disques à analyser, périmètre des rapports).

Le classement par type est pur (testable) ; la découverte des lettres de lecteur est un appel Windows isolé.
"""

from __future__ import annotations

import os
import string

DRIVE_REMOVABLE = 2
DRIVE_FIXED = 3
DRIVE_REMOTE = 4
DRIVE_CDROM = 5
DRIVE_RAMDISK = 6


def display(root: str) -> str:
    """« C:\\ » → « C:/ » (format du cahier des charges pour les rapports)."""
    return root[:2] + "/" if len(root) >= 2 and root[1] == ":" else root


def _drive_type(root: str) -> int:
    if os.name != "nt":
        return 0
    import ctypes
    return int(ctypes.windll.kernel32.GetDriveTypeW(ctypes.c_wchar_p(root)))


def drives_of_type(wanted: tuple[int, ...], drive_type=_drive_type) -> list[str]:
    """Lettres de lecteur (« C:\\ ») dont le type est dans `wanted`. `drive_type` injectable pour les tests."""
    out = []
    for letter in string.ascii_uppercase:
        root = f"{letter}:\\"
        if os.path.exists(root) and drive_type(root) in wanted:
            out.append(root)
    return out


def fixed_drives() -> list[str]:
    """Disques fixes (type FIXED). Périmètre par défaut d'une analyse complète."""
    return drives_of_type((DRIVE_FIXED,))


def removable_drives() -> list[str]:
    return drives_of_type((DRIVE_REMOVABLE,))
