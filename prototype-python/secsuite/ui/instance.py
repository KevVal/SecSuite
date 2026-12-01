"""Instance unique de l'interface. Avec le démarrage automatique, l'application tourne souvent déjà,
réduite dans la zone de notification : un second lancement demande alors à la première de
s'afficher (fichier « show.request » dans le dossier de données) puis se termine.
"""

from __future__ import annotations

import os
from pathlib import Path

from .. import config

MUTEX_NAME = "Local\\SecuritySuiteAIO-UI"
_handle = None


def request_file() -> Path:
    return config.data_dir() / "show.request"


def acquire() -> bool:
    """True si nous sommes la seule instance (ou hors Windows)."""
    global _handle
    if os.name != "nt":
        return True
    import ctypes
    k32 = ctypes.windll.kernel32
    k32.CreateMutexW.restype = ctypes.c_void_p
    _handle = k32.CreateMutexW(None, False, MUTEX_NAME)
    ERROR_ALREADY_EXISTS = 183
    if _handle and k32.GetLastError() == ERROR_ALREADY_EXISTS:
        release()
        return False
    return True


def release() -> None:
    """Libère le verrou (ex. avant de se relancer en administrateur)."""
    global _handle
    if _handle and os.name == "nt":
        import ctypes
        ctypes.windll.kernel32.CloseHandle(ctypes.c_void_p(_handle))
    _handle = None


def ask_running_instance_to_show() -> None:
    try:
        request_file().write_text("show", encoding="utf-8")
    except OSError:
        pass


def consume_show_request() -> bool:
    f = request_file()
    if f.exists():
        try:
            f.unlink()
        except OSError:
            pass
        return True
    return False
