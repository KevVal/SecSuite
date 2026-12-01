"""Destructeur de fichiers sécurisé (effacement par réécriture)."""

from .methods import METHODS, Method, method_passes
from .shred import (ShredError, ShredReport, media_warning, protected_reason, shred_file, shred_path, walk_targets)

__all__ = ["METHODS", "Method", "ShredError", "ShredReport", "media_warning", "method_passes", "protected_reason",
           "shred_file", "shred_path", "walk_targets"]
