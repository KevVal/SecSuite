"""Mise en quarantaine, restauration et suppression des fichiers détectés."""

from .store import Quarantine, QuarantineError, QuarantineItem, delete_file

__all__ = ["Quarantine", "QuarantineError", "QuarantineItem", "delete_file"]
