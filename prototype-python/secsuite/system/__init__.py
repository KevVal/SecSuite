"""Interactions bas niveau avec le système d'exploitation (droits, fichiers, pare-feu)."""

from .winapi import (FileAccessError, enable_privileges, force_delete, is_admin, open_for_read,
                     privileges_enabled, relaunch_as_admin)

__all__ = ["FileAccessError", "enable_privileges", "force_delete", "is_admin", "open_for_read",
           "privileges_enabled", "relaunch_as_admin"]
