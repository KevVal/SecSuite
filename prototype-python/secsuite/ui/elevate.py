"""Exécuter une action qui exige les droits administrateur depuis l'interface NON administrateur.

En administrateur : l'action locale s'exécute directement (thread de fond).
Sinon : la tâche équivalente de secsuite.system.elevated s'exécute via l'invite UAC, puis on revient.
Les invites sont SÉRIALISÉES : deux actions lancées coup sur coup produisent deux invites successives,
jamais deux invites empilées (la seconde attend que la première soit acceptée ou refusée).
"""

from __future__ import annotations

import threading
from typing import Callable

from ..i18n import tr
from ..system import is_admin
from ..system.elevated import ElevationCancelled, TaskFailed, TaskTimeout, run_task
from .widgets import run_in_background

_UAC_LOCK = threading.Lock()


def run_serialized(task: str, params: dict):
    """run_task (invite UAC) sans jamais deux invites simultanées. Hors du thread Tk."""
    with _UAC_LOCK:
        return run_task(task, params)


def admin_call(widget, task: str, params: dict, local: Callable[[], object], done: Callable[[object], None]) -> None:
    """done(résultat | Exception) est appelé dans le thread Tk. Refus de l'UAC → ElevationCancelled."""
    work = local if is_admin() else (lambda: run_serialized(task, params))
    run_in_background(widget, work, done)


def is_cancel(res) -> bool:
    return isinstance(res, ElevationCancelled)


def describe_error(res: BaseException) -> tuple[str, str]:
    """(message pour l'utilisateur, état ok|warn|danger) d'une erreur d'action administrateur."""
    if isinstance(res, ElevationCancelled):
        return tr("Autorisation administrateur refusée : rien n'a été modifié."), "warn"
    if isinstance(res, TaskTimeout):
        return str(res), "warn"
    if isinstance(res, TaskFailed):
        detail = str(res)
        prefix = {"invalid": tr("Action refusée (paramètres non valides) :"),
                  "denied": tr("Accès refusé, même en administrateur :"),
                  "missing": tr("Élément introuvable :"),
                  "no_result": ""}.get(res.kind, tr("L'action administrateur a échoué :"))
        return (f"{prefix}\n{detail}" if prefix else detail), ("warn" if res.kind in ("invalid", "missing") else "danger")
    if isinstance(res, PermissionError):
        return tr("Accès refusé : {err}", err=res), "danger"
    return str(res) or res.__class__.__name__, "danger"


def uac_hint() -> str:
    return "" if is_admin() else tr("Une invite Windows (UAC) va demander l'autorisation administrateur.")
