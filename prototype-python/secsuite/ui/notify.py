"""Centre de notifications (sans Tk) : historique, dédoublonnage et choix du canal d'affichage.

Avant : chaque page appelait toast() ET tray.notify() à sa façon ; une fenêtre réduite près de l'horloge
recevait des toasts invisibles, et rien ne gardait la trace d'une alerte manquée.

Règles :
  - un message identique reçu dans la fenêtre DEDUP_S n'est affiché qu'une fois (compteur incrémenté) ;
  - l'historique garde les messages d'état info / warn / danger (les « Copié » de l'état ok n'y vont pas) ;
  - fenêtre visible → toast ; fenêtre cachée → notification Windows pour warn / danger (et les messages
    marqués `system`), rien pour les confirmations banales.
"""

from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass, field
from typing import Callable

DEDUP_S = 20.0
HISTORY = 100
SEVERITY = {"ok": 0, "info": 1, "warn": 2, "danger": 3}
TOAST_MS = {"ok": 2600, "info": 3500, "warn": 5000, "danger": 7000}


@dataclass
class Notice:
    message: str
    state: str
    when: float
    page: str | None = None
    count: int = 1
    read: bool = False


@dataclass
class Route:
    toast: bool
    system: bool
    record: bool


def route(state: str, window_visible: bool, system: bool = False) -> Route:
    """Fenêtre cachée : notification Windows pour les alertes (ou si `system`). Fenêtre visible : toast, plus
    la notification Windows seulement pour une alerte explicitement marquée `system` (attaque, kill switch)."""
    serious = SEVERITY.get(state, 1) >= SEVERITY["warn"]
    to_system = (not window_visible and (serious or system)) or (window_visible and system and serious)
    return Route(toast=window_visible, system=to_system, record=state != "ok")


@dataclass
class NotificationCenter:
    clock: Callable[[], float] = time.time
    items: deque = field(default_factory=lambda: deque(maxlen=HISTORY))
    _last: dict = field(default_factory=dict)

    def push(self, message: str, state: str = "info", page: str | None = None, record: bool = True) -> bool:
        """Enregistre ; False si c'est un doublon récent (à ne pas réafficher)."""
        now = self.clock()
        key = (message, state)
        prev = self._last.get(key)
        if prev is not None and now - prev.when <= DEDUP_S:
            prev.count += 1
            prev.when = now
            prev.read = False
            return False
        n = Notice(message, state, now, page)
        self._last = {k: v for k, v in self._last.items() if now - v.when <= DEDUP_S}
        self._last[key] = n
        if record:
            self.items.appendleft(n)
        return True

    @property
    def unread(self) -> int:
        return sum(1 for n in self.items if not n.read)

    @property
    def worst_unread(self) -> str | None:
        states = [n.state for n in self.items if not n.read]
        return max(states, key=lambda s: SEVERITY.get(s, 1)) if states else None

    def mark_read(self) -> None:
        for n in self.items:
            n.read = True

    def clear(self) -> None:
        self.items.clear()
