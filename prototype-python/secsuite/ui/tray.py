"""Icône dans la zone de notification (près de l'horloge) : l'application continue en arrière-plan.

pystray est optionnel (pip install pystray) : sans lui, fermer la fenêtre quitte l'application.
pystray tourne dans son propre thread : ses rappels ne touchent JAMAIS Tk directement, ils passent
par une file lue depuis le thread de l'interface (Tk n'est pas thread-safe).
"""

from __future__ import annotations

import queue
import tkinter as tk
from typing import Callable
from ..i18n import tr

try:
    import pystray
    from PIL import Image, ImageDraw
    TRAY_OK = True
except ImportError:  # pragma: no cover
    TRAY_OK = False


def shield_image(size: int = 64, color: str = "#2fbf71"):
    """Bouclier vert avec coche (même dessin que le logo de la barre latérale)."""
    s = size * 4
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    pts = [(.5, .06), (.88, .2), (.86, .55), (.72, .8), (.5, .95), (.28, .8), (.14, .55), (.12, .2)]
    d.polygon([(x * s, y * s) for x, y in pts], fill=color)
    w = int(s * .09)
    d.line([(s * .32, s * .5), (s * .45, s * .63), (s * .7, s * .37)], fill="white", width=w, joint="curve")
    return img.resize((size, size), Image.Resampling.LANCZOS)


STATE_COLORS = {"ok": "#2fbf71", "info": "#2fbf71", "warn": "#f2a33a", "danger": "#f05e5c"}


class Tray:
    """actions : {"show", "pc", "network", "threat", "quick_scan", "notifications", "toggle_overlays", "quit"}
    → fonctions exécutées dans le thread Tk. L'icône prend la couleur de l'état de protection (ui/status.py)."""

    def __init__(self, root: tk.Tk, actions: dict[str, Callable], overlays_shown: Callable[[], bool]):
        self.root, self.actions, self.overlays_shown = root, actions, overlays_shown
        self._q: "queue.Queue[str]" = queue.Queue()
        self.icon = None
        self.level = "ok"
        self._status_text = ""
        if not TRAY_OK:
            return
        item = pystray.MenuItem
        menu = pystray.Menu(
            item(tr("Ouvrir Security Suite"), lambda: self._post("show"), default=True),
            item(lambda _: self._status_text or tr("Protégé"), None, enabled=False),
            pystray.Menu.SEPARATOR,
            item(tr("Analyse rapide"), lambda: self._post("quick_scan")),
            item(tr("Réseau & VPN"), lambda: self._post("network")),
            item(tr("Menaces actives"), lambda: self._post("threat")),
            item(tr("Notifications…"), lambda: self._post("notifications")),
            item(tr("Mon PC"), lambda: self._post("pc")),
            item(lambda _: tr("Masquer les affichages épinglés") if self.overlays_shown() else
                 tr("Afficher les affichages épinglés"), lambda: self._post("toggle_overlays")),
            pystray.Menu.SEPARATOR,
            item(tr("Quitter"), lambda: self._post("quit")),
        )
        self.icon = pystray.Icon("SecuritySuiteAIO", shield_image(), tr("Security Suite AIO"), menu)
        self.icon.run_detached()
        self._poll()

    @property
    def available(self) -> bool:
        return self.icon is not None

    def _post(self, action: str) -> None:  # thread pystray
        self._q.put(action)

    def _poll(self) -> None:  # thread Tk
        try:
            while True:
                fn = self.actions.get(self._q.get_nowait())
                if fn:
                    fn()
        except queue.Empty:
            pass
        try:
            self.root.after(120, self._poll)
        except tk.TclError:
            pass

    def set_status(self, level: str, tooltip: str) -> None:
        """Thread Tk. L'image n'est redessinée que si le niveau change."""
        self._status_text = tooltip.split("\n", 1)[0].replace("Security Suite AIO — ", "")
        if self.icon is None:
            return
        try:
            if level != self.level:
                self.level = level
                self.icon.icon = shield_image(color=STATE_COLORS.get(level, STATE_COLORS["ok"]))
            if self.icon.title != tooltip:
                self.icon.title = tooltip[:127]
            self.icon.update_menu()
        except Exception:
            pass

    def notify(self, message: str, title: str = "Security Suite AIO") -> None:
        if self.icon is not None:
            try:
                self.icon.notify(message, title)
            except Exception:
                pass

    def stop(self) -> None:
        if self.icon is not None:
            try:
                self.icon.stop()
            except Exception:
                pass
            self.icon = None
