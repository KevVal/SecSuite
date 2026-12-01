"""Vue d'une grande catégorie : une barre d'onglets (chapitres) en haut, chaque onglet contenant une
page isolée. Plus la vue « Effacement sécurisé » (chapitre de Protection), simple lanceur de la fenêtre."""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk
from typing import Callable

from ...i18n import tr
from .. import theme as T
from ..widgets import Card, Tabs, label, page_header


class CategoryView(tk.Frame):
    """Assemble les chapitres d'une catégorie en onglets. `chapters` = [(clé, libellé, classe de page)].
    Chaque page est instanciée dans le corps de son onglet ; `on_show` est appelé à l'activation de l'onglet."""

    def __init__(self, master, app, chapters: list[tuple[str, str, Callable]]):
        super().__init__(master, bg=T.BG)
        self.app = app
        self.tabs = Tabs(self, on_change=self._on_change)
        self.tabs.pack(fill="both", expand=True)
        self.pages: dict[str, tk.Frame] = {}
        for key, text, cls in chapters:
            body = self.tabs.add(key, text)
            page = cls(body, app)
            page.pack(fill="both", expand=True)
            self.pages[key] = page

    def _on_change(self, key: str) -> None:
        page = self.pages.get(key)
        if page is not None and hasattr(page, "on_show"):
            page.on_show()

    def select(self, key: str, **kwargs) -> None:
        """Sélectionne un chapitre et déclenche son on_show (avec d'éventuels paramètres)."""
        self.tabs.select(key, notify=False)
        page = self.pages.get(key)
        if page is not None and hasattr(page, "on_show"):
            page.on_show(**kwargs)


class ShredView(tk.Frame):
    """Chapitre « Effacement sécurisé » : ouvre la fenêtre d'effacement (choix des fichiers + méthode)."""

    def __init__(self, master, app):
        super().__init__(master, bg=T.BG)
        self.app = app
        page_header(self, tr("Effacement sécurisé"),
                    tr("Réécrit puis supprime des fichiers ou dossiers de façon irréversible "
                       "(DoD 5220.22-M, Gutmann…).")).pack(fill="x", pady=(0, 16))
        card = Card(self, padding=18)
        card.pack(fill="x")
        ttk.Button(card.body, text=tr("Choisir des fichiers à effacer…"), style="Danger.TButton",
                   command=self._open).pack(anchor="w")
        label(card.body, tr("Les dossiers système sont protégés. Sur SSD / clé USB, la réécriture ne garantit "
                            "pas l'effacement (nivellement d'usure) : préférez le chiffrement du disque (BitLocker)."),
              10, fg=T.MUTED, wraplength=900, justify="left", anchor="w").pack(anchor="w", pady=(8, 0))

    def _open(self) -> None:
        from ..shred_dialog import SecureShredDialog
        SecureShredDialog(self, self.app, None)

    def on_show(self, **_):
        pass
