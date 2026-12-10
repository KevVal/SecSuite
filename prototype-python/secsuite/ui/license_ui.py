"""Interface de la vérification d'activation — ENTIÈREMENT DIVULGUÉE à l'utilisateur.

Rien ici n'est silencieux :
  * Au 1er lancement (uniquement si un serveur de licence est configuré), une boîte explique
    précisément ce qui est vérifié en ligne — une empreinte d'appareil anonyme + le numéro de
    version, et rien d'autre (ni nom, ni fichier, ni localisation).
  * Si le serveur renvoie EXPLICITEMENT « blocked », l'app affiche un écran de blocage (message +
    support) à la place de l'interface. Hors ligne ou serveur injoignable ne verrouille JAMAIS.

Le même texte de divulgation est rappelé dans Paramètres (carte « Vérification de licence »).
"""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk

from . import theme as T
from .widgets import Dialog, label, open_uri
from ..i18n import tr
from .. import licensing


def show_disclosure(parent: tk.Misc) -> None:
    """Boîte modale de divulgation, au 1er lancement quand un serveur de licence est configuré."""
    d = Dialog(parent, tr("Vérification de licence"))
    label(d.body, tr(licensing.DISCLOSURE_TEXT), 10, fg=T.MUTED, wraplength=410, justify="left").pack(anchor="w")
    label(d.body, tr("Vous pouvez relire ces informations à tout moment dans Paramètres."),
          9, fg=T.MUTED, wraplength=410, justify="left").pack(anchor="w", pady=(12, 0))

    def ok():
        d.result = True
        d.destroy()
    ttk.Button(d.buttons, text=tr("J'ai compris"), style="Accent.TButton", command=ok).pack(side="right")
    d.show_modal()


class LockScreen(tk.Frame):
    """Recouvre toute la fenêtre quand le serveur a EXPLICITEMENT bloqué cet appareil."""

    def __init__(self, root: tk.Misc, state: "licensing.LicenseState", on_recheck):
        super().__init__(root, bg=T.BG)
        self.on_recheck = on_recheck
        self.place(x=0, y=0, relwidth=1, relheight=1)
        self.tkraise()
        box = tk.Frame(self, bg=T.SURFACE, padx=44, pady=38)
        box.place(relx=0.5, rely=0.5, anchor="center")
        tk.Label(box, text=T.icon("lock"), font=T.icon_font(46), fg=T.DANGER, bg=T.SURFACE).pack()
        label(box, tr("Accès suspendu"), 16, "bold", bg=T.SURFACE).pack(pady=(14, 8))
        msg = state.message or tr("L'accès à cette application a été suspendu pour cet appareil.")
        label(box, msg, 10, fg=T.MUTED, bg=T.SURFACE, wraplength=430, justify="center").pack()
        if state.support_url:
            ttk.Button(box, text=tr("Contacter le support"), style="Accent.TButton",
                       command=lambda u=state.support_url: open_uri(self, u)).pack(pady=(20, 6))
        self._recheck_btn = ttk.Button(box, text=tr("Revérifier"), style="Ghost.TButton", command=self._recheck)
        self._recheck_btn.pack()
        self._info = label(box, "", 9, fg=T.MUTED, bg=T.SURFACE)
        self._info.pack(pady=(10, 0))

    def _recheck(self):
        self._recheck_btn.configure(state="disabled")
        self._info.configure(text=tr("Vérification…"))
        self.on_recheck()

    def set_message(self, text: str) -> None:
        """Rétablit le bouton après une revérification (ex. hors ligne)."""
        try:
            self._info.configure(text=text)
            self._recheck_btn.configure(state="normal")
        except tk.TclError:
            pass

    def dismiss(self) -> None:
        try:
            self.destroy()
        except tk.TclError:
            pass
