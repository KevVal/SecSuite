"""Page « Zéro Confiance » (Default-Deny) : n'autorise que les binaires de confiance.

Active une politique où tout nouveau programme hors whitelist / dossiers système / signé est signalé comme
REFUSÉ par la protection temps réel (et peut être terminé depuis la page « Protection temps réel »). En mode
utilisateur (avant le pilote noyau de la Phase 4), c'est une DÉTECTION, pas un blocage avant exécution :
l'honnêteté est affichée. Un testeur permet de vérifier la décision pour un exécutable donné.
"""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk

from ...i18n import tr
from ...scanner.engine import sha256_file
from ...scanner.pe import verify_signature
from ...scanner.policy import Policy, evaluate
from ...scanner.whitelist import Whitelist
from ... import config
from .. import theme as T
from ..risk import risk_confirm
from ..widgets import Card, alert, label, page_header, set_toggle, status_pill

def _basis_label(basis: str) -> str:
    """Motif de la décision, traduit à l'affichage (tr() littéral → détecté par l'extracteur i18n)."""
    return {
        "path": tr("chemin autorisé"),
        "system": tr("dossier système de confiance"),
        "hash": tr("empreinte autorisée"),
        "signature": tr("signature valide"),
        "denied": tr("non autorisé"),
        "missing": tr("chemin inconnu"),
    }.get(basis, basis)


class DefaultDenyPage(tk.Frame):
    def __init__(self, master, app):
        super().__init__(master, bg=T.BG)
        self.app = app

        page_header(self, tr("Zéro Confiance"),
                    tr("N'autorise que les programmes de confiance ; signale tous les autres."))\
            .pack(fill="x", pady=(0, 16))

        # --- carte bascule + options -------------------------------------
        card = Card(self, padding=16)
        card.pack(fill="x", pady=(0, 12))
        row = tk.Frame(card.body, bg=T.SURFACE)
        row.pack(fill="x")
        label(row, tr("Mode Zéro Confiance (Default-Deny)"), 12, "bold").pack(side="left")
        self.pill = tk.Frame(row, bg=T.SURFACE)
        self.pill.pack(side="left", padx=12)
        self.toggle = ttk.Button(row, command=self._toggle)
        self.toggle.pack(side="right")

        pol = self.app.default_deny_policy()
        self.var_system = tk.BooleanVar(value=pol.allow_system)
        self.var_signed = tk.BooleanVar(value=pol.allow_signed)
        opts = tk.Frame(card.body, bg=T.SURFACE)
        opts.pack(fill="x", pady=(12, 0))
        ttk.Checkbutton(opts, text=tr("Autoriser les binaires des dossiers système Windows"),
                        variable=self.var_system, command=self._save_options).pack(anchor="w")
        ttk.Checkbutton(opts, text=tr("Autoriser les binaires signés par un éditeur reconnu"),
                        variable=self.var_signed, command=self._save_options).pack(anchor="w", pady=(4, 0))

        # --- honnêteté ----------------------------------------------------
        warn = Card(self, padding=16)
        warn.pack(fill="x", pady=(0, 12))
        label(warn.body, tr("À savoir"), 11, "bold").pack(anchor="w")
        label(warn.body,
              tr("• Sans le pilote noyau (Phase 4), les programmes refusés sont DÉTECTÉS, pas bloqués avant "
                 "exécution : vous les voyez dans « Protection temps réel » et pouvez les terminer.\n"
                 "• La protection temps réel doit être ACTIVE pour appliquer la politique.\n"
                 "• Si votre liste d'autorisation est incomplète, des logiciels légitimes seront signalés. "
                 "Complétez-la (empreinte / chemin) avant d'activer le mode strict."),
              9, fg=T.MUTED, wraplength=820, justify="left").pack(anchor="w", pady=(6, 0))

        # --- état whitelist ----------------------------------------------
        counts = Card(self, padding=16)
        counts.pack(fill="x", pady=(0, 12))
        self.counts_lbl = label(counts.body, "", 10)
        self.counts_lbl.pack(anchor="w")

        # --- testeur ------------------------------------------------------
        test = Card(self, padding=16)
        test.pack(fill="both", expand=True)
        label(test.body, tr("Tester un exécutable"), 11, "bold").pack(anchor="w")
        label(test.body, tr("Vérifiez quelle décision la politique prendrait pour un programme (sans l'exécuter)."),
              9, fg=T.MUTED).pack(anchor="w", pady=(2, 8))
        ttk.Button(test.body, text=tr("Choisir un fichier…"), command=self._test_file).pack(anchor="w")
        self.test_result = label(test.body, "", 10)
        self.test_result.pack(anchor="w", pady=(10, 0))

        self._refresh()

    def on_show(self, **_):
        self._refresh()

    # ------------------------------------------------------------------ état
    def _refresh(self) -> None:
        pol = self.app.default_deny_policy()
        set_toggle(self.toggle, pol.enabled, tr("Activer"), tr("Désactiver"))
        for w in self.pill.winfo_children():
            w.destroy()
        status_pill(self.pill, tr("Actif") if pol.enabled else tr("Désactivé"),
                    "ok" if pol.enabled else "off").pack()
        try:
            wl = Whitelist.load(config.whitelist_path())
            n_hash, n_path = len(wl.hashes), len(wl.paths)
        except Exception:  # noqa: BLE001
            n_hash = n_path = 0
        self.counts_lbl.configure(
            text=tr("Liste d'autorisation : {h} empreinte(s), {p} chemin(s).", h=n_hash, p=n_path))

    def _toggle(self) -> None:
        pol = self.app.default_deny_policy()
        action = "off" if pol.enabled else "on"
        if not risk_confirm(self, self.app, "default_deny", action):
            return
        pol.enabled = not pol.enabled
        pol.allow_system = bool(self.var_system.get())
        pol.allow_signed = bool(self.var_signed.get())
        self.app.apply_default_deny(pol)
        if pol.enabled and not self.app.realtime_running():
            self.app.notify(tr("Activez la protection temps réel pour appliquer le mode Zéro Confiance."),
                            "warn", page="defaultdeny")
        self._refresh()

    def _save_options(self) -> None:
        pol = self.app.default_deny_policy()
        pol.allow_system = bool(self.var_system.get())
        pol.allow_signed = bool(self.var_signed.get())
        self.app.apply_default_deny(pol)

    # ---------------------------------------------------------------- testeur
    def _test_file(self) -> None:
        from tkinter import filedialog
        path = filedialog.askopenfilename(parent=self.winfo_toplevel(),
                                          title=tr("Tester un exécutable"),
                                          filetypes=[(tr("Programmes"), "*.exe"), (tr("Tous les fichiers"), "*.*")])
        if not path:
            return
        pol = self.app.default_deny_policy()
        # On teste la politique même si le mode est désactivé (aperçu) : options prises de l'UI.
        pol.allow_system = bool(self.var_system.get())
        pol.allow_signed = bool(self.var_signed.get())
        try:
            dec = evaluate(path, Whitelist.load(config.whitelist_path()), pol,
                           hash_of=sha256_file, signed_status=verify_signature)
        except Exception as exc:  # noqa: BLE001
            alert(self.winfo_toplevel(), tr("Erreur"), tr("Test impossible : {e}", e=str(exc)), "danger")
            return
        if dec.allowed:
            self.test_result.configure(text=tr("Autorisé — {r}.", r=_basis_label(dec.basis)), fg=T.OK)
        else:
            self.test_result.configure(text=tr("Refusé — {r}.", r=_basis_label(dec.basis)), fg=T.DANGER)
