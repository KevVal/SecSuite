"""Boîtes de dialogue du coffre-fort : re-saisie du mot de passe maître, notes sécurisées, import."""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk

from ...darkweb.identity import card_network
from ...vault.importers import ImportResult, mask_card_numbers
from ...i18n import tr
from .. import theme as T
from ..widgets import Dialog, label, make_tree, run_in_background
from .vault_dialogs import options_row


class MasterPromptDialog(Dialog):
    """« Mot de passe du coffre-fort requis » : vérifie le mot de passe maître avant d'agir."""

    def __init__(self, master, vault, item_name: str):
        super().__init__(master, tr("Mot de passe du coffre-fort requis"), width=420)
        self.vault = vault
        label(self.body, tr('« {item_name} » est protégé. Saisissez votre mot de passe maître pour continuer.', item_name=item_name),
              10, fg=T.MUTED, wraplength=370, justify="left").pack(anchor="w")
        self.pwd = self.field(tr("Mot de passe maître"), show="•")
        self.error = label(self.body, "", 9, fg=T.DANGER)
        self.error.pack(anchor="w", pady=(6, 0))
        self.btn = ttk.Button(self.buttons, text=tr("Valider"), style="Accent.TButton", command=self._ok)
        self.btn.pack(side="right")
        ttk.Button(self.buttons, text=tr("Annuler"), style="Ghost.TButton", command=self.destroy).pack(side="right", padx=8)
        self.bind("<Return>", lambda e: self._ok())
        self.pwd.focus_set()

    def _ok(self):
        pwd = self.pwd.get()
        if not pwd or self.btn.instate(["disabled"]):
            return
        self.btn.state(["disabled"])
        self.btn.configure(text=tr("Vérification…"))

        def done(ok):
            if ok is True:
                self.result = True
                self.destroy()
                return
            self.btn.state(["!disabled"])
            self.btn.configure(text=tr("Valider"))
            self.pwd.delete(0, "end")
            self.error.configure(text=tr("Mot de passe maître incorrect."))
        run_in_background(self, lambda: self.vault.verify_master(pwd), done)


class NoteDialog(Dialog):
    def __init__(self, master, title, name="", content="", favorite=False, reprompt=False):
        super().__init__(master, title, width=620)
        self.resizable(True, True)
        self.name = self.field(tr("Titre"), name)
        label(self.body, tr("Contenu (chiffré dans le coffre)"), 9, "bold", T.MUTED).pack(anchor="w", pady=(10, 3))
        wrap = tk.Frame(self.body, bg=T.SURFACE_2)
        wrap.pack(fill="both", expand=True)
        self.text = tk.Text(wrap, height=16, width=70, wrap="word", bg=T.SURFACE_2, fg=T.TEXT, relief="flat",
                            insertbackground=T.TEXT, font=T.font(10), padx=10, pady=8, undo=True, bd=0)
        sb = ttk.Scrollbar(wrap, orient="vertical", command=self.text.yview)
        self.text.configure(yscrollcommand=sb.set)
        self.text.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        self.text.insert("1.0", content)
        self.favorite, self.reprompt = options_row(self, favorite, reprompt)
        self.error = label(self.body, "", 9, fg=T.DANGER)
        self.error.pack(anchor="w", pady=(6, 0))
        ttk.Button(self.buttons, text=tr("Enregistrer"), style="Accent.TButton", command=self._ok).pack(side="right")
        ttk.Button(self.buttons, text=tr("Annuler"), style="Ghost.TButton", command=self.destroy).pack(side="right", padx=8)
        self.bind("<Control-Return>", lambda e: self._ok())
        (self.text if name else self.name).focus_set()

    def _ok(self):
        name = self.name.get().strip()
        content = self.text.get("1.0", "end-1c")
        if not name:
            self.error.configure(text=tr("Donnez un titre à la note."))
            return
        if not content.strip():
            self.error.configure(text=tr("La note est vide."))
            return
        self.result = (name, content, self.favorite.get(), self.reprompt.get())
        self.destroy()


class ImportPreviewDialog(Dialog):
    """Aperçu de l'import : format détecté, répartition, avertissements. Aucun secret n'est affiché."""

    def __init__(self, master, result: ImportResult, filename: str):
        super().__init__(master, tr("Importer dans le coffre-fort"), width=720)
        r = result
        label(self.body, tr('Fichier : {filename}', filename=filename), 9, fg=T.MUTED).pack(anchor="w")
        label(self.body, tr('Format reconnu : {source}', source=r.source), 11, "bold").pack(anchor="w", pady=(4, 8))
        stats = tk.Frame(self.body, bg=T.SURFACE)
        stats.pack(fill="x")
        for n, what, color in ((len(r.logins), "identifiants", T.TEXT), (len(r.cards), tr("cartes bancaires"), T.TEXT),
                               (len(r.notes), "notes", T.TEXT), (len(r.skipped), tr("ignorés"), T.MUTED),
                               (len(r.warnings), "avertissements", T.WARN if r.warnings else T.MUTED)):
            cell = tk.Frame(stats, bg=T.SURFACE_2, padx=14, pady=8)
            cell.pack(side="left", padx=(0, 8))
            label(cell, str(n), 14, "bold", color, bg=T.SURFACE_2).pack(anchor="w")
            label(cell, what, 8, fg=T.MUTED, bg=T.SURFACE_2).pack(anchor="w")

        label(self.body, tr("Aperçu (les mots de passe, numéros complets et CVV ne sont jamais affichés)"),
              9, "bold", T.MUTED).pack(anchor="w", pady=(14, 4))
        box = tk.Frame(self.body, bg=T.SURFACE, height=220)
        box.pack(fill="x")
        box.pack_propagate(False)
        tree = make_tree(box, [("kind", tr("TYPE"), 110, False), ("detail", tr("DÉTAIL"), 300, True),
                               ("flags", tr("OPTIONS"), 120, False)], tree_title=tr("NOM"), selectmode="none")
        rows = ([(tr("Identifiant"), i.title, i.user or "—", i) for i in r.logins]
                + [(tr("Carte"), i.title, f"{card_network(i.number)} •••• {i.number[-4:]}  ·  {i.expiry or tr('exp. ?')}", i)
                   for i in r.cards]
                + [(tr("Note"), i.title, mask_card_numbers(i.content.split(chr(10))[0])[0][:80], i) for i in r.notes])
        for kind, name, detail, item in rows[:300]:
            flags = " ".join(f for f, on in ((tr("★ favori"), item.favorite), (tr("🔒 protégé"), item.reprompt)) if on)
            tree.insert("", "end", text=f"  {name}", values=(kind, detail, flags))
        if len(rows) > 300:
            tree.insert("", "end", text=tr('  … et {v} autres', v=len(rows) - 300), values=("", "", ""), tags=("muted",))

        issues = [f"⚠ {w}" for w in r.warnings] + [f"– {s}" for s in r.skipped]
        if issues:
            label(self.body, tr("Détails"), 9, "bold", T.MUTED).pack(anchor="w", pady=(12, 4))
            txt = tk.Text(self.body, height=min(7, len(issues)), wrap="word", bg=T.SURFACE_2, fg=T.MUTED,
                          relief="flat", font=T.font(9), padx=8, pady=6, bd=0)
            txt.insert("1.0", "\n".join(issues[:500]))
            txt.configure(state="disabled")
            txt.pack(fill="x")

        self.delete_file = tk.BooleanVar(value=False)
        ttk.Checkbutton(self.body, text=tr("Supprimer le fichier exporté après l'import (il contient vos mots de passe "
                                        "en clair)"), variable=self.delete_file).pack(anchor="w", pady=(12, 0))
        label(self.body, tr("Les éléments existants ne sont jamais remplacés : les doublons exacts sont ignorés, "
                         "les homonymes reçoivent un suffixe."), 8, fg=T.MUTED).pack(anchor="w", pady=(4, 0))

        btn = ttk.Button(self.buttons, text=tr('Importer {total} élément(s)', total=r.total), style="Accent.TButton", command=self._ok)
        btn.pack(side="right")
        if not r.total:
            btn.state(["disabled"])
        ttk.Button(self.buttons, text=tr("Annuler"), style="Ghost.TButton", command=self.destroy).pack(side="right", padx=8)

    def _ok(self):
        self.result = {"delete_file": self.delete_file.get()}
        self.destroy()
