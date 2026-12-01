"""Page Quarantaine : éléments isolés, restauration, suppression définitive."""

from __future__ import annotations

import time
import tkinter as tk
from pathlib import Path
from tkinter import ttk

from ... import config
from ...quarantine import Quarantine, QuarantineError
from ...scanner import Whitelist
from ...i18n import tr
from .. import theme as T
from ..widgets import Card, alert, confirm, label, make_tree, page_header
from ..pages.home import _ago
from ...pcinfo.inventory import fmt_bytes


class QuarantinePage(tk.Frame):
    def __init__(self, master, app):
        super().__init__(master, bg=T.BG)
        self.app = app
        page_header(self, tr("Quarantaine"), tr("Fichiers isolés et neutralisés (chiffrés, inexécutables). "
                                         "Rien n'est supprimé sans votre accord.")).pack(fill="x", pady=(0, 18))
        card = Card(self, padding=0)
        card.pack(fill="both", expand=True)
        bar = tk.Frame(card.body, bg=T.SURFACE)
        bar.pack(fill="x", padx=16, pady=12)
        self.count = label(bar, "", 11, "bold")
        self.count.pack(side="left")
        ttk.Button(bar, text=tr("Supprimer définitivement"), style="Danger.TButton", command=self.delete).pack(side="right")
        ttk.Button(bar, text=tr("Restaurer + whitelist"), style="Ghost.TButton",
                   command=lambda: self.restore(whitelist=True)).pack(side="right", padx=8)
        ttk.Button(bar, text=tr("Restaurer"), style="Ghost.TButton", command=self.restore).pack(side="right")
        ttk.Button(bar, text=tr("Analyser en sandbox…"), style="Accent.TButton", command=self.sandbox).pack(side="right", padx=8)
        self.tree = make_tree(card.body, [("path", tr("EMPLACEMENT D'ORIGINE"), 420, True), ("detection", tr("DÉTECTION"), 200, True),
                                          ("size", tr("TAILLE"), 90, False), ("date", tr("ISOLÉ"), 140, False)])

    @property
    def q(self) -> Quarantine:
        return Quarantine(config.quarantine_dir())

    def on_show(self, **_):
        self.tree.delete(*self.tree.get_children())
        items = self.q.items()
        for it in items:
            self.tree.insert("", "end", iid=it.id, tags=("danger",),
                             values=(it.original_path, f"{it.detection} ({it.source})" if it.source else it.detection,
                                     fmt_bytes(it.size), _ago(it.quarantined_at)))
        self.count.configure(text=tr('{n} élément(s) en quarantaine', n=len(items)) if items else tr("La quarantaine est vide"))

    def restore(self, whitelist: bool = False):
        sel = self.tree.selection()
        if not sel or not confirm(self, tr("Restaurer"), tr("Restaurer {n} fichier(s) à leur emplacement d'origine ? Ne le faites que si vous êtes sûr qu'il s'agit d'un faux positif.", n=len(sel))):
            return
        q, errors = self.q, []
        items = {i.id: i for i in q.items()}
        wl = Whitelist.load(config.whitelist_path()) if whitelist else None
        for iid in sel:
            try:
                q.restore(iid)
                if wl is not None:
                    wl.add_hash(items[iid].sha256)
            except QuarantineError as exc:
                errors.append(str(exc))
        if wl is not None:
            wl.save()
        self.on_show()
        if errors:
            alert(self, tr("Restauration incomplète"), "\n".join(errors), "warn")
        else:
            self.app.toast(tr("Fichier(s) restauré(s)"))

    def sandbox(self):
        """Copie déchiffrée TEMPORAIRE (l'élément reste en quarantaine), supprimée à la fermeture de la fenêtre."""
        import shutil
        from ..sandbox_dialog import SandboxDialog
        sel = self.tree.selection()
        if len(sel) != 1:
            return alert(self, tr("Analyser en sandbox"), tr("Sélectionnez un seul élément."), "warn")
        item = next((i for i in self.q.items() if i.id == sel[0]), None)
        if item is None:
            return
        folder = config.data_dir() / "sandbox" / f"export-{item.id}"
        try:
            copy = self.q.export_copy(item.id, folder / Path(item.original_path).name)
        except (QuarantineError, OSError) as exc:
            return alert(self, tr("Analyser en sandbox"), str(exc), "danger")
        SandboxDialog(self, self.app, copy, on_close=lambda: shutil.rmtree(folder, ignore_errors=True))

    def delete(self):
        sel = self.tree.selection()
        if not sel or not confirm(self, tr("Supprimer définitivement"), tr('Effacer {n} élément(s) ? Irréversible.', n=len(sel)), danger=True):
            return
        for iid in sel:
            self.q.delete(iid)
        self.on_show()
        self.app.toast(tr("Élément(s) supprimé(s)"), "danger")
