"""Page Désinstallation (façon Revo Uninstaller), en deux onglets accessibles entre eux :
  - « Désinstallation simple » : liste des programmes installés + lancement du désinstalleur de l'éditeur ;
  - « Désinstallation avancée » : recherche et suppression réelle des ÉLÉMENTS LIÉS au programme
    (dossiers, raccourcis, clés de registre) restés après la désinstallation.

La logique vit dans `secsuite.pcinfo.uninstall` (sans Tk, testée) ; cette page n'est que l'interface.
Suppression EN UTILISATEUR, garde-fou système, confirmation « irréversible » obligatoire."""

from __future__ import annotations

import subprocess
import tkinter as tk
from pathlib import Path
from tkinter import ttk

from ... import config
from ...pcinfo import uninstall as U
from ...pcinfo.inventory import fmt_bytes
from ...i18n import tr
from .. import theme as T
from ..widgets import Card, Dialog, Tabs, alert, confirm, label, make_tree, page_header, run_in_background


class UninstallPage(tk.Frame):
    def __init__(self, master, app):
        super().__init__(master, bg=T.BG)
        self.app = app
        self.apps: list[U.InstalledApp] = []
        self._by_iid: dict[str, U.InstalledApp] = {}
        self._left: dict[str, U.Leftover] = {}
        self._busy = False
        page_header(self, tr("Désinstallation"),
                    tr("Désinstalle un programme, puis recherche et supprime tout ce qui lui reste "
                       "(dossiers, raccourcis, clés de registre) — comme Revo Uninstaller.")).pack(fill="x", pady=(0, 14))
        self.tabs = Tabs(self, on_change=self._tab_changed)
        self.tabs.pack(fill="both", expand=True)
        self._build_simple(self.tabs.add("simple", tr("Désinstallation simple")))
        self._build_advanced(self.tabs.add("advanced", tr("Désinstallation avancée")))

    # ------------------------------------------------------------------ onglet « simple »
    def _build_simple(self, f):
        top = Card(f, padding=0)
        top.pack(fill="both", expand=True)
        head = tk.Frame(top.body, bg=T.SURFACE)
        head.pack(fill="x", padx=18, pady=(16, 8))
        label(head, tr("Programmes installés"), 12, "bold").pack(side="left")
        self.count_lbl = label(head, "", 9, fg=T.MUTED)
        self.count_lbl.pack(side="left", padx=10)
        self.search = tk.StringVar()
        self.search.trace_add("write", lambda *_: self._fill_apps())
        ent = ttk.Entry(head, textvariable=self.search, width=28)
        ent.pack(side="right")
        label(head, tr("Rechercher :"), 9, fg=T.MUTED).pack(side="right", padx=(0, 6))
        self.tree = make_tree(top.body, [("name", tr("PROGRAMME"), 300, True), ("pub", tr("ÉDITEUR"), 220, False),
                                         ("ver", tr("VERSION"), 110, False), ("size", tr("TAILLE"), 90, False)])
        self.tree.bind("<<TreeviewSelect>>", lambda e: self._app_selected())
        btns = tk.Frame(top.body, bg=T.SURFACE)
        btns.pack(fill="x", padx=18, pady=(8, 14))
        self.uninstall_btn = ttk.Button(btns, text=tr("Désinstaller…"), style="Danger.TButton", command=self.do_uninstall)
        self.uninstall_btn.pack(side="left")
        label(btns, tr("Pour nettoyer les restes, passez à l'onglet « Désinstallation avancée »."), 9,
              fg=T.MUTED).pack(side="left", padx=12)
        ttk.Button(btns, text=tr("Actualiser la liste"), style="Ghost.TButton", command=self.reload).pack(side="right")

    # ------------------------------------------------------------------ onglet « avancée »
    def _build_advanced(self, f):
        top = Card(f, padding=18)
        top.pack(fill="x")
        row = tk.Frame(top.body, bg=T.SURFACE)
        row.pack(fill="x")
        label(row, tr("Programme ciblé"), 12, "bold").pack(side="left")
        self.sel_lbl = label(row, "", 10, fg=T.MUTED)
        self.sel_lbl.pack(side="left", padx=10)
        self.scan_btn = ttk.Button(row, text=tr("Rechercher les éléments liés"), style="Accent.TButton", command=self.do_scan)
        self.scan_btn.pack(side="right")
        label(top.body, tr("Cherche les dossiers, raccourcis et clés de registre encore rattachés au programme "
                           "sélectionné dans « Désinstallation simple ». La suppression est irréversible ; les "
                           "dossiers système sont protégés."), 9, fg=T.MUTED, wraplength=900, justify="left",
              anchor="w").pack(fill="x", pady=(8, 0))

        rest = Card(f, padding=0)
        rest.pack(fill="both", expand=True, pady=(14, 0))
        rhead = tk.Frame(rest.body, bg=T.SURFACE)
        rhead.pack(fill="x", padx=18, pady=(16, 8))
        label(rhead, tr("Éléments liés trouvés"), 12, "bold").pack(side="left")
        self.rest_lbl = label(rhead, tr("Sélectionnez un programme dans « Désinstallation simple », puis lancez la recherche."),
                              9, fg=T.MUTED)
        self.rest_lbl.pack(side="left", padx=10)
        ttk.Button(rhead, text=tr("Supprimer la sélection…"), style="Danger.TButton",
                   command=self.delete_selected).pack(side="right")
        ttk.Button(rhead, text=tr("Tout sélectionner"), style="Ghost.TButton",
                   command=lambda: self.rtree.selection_set(self.rtree.get_children())).pack(side="right", padx=8)
        self.rtree = make_tree(rest.body, [("type", tr("TYPE"), 120, False), ("path", tr("EMPLACEMENT"), 520, True),
                                           ("why", tr("DÉTECTÉ PAR"), 220, False)], height=9)

    def _tab_changed(self, key: str) -> None:
        if key == "advanced":
            self._update_target()

    def _update_target(self) -> None:
        a = self._selected_app()
        self.sel_lbl.configure(text=a.name if a else tr("aucun — choisissez-en un dans « Désinstallation simple »"))

    # ------------------------------------------------------------------ liste des programmes
    def reload(self):
        self.count_lbl.configure(text=tr("Lecture du registre…"))

        def done(res):
            self.apps = [] if isinstance(res, Exception) else res
            if isinstance(res, Exception):
                alert(self, tr("Désinstallation"), str(res), "danger")
            self._fill_apps()
        run_in_background(self, U.list_installed, done)

    def _fill_apps(self):
        q = self.search.get().strip().lower()
        self.tree.delete(*self.tree.get_children())
        self._by_iid.clear()
        shown = 0
        for i, a in enumerate(self.apps):
            if q and q not in a.name.lower() and q not in a.publisher.lower():
                continue
            iid = f"app{i}"
            self._by_iid[iid] = a
            size = fmt_bytes(a.estimated_kb * 1024) if a.estimated_kb else "—"
            self.tree.insert("", "end", iid=iid, values=(a.name, a.publisher or "—", a.version or "—", size))
            shown += 1
        self.count_lbl.configure(text=tr("{n} programme(s)", n=shown))

    def _selected_app(self) -> U.InstalledApp | None:
        sel = self.tree.selection()
        return self._by_iid.get(sel[0]) if sel else None

    def _app_selected(self):
        a = self._selected_app()
        self.uninstall_btn.state(["!disabled"] if a and a.uninstall_cmd else ["disabled"])
        self._update_target()

    # ------------------------------------------------------------------ désinstallation
    def do_uninstall(self):
        a = self._selected_app()
        if not a or not a.uninstall_cmd:
            return alert(self, tr("Désinstallation"), tr("Ce programme ne déclare pas de commande de désinstallation."), "warn")
        if not confirm(self, tr("Désinstaller {name}", name=a.name),
                       tr("Lancer le désinstalleur de l'éditeur pour « {name} » ?\n\nSuivez ses étapes, puis passez à "
                          "l'onglet « Désinstallation avancée » pour nettoyer ce qu'il aura laissé.", name=a.name)):
            return
        try:
            subprocess.Popen(a.uninstall_cmd, shell=True)   # chaîne de commande fournie par le registre
        except OSError as exc:
            return alert(self, tr("Désinstallation"), str(exc), "danger")
        self.app.toast(tr("Désinstalleur lancé pour {name}", name=a.name))

    # ------------------------------------------------------------------ recherche des éléments liés
    def do_scan(self):
        a = self._selected_app()
        if not a:
            return alert(self, tr("Éléments liés"), tr("Sélectionnez d'abord un programme dans « Désinstallation simple »."), "warn")
        if self._busy:
            return
        self._busy = True
        self._update_target()
        self.rest_lbl.configure(text=tr("Recherche des éléments liés à « {name} »…", name=a.name))
        self.rtree.delete(*self.rtree.get_children())
        self._left.clear()

        def done(res):
            self._busy = False
            if isinstance(res, Exception):
                self.rest_lbl.configure(text="")
                return alert(self, tr("Éléments liés"), str(res), "danger")
            self._show_leftovers(res)
        run_in_background(self, lambda: U.find_leftovers(a), done)

    def _show_leftovers(self, left: U.Leftovers):
        labels = {"folder": tr("Dossier"), "shortcut": tr("Raccourci"), "registry": tr("Clé de registre")}
        n = 0
        for lo in left.all():
            iid = f"lo{n}"
            self._left[iid] = lo
            self.rtree.insert("", "end", iid=iid, values=(labels.get(lo.kind, lo.kind), lo.path, lo.detail))
            n += 1
        self.rtree.selection_set(self.rtree.get_children())   # tout coché par défaut
        if n:
            self.rest_lbl.configure(text=tr("{n} élément(s) lié(s) trouvé(s). Décochez ce que vous voulez garder, puis "
                                            "« Supprimer la sélection ».", n=n))
        else:
            self.rest_lbl.configure(text=tr("Aucun élément lié trouvé : le désinstalleur a bien nettoyé."))

    # ------------------------------------------------------------------ suppression
    def delete_selected(self):
        sel = [self._left[i] for i in self.rtree.selection() if i in self._left]
        if not sel:
            return alert(self, tr("Suppression"), tr("Cochez au moins un élément lié à supprimer."), "warn")
        if not self._confirm_irreversible(len(sel)):
            return
        paths = [lo.path for lo in sel if lo.kind in ("folder", "shortcut")]
        keys = [(lo.hive, lo.path.split("\\", 1)[1]) for lo in sel if lo.kind == "registry"]
        self.rest_lbl.configure(text=tr("Suppression en cours…"))

        def work():
            r1 = U.delete_paths(paths, data_dir=config.data_dir())
            r2 = U.delete_registry_keys(keys)
            return r1, r2

        def done(res):
            if isinstance(res, Exception):
                self.rest_lbl.configure(text="")
                return alert(self, tr("Suppression"), str(res), "danger")
            r1, r2 = res
            removed = len(r1.removed) + len(r2.removed)
            errors = r1.errors + r2.errors
            done_set = set(r1.removed) | set(r2.removed)   # chaque entrée == lo.path (fichier ou "HIVE\\Sous\\Clé")
            for iid in list(self.rtree.get_children()):
                lo = self._left.get(iid)
                if lo and lo.path in done_set:
                    self.rtree.delete(iid)
            self.rest_lbl.configure(text=tr("{n} élément(s) lié(s) supprimé(s).", n=removed))
            if errors:
                msg = tr("{n} élément(s) non supprimé(s) :", n=len(errors)) + "\n\n" + \
                    "\n".join(f"• {p}\n   {m}" for p, m in errors[:20])
                alert(self, tr("Suppression incomplète"), msg, "warn")
            self.app.toast(tr("{n} élément(s) lié(s) supprimé(s)", n=removed), "info" if not errors else "warn")
        run_in_background(self, work, done)

    def _confirm_irreversible(self, n: int) -> bool:
        d = Dialog(self, tr("Supprimer définitivement {n} élément(s)", n=n), width=480)
        label(d.body, tr("Ces dossiers, raccourcis et clés de registre seront supprimés définitivement. Cette action "
                         "est IRRÉVERSIBLE (pas de corbeille)."), 10, fg=T.TEXT, wraplength=420, justify="left").pack(anchor="w")
        ack = tk.BooleanVar(value=False)
        btn = ttk.Button(d.buttons, text=tr("Supprimer"), style="Danger.TButton", state="disabled",
                         command=lambda: (setattr(d, "result", True), d.destroy()))
        ttk.Checkbutton(d.body, text=tr("Je comprends que c'est irréversible"), variable=ack,
                        command=lambda: btn.state(["!disabled"] if ack.get() else ["disabled"])).pack(anchor="w", pady=(12, 0))
        ttk.Button(d.buttons, text=tr("Annuler"), style="Ghost.TButton", command=d.destroy).pack(side="right", padx=8)
        btn.pack(side="right")
        return bool(d.show_modal())

    def on_show(self, **_):
        if not self.apps and not self._busy:
            self.reload()
        self._update_target()
