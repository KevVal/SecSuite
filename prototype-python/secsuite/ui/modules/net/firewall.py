"""Page « Pare-feu » (sous-fonctionnalité Réseau isolée) :
  - liste en LECTURE SEULE des VRAIES règles du Pare-feu Windows (`net.fw.list_rules`), avec filtre ;
  - pare-feu applicatif bidirectionnel de la suite (bloquer / débloquer / sens par application).

Le contrôleur pare-feu (`net.fw`) vit sur NetworkPage (partagé avec le kill switch)."""

from __future__ import annotations

import tkinter as tk
from pathlib import Path
from tkinter import filedialog, ttk

from ....i18n import tr
from ... import theme as T
from ...widgets import Card, Dialog, alert, confirm, label, make_tree, run_in_background
from ...elevate import admin_call, describe_error, is_cancel


class FirewallTab(tk.Frame):
    def __init__(self, master, net):
        super().__init__(master, bg=T.BG)
        self.net = net            # NetworkPage : net.fw (contrôleur partagé) + net.app
        self.app = net.app
        self._rules: list[dict] = []
        self._build()

    # ------------------------------------------------------------------ vraies règles du pare-feu Windows
    def _build(self):
        real = Card(self, padding=0)
        real.pack(fill="both", expand=True)
        head = tk.Frame(real.body, bg=T.SURFACE)
        head.pack(fill="x", padx=18, pady=(16, 8))
        label(head, tr("Règles du pare-feu Windows"), 12, "bold").pack(side="left")
        self.rules_count = label(head, "", 9, fg=T.MUTED)
        self.rules_count.pack(side="left", padx=10)
        self.rules_search = tk.StringVar()
        self.rules_search.trace_add("write", lambda *_: self._fill_rules_tree())
        ttk.Entry(head, textvariable=self.rules_search, width=26).pack(side="right")
        label(head, tr("Rechercher :"), 9, fg=T.MUTED).pack(side="right", padx=(0, 6))
        ttk.Button(head, text=tr("Actualiser"), style="Ghost.TButton", command=self._load_rules).pack(side="right", padx=(0, 12))
        rbtns = tk.Frame(real.body, bg=T.SURFACE)
        rbtns.pack(fill="x", padx=18, pady=(0, 8))
        ttk.Button(rbtns, text=tr("Activer"), style="Start.TButton", command=lambda: self._rule_action("enable")).pack(side="left")
        ttk.Button(rbtns, text=tr("Désactiver"), style="Stop.TButton", command=lambda: self._rule_action("disable")).pack(side="left", padx=8)
        ttk.Button(rbtns, text=tr("Supprimer…"), style="Danger.TButton", command=lambda: self._rule_action("delete")).pack(side="left")
        label(rbtns, tr("Activer / désactiver / supprimer la règle sélectionnée (administrateur)."), 9,
              fg=T.MUTED).pack(side="left", padx=12)
        self.rules_tree = make_tree(real.body, [("name", tr("NOM"), 360, True), ("dir", tr("SENS"), 90, False),
                                                ("action", tr("ACTION"), 100, False), ("state", tr("ÉTAT"), 100, False),
                                                ("profile", tr("PROFIL"), 150, False)], height=11)

        # Pare-feu applicatif de la suite (nos règles de blocage par application)
        app = Card(self, padding=0)
        app.pack(fill="x", pady=(14, 0))
        head = tk.Frame(app.body, bg=T.SURFACE)
        head.pack(fill="x", padx=18, pady=(16, 10))
        label(head, tr("Pare-feu applicatif"), 12, "bold").pack(side="left")
        label(head, tr("  Contrôle entrant et sortant par application"), 9, fg=T.MUTED).pack(side="left")
        ttk.Button(head, text=tr("Débloquer"), style="Ghost.TButton", command=self.unblock).pack(side="right")
        ttk.Button(head, text=tr("Modifier le sens…"), style="Ghost.TButton", command=self.edit_block).pack(side="right", padx=8)
        ttk.Button(head, text=tr("Bloquer une application…"), style="Danger.TButton", command=self.block).pack(side="right")
        self.fw_tree = make_tree(app.body, [("prog", tr("APPLICATION"), 520, True),
                                            ("out", tr("SORTANT"), 110, False), ("in", tr("ENTRANT"), 110, False)], height=5)

    def _load_rules(self):
        self.rules_count.configure(text=tr("Lecture des règles…"))

        def done(res):
            self._rules = [] if isinstance(res, Exception) else res
            if isinstance(res, Exception):
                alert(self, tr("Pare-feu"), str(res), "danger")
            self._fill_rules_tree()
        run_in_background(self, self.net.fw.list_rules, done)

    def _rule_action(self, action: str):
        sel = self.rules_tree.selection()
        if not sel:
            return alert(self, tr("Pare-feu"), tr("Sélectionnez une règle."), "warn")
        try:
            rule = self._rules[int(sel[0])]
        except (ValueError, IndexError):
            return
        rid = rule.get("id")
        if not rid:
            return alert(self, tr("Pare-feu"), tr("Cette règle n'a pas d'identifiant modifiable."), "warn")
        if action == "delete" and not confirm(
                self, tr("Pare-feu"),
                tr("Supprimer la règle « {name} » du pare-feu Windows ? Une règle intégrée à Windows sera "
                   "recréée au besoin ; une règle personnalisée sera définitivement perdue.", name=rule.get("name") or rid),
                danger=True):
            return

        def done(res):
            if is_cancel(res):
                self.app.toast(tr("Élévation annulée"), "warn")
            elif isinstance(res, Exception):
                alert(self, tr("Pare-feu"), describe_error(res)[0], "danger")
            else:
                self.app.toast(tr("Règle du pare-feu mise à jour"))
            self._load_rules()
        admin_call(self, "fw-rule", {"action": action, "name": rid},
                   lambda: self.net.fw.rule_action(rid, action), done)

    def _fill_rules_tree(self):
        q = self.rules_search.get().strip().lower()
        self.rules_tree.delete(*self.rules_tree.get_children())
        dirs = {"in": tr("Entrant"), "out": tr("Sortant")}
        acts = {"allow": tr("Autoriser"), "block": tr("Bloquer")}
        shown = 0
        for i, r in enumerate(self._rules):
            if q and q not in r["name"].lower():
                continue
            tag = "danger" if r["action"] == "block" and r["enabled"] else ("" if r["enabled"] else "muted")
            self.rules_tree.insert("", "end", iid=str(i), tags=(tag,) if tag else (),
                                   values=(r["name"], dirs.get(r["direction"], r["direction"]),
                                           acts.get(r["action"], r["action"]),
                                           tr("Activée") if r["enabled"] else tr("Désactivée"), r["profile"]))
            shown += 1
        self.rules_count.configure(text=tr("{n} règle(s)", n=shown))

    # ------------------------------------------------------------------ pare-feu applicatif (nos règles)
    def _ask_direction(self, title: str, program: str) -> str | None:
        """Boîte « sens » : entrant + sortant / sortant / entrant. None = annulé."""
        d = Dialog(self, title, width=460)
        label(d.body, Path(program).name, 10, "bold").pack(anchor="w")
        var = tk.StringVar(value="both")
        for val, text in (("both", tr("Bloquer l'entrant ET le sortant")), ("out", tr("Bloquer seulement le sortant "
                          "(l'application ne peut plus émettre)")), ("in", tr("Bloquer seulement l'entrant (refuser les "
                          "connexions venant de l'extérieur)"))):
            ttk.Radiobutton(d.body, text=text, value=val, variable=var).pack(anchor="w", pady=(6, 0))
        ttk.Button(d.buttons, text=tr("Appliquer"), style="Danger.TButton",
                   command=lambda: (setattr(d, "result", var.get()), d.destroy())).pack(side="right")
        ttk.Button(d.buttons, text=tr("Annuler"), style="Ghost.TButton", command=d.destroy).pack(side="right", padx=8)
        return d.show_modal()

    def block(self):
        f = filedialog.askopenfilename(parent=self, title=tr("Application à bloquer"), filetypes=[(tr("Programmes"), "*.exe")])
        if not f:
            return
        direction = self._ask_direction(tr("Bloquer une application"), f)
        if direction:
            self.block_path(str(Path(f)), direction=direction)

    def edit_block(self):
        sel = self.fw_tree.selection()
        if len(sel) != 1:
            return alert(self, tr("Pare-feu"), tr("Sélectionnez une seule application."), "warn")
        program = sel[0]
        direction = self._ask_direction(tr("Modifier le sens bloqué"), program)
        if not direction:
            return
        # Repart d'un état propre : on retire tout, puis on repose le sens choisi
        def then(res):
            if not isinstance(res, Exception) and not is_cancel(res):
                self.block_path(program, direction=direction)
            else:
                self._fill_fw()
        admin_call(self, "unblock-program", {"program": program, "direction": "both"},
                   lambda: self.net.fw.unblock_program(program, "both"), then)

    def block_path(self, program: str, on_done=None, direction: str = "both"):
        def done(res):
            if is_cancel(res):
                self.app.toast(tr("Élévation annulée"), "warn")
            elif isinstance(res, Exception):
                msg, state = describe_error(res)
                alert(self, tr("Pare-feu"), msg, state)
            else:
                self.app.toast(tr("{name} : accès réseau bloqué", name=Path(program).name), "info")
            self._fill_fw()
            if on_done:
                on_done(res)
        admin_call(self, "block-program", {"program": program, "direction": direction},
                   lambda: self.net.fw.block_program(program, direction), done)

    def unblock(self):
        for iid in self.fw_tree.selection():
            admin_call(self, "unblock-program", {"program": iid, "direction": "both"},
                       lambda p=iid: self.net.fw.unblock_program(p, "both"), lambda res: self._fill_fw())

    def _fill_fw(self):
        def done(res):
            self.fw_tree.delete(*self.fw_tree.get_children())
            for r in ([] if isinstance(res, Exception) else res):
                d = r["directions"]
                mark = lambda dr: (tr("Bloqué") if d[dr] else tr("Suspendu")) if dr in d else tr("Autorisé")
                self.fw_tree.insert("", "end", iid=r["program"],
                                    values=(r["program"], mark("out"), mark("in")))
        run_in_background(self, self.net.fw.app_rules, done)

    def refresh(self):
        pass

    def on_show(self, **_):
        self._fill_fw()
        if not self._rules:
            self._load_rules()
