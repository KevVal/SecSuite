"""Onglet « Adresse MAC » (sous-fonctionnalité Réseau isolée) : liste des cartes, changement de MAC
(aléatoire / saisie, bit « administrée localement », conservation OUI), restauration d'origine / usine.

Indépendant du VPN et du kill switch. En non-administrateur, chaque changement passe par une tâche
élevée (UAC) qui retrouve la carte par son GUID."""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk

from ....network import macchanger as MAC
from ....system import is_admin
from ....i18n import tr
from ... import theme as T
from ...widgets import Card, alert, confirm, label, make_tree, run_in_background
from ...elevate import admin_call, describe_error, is_cancel, uac_hint


class MacTab(tk.Frame):
    def __init__(self, master, app):
        super().__init__(master, bg=T.BG)
        self.app = app
        self._mac_adapters: dict[str, MAC.Adapter] = {}
        top = Card(self, padding=0)
        top.pack(fill="both", expand=True)
        head = tk.Frame(top.body, bg=T.SURFACE)
        head.pack(fill="x", padx=18, pady=(16, 10))
        label(head, tr("Cartes réseau"), 12, "bold").pack(side="left")
        ttk.Button(head, text=tr("Actualiser"), style="Ghost.TButton", command=self._fill_mac).pack(side="right")
        ttk.Button(head, text=tr("Tout restaurer"), style="Ghost.TButton", command=self.mac_restore_all).pack(side="right", padx=8)
        self.mac_tree = make_tree(top.body, [
            ("name", tr("CONNEXION"), 150, False),
            ("cur", tr("MAC ACTUELLE"), 150, False),
            ("orig", tr("MAC D'ORIGINE"), 150, False),
            ("st", tr("STATUT"), 230, False),
            ("desc", tr("CARTE"), 240, True),
        ])
        self.mac_tree.bind("<<TreeviewSelect>>", lambda e: self._mac_selected())

        ctrl = Card(self, padding=18)
        ctrl.pack(fill="x", pady=(14, 0))
        label(ctrl.body, tr("Changer l'adresse MAC"), 12, "bold").pack(anchor="w")
        row = tk.Frame(ctrl.body, bg=T.SURFACE)
        row.pack(fill="x", pady=(8, 0))
        label(row, tr("Nouvelle MAC"), 10).pack(side="left")
        self.mac_var = tk.StringVar()
        ttk.Entry(row, textvariable=self.mac_var, width=24, font=("Consolas", 10)).pack(side="left", padx=8)
        ttk.Button(row, text=tr("Aléatoire"), style="Ghost.TButton", command=self.mac_random).pack(side="left")
        opts = tk.Frame(ctrl.body, bg=T.SURFACE)
        opts.pack(fill="x", pady=(8, 0))
        self.mac_local = tk.BooleanVar(value=True)
        self.mac_keep_oui = tk.BooleanVar(value=False)
        ttk.Checkbutton(opts, text=tr("Bit « administrée localement » (requis Wi-Fi)"), variable=self.mac_local,
                        command=lambda: self._mac_excl("local")).pack(side="left", padx=(0, 16))
        self.mac_oui_cb = ttk.Checkbutton(opts, text=tr("Conserver le préfixe fabricant (OUI)"), variable=self.mac_keep_oui,
                                          command=lambda: self._mac_excl("oui"))
        self.mac_oui_cb.pack(side="left")
        btns = tk.Frame(ctrl.body, bg=T.SURFACE)
        btns.pack(fill="x", pady=(10, 0))
        ttk.Button(btns, text=tr("Appliquer"), style="Accent.TButton", command=self.mac_apply).pack(side="left")
        ttk.Button(btns, text=tr("Restaurer l'origine"), style="Ghost.TButton", command=self.mac_restore_one).pack(side="left", padx=8)
        ttk.Button(btns, text=tr("MAC d'usine"), style="Danger.TButton", command=self.mac_factory).pack(side="left")
        self.mac_info = label(ctrl.body, "", 9, fg=T.MUTED, anchor="w", wraplength=900, justify="left")
        self.mac_info.pack(fill="x", pady=(8, 0))

    def _mac_excl(self, which: str) -> None:
        # Les deux options portent sur le 1er octet et se contredisent : exclusives.
        if which == "local" and self.mac_local.get():
            self.mac_keep_oui.set(False)
        elif which == "oui" and self.mac_keep_oui.get():
            self.mac_local.set(False)

    def _mac_selected(self) -> None:
        """Carte Wi-Fi : seule une adresse « administrée localement » est acceptée par le pilote → option forcée."""
        a = self._selected_mac()
        if a and a.wireless:
            self.mac_local.set(True)
            self.mac_keep_oui.set(False)
            self.mac_oui_cb.state(["disabled"])
            self.mac_info.configure(fg=T.MUTED, text=tr("Carte Wi-Fi : Windows impose une adresse « administrée localement » "
                                                        "(2e caractère 2, 6, A ou E) ; le préfixe du fabricant ne peut pas "
                                                        "être conservé."))
        else:
            self.mac_oui_cb.state(["!disabled"])

    def _selected_mac(self) -> MAC.Adapter | None:
        sel = self.mac_tree.selection()
        return self._mac_adapters.get(sel[0]) if sel else None

    def mac_random(self) -> None:
        a = self._selected_mac()
        base = None
        if a:
            ref = a.permanent_mac or a.current_mac
            if ref:
                try:
                    base = MAC.parse_mac(ref)
                except ValueError:
                    base = None
        self.mac_var.set(MAC.fmt_mac(MAC.random_mac(base, self.mac_keep_oui.get(), self.mac_local.get())))

    def _mac_run(self, done_text: str, fn, task: str, params: dict) -> None:
        """En administrateur : fn() directement ; sinon la tâche élevée `task` (invite UAC), qui retrouve la carte
        elle-même par son GUID."""
        self.mac_info.configure(text=tr("Opération en cours… la carte redémarre, la connexion est coupée quelques secondes."))

        def work():
            fn()
            return True

        def done(res):
            self.mac_info.configure(text="")
            if isinstance(res, MAC.MacNotApplied):
                alert(self, tr("Adresse MAC non appliquée"), str(res), "warn")
            elif is_cancel(res):
                self.app.toast(describe_error(res)[0], "warn")
            elif isinstance(res, Exception):
                msg, state = describe_error(res)
                alert(self, tr("Adresse MAC"), msg, state)
            else:
                self.mac_info.configure(text=tr("Opération terminée et vérifiée sur la carte."))
                self.app.toast(done_text)
            self._fill_mac()
        admin_call(self, task, params, work, done)

    def mac_apply(self) -> None:
        a = self._selected_mac()
        if not a:
            return alert(self, tr("Adresse MAC"), tr("Sélectionnez une carte dans la liste."), "warn")
        try:
            mac = MAC.parse_mac(self.mac_var.get())
        except ValueError as exc:
            return alert(self, tr("Adresse MAC"), str(exc), "warn")
        try:
            warn = MAC.validate(mac)
        except ValueError as exc:
            return alert(self, tr("Adresse MAC"), str(exc), "danger")
        if a.wireless and not MAC.is_locally_administered(mac):
            fixed = MAC.wifi_compatible(mac)
            if not confirm(self, tr("Adresse MAC"),
                           tr("Le pilote Wi-Fi ignorera {m} : sous Windows, une carte Wi-Fi n'accepte qu'une adresse "
                              "« administrée localement » (2e caractère 2, 6, A ou E).\n\nUtiliser {f} à la place ?",
                              m=MAC.fmt_mac(mac), f=MAC.fmt_mac(fixed))):
                return
            mac = fixed
            self.mac_var.set(MAC.fmt_mac(mac))
        elif warn and not confirm(self, tr("Adresse MAC"), str(warn) + "\n\n" + tr("Appliquer quand même ?")):
            return
        self._mac_run(tr("« {name} » : MAC changée en {m}", name=a.connection_name, m=MAC.fmt_mac(mac)),
                      lambda: MAC.apply_mac(a, mac, restart=True),
                      "mac-apply", {"instance_id": a.instance_id, "mac": MAC.fmt_mac(mac)})

    def mac_factory(self) -> None:
        a = self._selected_mac()
        if not a:
            return alert(self, tr("Adresse MAC"), tr("Sélectionnez une carte dans la liste."), "warn")
        if not confirm(self, tr("MAC d'usine"), tr("Rétablir l'adresse gravée en usine pour « {name} » ?", name=a.connection_name)):
            return
        self._mac_run(tr("« {name} » : MAC d'usine rétablie", name=a.connection_name),
                      lambda: MAC.restore_to_factory(a, restart=True), "mac-factory", {"instance_id": a.instance_id})

    def mac_restore_one(self) -> None:
        a = self._selected_mac()
        if not a:
            return alert(self, tr("Adresse MAC"), tr("Sélectionnez une carte dans la liste."), "warn")
        entry = MAC.MacBackup.load().get(a.instance_id)
        if not entry:
            return alert(self, tr("Adresse MAC"), tr("Aucune sauvegarde pour cette carte."), "warn")
        self._mac_run(tr("« {name} » restaurée", name=a.connection_name), lambda: MAC.restore_entry(entry, restart=True),
                      "mac-restore", {"instance_id": a.instance_id})

    def mac_restore_all(self) -> None:
        self.mac_info.configure(text=tr("Restauration de toutes les cartes modifiées…"))

        def done(res):
            self.mac_info.configure(text="")
            if is_cancel(res):
                self.app.toast(describe_error(res)[0], "warn")
            elif isinstance(res, Exception):
                msg, state = describe_error(res)
                alert(self, tr("Adresse MAC"), msg, state)
            else:
                ok, err = res
                if err:
                    alert(self, tr("Adresse MAC"), "\n".join(err), "danger")
                self.app.toast(tr("{n} carte(s) restaurée(s)", n=len(ok)))
            self._fill_mac()
        admin_call(self, "mac-restore-all", {}, MAC.restore_all, done)

    def _fill_mac(self) -> None:
        if not is_admin() and not self.mac_info.cget("text"):
            self.mac_info.configure(text=uac_hint())

        def work():
            return MAC.list_adapters(False), MAC.MacBackup.load()

        def done(res):
            self.mac_tree.delete(*self.mac_tree.get_children())
            self._mac_adapters.clear()
            if isinstance(res, Exception):
                return alert(self, tr("Adresse MAC"), str(res), "danger")
            adapters, store = res
            for a in adapters:
                self._mac_adapters[a.reg_subkey] = a
                entry = store.get(a.instance_id)
                orig = (entry or {}).get("original_mac") or tr("non sauvegardée")
                st = tr("Connectée") if a.connected else tr("Déconnectée")
                tag = ()
                if a.is_spoofed and a.override_effective:   # la carte utilise VRAIMENT la nouvelle adresse
                    st += tr(" · modifiée")
                    tag = ("ok",)
                elif a.is_spoofed and a.connected:          # registre écrit mais adresse refusée par le pilote
                    st += tr(" · adresse ignorée par le pilote")
                    tag = ("warn",)
                self.mac_tree.insert("", "end", iid=a.reg_subkey, tags=tag,
                                     values=(a.connection_name, a.current_mac or "—", orig, st,
                                             a.description + ("  (Wi-Fi)" if a.wireless else "")))
        run_in_background(self, work, done)

    def on_show(self, **_):
        self._fill_mac()
