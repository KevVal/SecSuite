"""Onglet « VPN » (sous-fonctionnalité Réseau isolée) : réseau actuel (domestique / public), VPN
automatique sur réseau public, profils WireGuard / OpenVPN, connexion / déconnexion.

Le contrôleur VPN (`VpnController`) reste porté par NetworkPage (`net.vpn`) : le kill switch et le
kill switch automatique lisent son état, et `app.py` déclenche le VPN automatique via `net`. Cet
onglet opère donc sur `self.net.vpn` et expose `_selected_profile()` / `auto_vpn_connect()` repris
par NetworkPage en façade."""

from __future__ import annotations

import tkinter as tk
from pathlib import Path
from tkinter import filedialog, ttk

from ....network import netprofile
from ....network import vpn as V
from ....system import is_admin
from ....i18n import tr
from ... import theme as T
from ...widgets import (Card, alert, confirm, label, make_tree, run_in_background, set_toggle,
                        status_pill)
from ...elevate import admin_call, describe_error, is_cancel
from ...risk import risk_confirm


class VpnTab(tk.Frame):
    def __init__(self, master, net):
        super().__init__(master, bg=T.BG)
        self.net = net            # NetworkPage : état partagé (net.vpn, net.guard) + net.app
        self.app = net.app
        self._vpn_busy = False
        # Réseau actuel (domestique / public) et VPN automatique
        netcard = Card(self, padding=16)
        netcard.pack(fill="x", pady=(0, 12))
        row = tk.Frame(netcard.body, bg=T.SURFACE)
        row.pack(fill="x")
        label(row, tr("Réseau actuel"), 11, "bold").pack(side="left")
        self.net_pill = tk.Frame(row, bg=T.SURFACE)
        self.net_pill.pack(side="left", padx=12)
        self.trust_btn = ttk.Button(row, text=tr("C'est mon réseau (confiance)"), style="Ghost.TButton",
                                    command=self.toggle_trust)
        self.trust_btn.pack(side="right")
        self.net_info = label(netcard.body, tr("Détection du réseau…"), 9, fg=T.MUTED, anchor="w", justify="left",
                              wraplength=900)
        self.net_info.pack(fill="x", pady=(6, 0))
        arow = tk.Frame(netcard.body, bg=T.SURFACE)
        arow.pack(fill="x", pady=(8, 0))
        self.auto_vpn = tk.BooleanVar(value=bool(self.app.state.prefs.get("auto_vpn")))
        ttk.Checkbutton(arow, text=tr("VPN automatique sur les réseaux publics"), variable=self.auto_vpn,
                        command=self.toggle_auto_vpn).pack(side="left")
        self.auto_vpn_lbl = label(arow, "", 9, fg=T.MUTED)
        self.auto_vpn_lbl.pack(side="left", padx=10)
        card = Card(self, padding=0)
        card.pack(fill="both", expand=True)
        head = tk.Frame(card.body, bg=T.SURFACE)
        head.pack(fill="x", padx=18, pady=(16, 6))
        label(head, tr("Profils VPN"), 12, "bold").pack(side="left")
        self.vpn_pill = tk.Frame(head, bg=T.SURFACE)
        self.vpn_pill.pack(side="left", padx=12)
        self.vpn_btn = ttk.Button(head, text=tr("Connecter"), style="Start.TButton", command=self.toggle_vpn)
        self.vpn_btn.pack(side="right")
        ttk.Button(head, text=tr("Importer .conf / .ovpn…"), style="Ghost.TButton", command=self.vpn_import).pack(side="right", padx=8)
        self.vpn_info = label(card.body, "", 9, fg=T.MUTED, anchor="w", justify="left", wraplength=900)
        self.vpn_info.pack(fill="x", padx=18, pady=(4, 10))
        self.vpn_tree = make_tree(card.body, [("type", tr("TYPE"), 110, False), ("server", tr("SERVEUR"), 300, True),
                                              ("tunnel", tr("TOUT LE TRAFIC"), 140, False)], tree_title=tr("PROFIL"), selectmode="browse")

    def _pill(self, holder, text, state):
        for w in holder.winfo_children():
            w.destroy()
        status_pill(holder, text, state).pack()

    def _fill_vpn(self):
        self.vpn_tree.delete(*self.vpn_tree.get_children())
        for p in V.list_profiles():
            self.vpn_tree.insert("", "end", iid=str(p.path), text=f"  {p.name}",
                                 values=(tr("WireGuard") if p.kind == "wireguard" else tr("OpenVPN"), p.endpoint or "?",
                                         tr("Oui") if p.full_tunnel else tr("Non (split tunnel)")))
        wg, ov = V.find_wireguard(), V.find_openvpn()
        wg_state = tr("installé") if wg else tr("non installé") + " (wireguard.com/install)"
        ov_state = tr("installé") if ov else tr("non installé")
        self.vpn_info.configure(text=tr("Client WireGuard : {wg}", wg=wg_state) + "  ·  " + tr("OpenVPN : {ov}", ov=ov_state)
                                + "  ·  " + tr("Importez le fichier de configuration fourni par votre fournisseur VPN. "
                                               "Connexion : droits administrateur requis."))

    def vpn_import(self):
        f = filedialog.askopenfilename(parent=self, title=tr("Profil VPN"), filetypes=[(tr("WireGuard / OpenVPN"), "*.conf *.ovpn")])
        if f:
            try:
                V.import_profile(Path(f))
            except (ValueError, OSError) as exc:
                return alert(self, tr("Import"), str(exc), "danger")
            self._fill_vpn()

    def _selected_profile(self):
        sel = self.vpn_tree.selection()
        return V.load_profile(Path(sel[0])) if sel else None

    # ------------------------------------------------------------------ réseau actuel / VPN automatique
    def toggle_trust(self):
        net = getattr(self.app, "netinfo", None)
        if not net or not net.key:
            return
        trusted = set(self.app.state.prefs.get("trusted_networks", []))
        on = net.key not in trusted
        if not risk_confirm(self, self.app, "trust", "on" if on else "off"):
            return
        (trusted.add if on else trusted.discard)(net.key)
        self.app.state.set_pref("trusted_networks", sorted(trusted))
        self.app.refresh_network()

    def toggle_auto_vpn(self):
        on = self.auto_vpn.get()
        if on:
            p = self._selected_profile() or self.net.vpn.active
            if not p or p.kind != "wireguard":
                self.auto_vpn.set(False)
                return alert(self, tr("VPN automatique"), tr("Sélectionnez d'abord un profil WireGuard dans la liste : "
                                                              "c'est lui qui sera connecté sur les réseaux publics."), "warn")
        if not risk_confirm(self, self.app, "auto_vpn", "on" if on else "off"):
            self.auto_vpn.set(not on)
            return
        self.app.state.set_pref("auto_vpn", on)
        if on:
            self.app.state.set_pref("auto_vpn_profile", str(p.path))
            self.app.refresh_network()  # sur un réseau public, la connexion part tout de suite

    def auto_vpn_connect(self, info) -> None:
        """Appelé par l'application (via NetworkPage) quand un réseau public est détecté (option « VPN automatique »)."""
        path = Path(self.app.state.prefs.get("auto_vpn_profile", ""))
        if not path.is_file():
            return
        p = V.load_profile(path)
        self.app.notify(tr("Réseau public ({net}) : connexion automatique du VPN {name}", net=info.name, name=p.name),
                        "info", page="network", system=True)
        self._vpn_busy = True

        def done(res):
            if not isinstance(res, Exception):
                self.net.vpn.active = p
            self._vpn_done(res)
        admin_call(self, "wireguard-up", {"path": str(p.path)}, lambda: self.net.vpn.connect(p), done)

    def _refresh_net(self):
        net = getattr(self.app, "netinfo", None)
        for w in self.net_pill.winfo_children():
            w.destroy()
        if net is None:
            return
        state = {"public": "warn", "private": "ok", "domain": "info", "offline": "off"}[net.kind]
        status_pill(self.net_pill, tr(netprofile.KIND_LABELS[net.kind]) + (f" · {net.name}" if net.name else ""),
                    state).pack()
        self.net_info.configure(text=" ".join(net.reasons) or "—")
        trusted = net.key in set(self.app.state.prefs.get("trusted_networks", []))
        self.trust_btn.configure(text=tr("Retirer de la confiance") if trusted else tr("C'est mon réseau (confiance)"),
                                 state="normal" if net.key else "disabled")
        prof = self.app.state.prefs.get("auto_vpn_profile")
        self.auto_vpn_lbl.configure(text=tr("Profil : {name}", name=Path(prof).stem) if prof and self.auto_vpn.get() else "")

    def toggle_vpn(self):
        if self._vpn_busy:
            return
        if self.net.vpn.active and self.net.vpn.is_up():
            if risk_confirm(self, self.app, "vpn", "off"):
                self.vpn_disconnect()
        elif self._selected_profile() and risk_confirm(self, self.app, "vpn", "on"):
            self.vpn_connect()
        elif not self._selected_profile():
            alert(self, tr("VPN"), tr("Sélectionnez un profil dans la liste."), "warn")

    def _vpn_done(self, res):
        self._vpn_busy = False
        if is_cancel(res):
            self.app.toast(tr("Élévation annulée"), "warn")
        elif isinstance(res, Exception):
            msg, state = describe_error(res)
            alert(self, tr("VPN"), msg, state)
        self.net.refresh()

    def vpn_connect(self):
        p = self._selected_profile()
        if not p:
            return alert(self, tr("VPN"), tr("Sélectionnez un profil dans la liste."), "warn")
        self._vpn_busy = True
        set_toggle(self.vpn_btn, False, "", "", busy=tr("Connexion…"))
        if p.kind == "wireguard":
            def local():
                self.net.vpn.connect(p)

            def done(res):
                if not isinstance(res, Exception):
                    self.net.vpn.active = p  # connecté par la tâche administrateur : on suit son état
                self._vpn_done(res)
            admin_call(self, "wireguard-up", {"path": str(p.path)}, local, done)
        elif not is_admin():
            self._vpn_busy = False
            alert(self, tr("VPN"), tr("OpenVPN doit rester attaché à l'application : relancez-la en administrateur "
                                      "(menu latéral)."), "warn")
            self.net.refresh()
        else:
            run_in_background(self, lambda: self.net.vpn.connect(p), self._vpn_done)

    def vpn_disconnect(self):
        p = self.net.vpn.active
        if self.net.guard:
            self.net.guard.expected_disconnect()  # déconnexion volontaire : le kill switch automatique ne coupe pas
        self._vpn_busy = True
        set_toggle(self.vpn_btn, True, "", "", busy=tr("Déconnexion…"))
        if p and p.kind == "wireguard":
            def done(res):
                if not isinstance(res, Exception):
                    self.net.vpn.active = None
                self._vpn_done(res)
            admin_call(self, "wireguard-down", {"path": str(p.path)}, self.net.vpn.disconnect, done)
        else:
            run_in_background(self, self.net.vpn.disconnect, self._vpn_done)

    def refresh(self):
        self._refresh_net()
        up = self.net.vpn.active and self.net.vpn.is_up()
        self._pill(self.vpn_pill, tr('Connecté · {name}', name=self.net.vpn.active.name) if up else tr("Déconnecté"),
                   "ok" if up else "off")
        if not self._vpn_busy:
            set_toggle(self.vpn_btn, bool(up), tr("Connecter"), tr("Déconnecter"))

    def on_show(self, **_):
        self._fill_vpn()
