"""Page « Proxy » (sous-fonctionnalité Réseau isolée) : proxy SOCKS5 local multi-saut (chaîne de proxys
amont, option « terminer par Tor »), test de la connexion de sortie.

Les contrôleurs partagés (proxy, Tor) vivent sur NetworkPage (`net.proxy`, `net.tor`) ; cette page les
pilote. La chaîne peut se terminer par Tor (`net.tor`), géré depuis la page « Tor »."""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk

from ....network.socks5 import LocalSocksProxy, Upstream
from ....network.tor import check_tor_exit
from ....pcinfo.inventory import fmt_bytes
from ....i18n import tr
from ... import theme as T
from ...widgets import Card, Dialog, alert, label, make_tree, run_in_background, set_toggle, status_pill
from ...risk import risk_confirm


class ProxyTab(tk.Frame):
    def __init__(self, master, net):
        super().__init__(master, bg=T.BG)
        self.net = net            # NetworkPage : état partagé (net.proxy, net.tor) + net.app
        self.app = net.app
        self.chain: list[Upstream] = []
        px = Card(self, padding=0)
        px.pack(fill="both", expand=True)
        head = tk.Frame(px.body, bg=T.SURFACE)
        head.pack(fill="x", padx=18, pady=(16, 6))
        label(head, tr("Proxy SOCKS5 local (multi-saut)"), 12, "bold").pack(side="left")
        self.px_pill = tk.Frame(head, bg=T.SURFACE)
        self.px_pill.pack(side="left", padx=12)
        self.px_btn = ttk.Button(head, text=tr("Démarrer"), style="Start.TButton", command=self.toggle_proxy)
        self.px_btn.pack(side="right")
        ttk.Button(head, text=tr("Tester la sortie"), style="Ghost.TButton", command=self.test_exit).pack(side="right", padx=8)
        opts = tk.Frame(px.body, bg=T.SURFACE)
        opts.pack(fill="x", padx=18)
        label(opts, tr("Port local"), 9, "bold", T.MUTED).pack(side="left")
        self.port = ttk.Entry(opts, width=7)
        self.port.insert(0, "1080")
        self.port.pack(side="left", padx=(6, 18))
        self.via_tor = tk.BooleanVar(value=True)
        ttk.Checkbutton(opts, text=tr("Terminer la chaîne par Tor"), variable=self.via_tor, command=lambda: self._fill_hops()).pack(side="left")
        ttk.Button(opts, text=tr("Retirer"), style="Danger.TButton", command=self.remove_hop).pack(side="right")
        ttk.Button(opts, text=tr("+ Proxy amont"), style="Ghost.TButton", command=self.add_hop).pack(side="right", padx=8)
        self.px_info = label(px.body, "", 9, fg=T.MUTED, anchor="w", justify="left", wraplength=900)
        self.px_info.pack(fill="x", padx=18, pady=(10, 8))
        self.hops = make_tree(px.body, [("order", tr("SAUT"), 70, False), ("addr", tr("PROXY AMONT (SOCKS5)"), 400, True),
                                        ("auth", tr("AUTHENTIFICATION"), 160, False)], height=4)

    def _pill(self, holder, text, state):
        for w in holder.winfo_children():
            w.destroy()
        status_pill(holder, text, state).pack()

    def _build_chain(self) -> list[Upstream]:
        chain = list(self.chain)
        if self.via_tor.get():
            chain.append(self.net.tor.upstream())
        return chain

    def toggle_proxy(self):
        running = self.net.proxy and self.net.proxy.running
        if not risk_confirm(self, self.app, "proxy", "off" if running else "on"):
            return
        if running:
            self.net.proxy.stop()
            self.net.proxy = None
        else:
            try:
                port = int(self.port.get())
            except ValueError:
                return alert(self, tr("Proxy"), tr("Port invalide."), "warn")
            if self.via_tor.get() and not self.net.tor.running:
                return alert(self, tr("Proxy"), tr("Démarrez Tor d'abord, ou décochez « Terminer la chaîne par Tor »."), "warn")
            self.net.proxy = LocalSocksProxy(port, self._build_chain())
            try:
                self.net.proxy.start()
            except OSError as exc:
                self.net.proxy = None
                return alert(self, tr("Proxy"), tr("Impossible d'écouter sur le port {port} : {exc}", port=port, exc=exc), "danger")
        self.net.refresh()

    def add_hop(self):
        d = Dialog(self, tr("Ajouter un proxy amont"))
        host = d.field(tr("Adresse (hôte ou IP)"))
        port = d.field(tr("Port"), "1080")
        user = d.field(tr("Utilisateur (optionnel)"))
        pwd = d.field(tr("Mot de passe (optionnel)"), show="•")

        def ok():
            try:
                d.result = Upstream(host.get().strip(), int(port.get()), user.get().strip(), pwd.get())
            except ValueError:
                return
            d.destroy()
        ttk.Button(d.buttons, text=tr("Ajouter"), style="Accent.TButton", command=ok).pack(side="right")
        ttk.Button(d.buttons, text=tr("Annuler"), style="Ghost.TButton", command=d.destroy).pack(side="right", padx=8)
        up = d.show_modal()
        if up and up.host:
            self.chain.append(up)
            self._fill_hops()

    def remove_hop(self):
        for iid in sorted(self.hops.selection(), key=int, reverse=True):
            if int(iid) < len(self.chain):
                del self.chain[int(iid)]
        self._fill_hops()

    def _fill_hops(self):
        self.hops.delete(*self.hops.get_children())
        for i, up in enumerate(self.chain):
            self.hops.insert("", "end", iid=str(i), values=(f"#{i + 1}", str(up), tr("Oui") if up.username else "—"))
        if self.via_tor.get():
            self.hops.insert("", "end", iid="tor", values=(f"#{len(self.chain) + 1}", f"Tor (127.0.0.1:{self.net.tor.socks_port})", "—"), tags=("info",))

    def test_exit(self):
        proxy = self.net.proxy
        chain = ([Upstream("127.0.0.1", proxy.port)] if proxy and proxy.running
                 else [self.net.tor.upstream()] if self.net.tor.running else [])
        self.app.toast(tr("Test de la connexion de sortie…"), "info")

        def done(res):
            if isinstance(res, Exception):
                alert(self, tr("Test de sortie"), tr('Échec : {res}', res=res), "danger")
            else:
                tor_ok = res.get("IsTor")
                alert(self, tr("Test de sortie"), tr('IP de sortie : {v}\n', v=res.get("IP"))
                      + (tr("Le trafic passe bien par le réseau Tor.") if tor_ok else tr("Le trafic ne passe PAS par Tor.")),
                      "ok" if tor_ok else "warn")
        run_in_background(self, lambda: check_tor_exit(chain), done)

    def refresh(self):
        proxy = self.net.proxy
        if proxy and proxy.running:
            st = proxy.stats
            self._pill(self.px_pill, tr("Actif"), "ok")
            set_toggle(self.px_btn, True, tr("Démarrer"), tr("Arrêter"))
            self.px_info.configure(text=tr('Configurez vos applications en SOCKS5 sur 127.0.0.1:{port}  ·  {v} connexion(s), {v2} active(s)  ·  ↑ {v3}  ↓ {v4}', port=proxy.port, v=st['connections'], v2=st['active'], v3=fmt_bytes(st['bytes_up'][0]), v4=fmt_bytes(st['bytes_down'][0]))
                                        + (tr('  ·  dernière erreur : {last_error}', last_error=proxy.last_error) if proxy.last_error else ""))
        else:
            self._pill(self.px_pill, tr("Arrêté"), "off")
            set_toggle(self.px_btn, False, tr("Démarrer"), tr("Arrêter"))
            self.px_info.configure(text=tr("Les noms de domaine sont résolus par le dernier saut (pas de fuite DNS). "
                                        "Écoute uniquement sur 127.0.0.1."))

    def on_show(self, **_):
        self._fill_hops()
