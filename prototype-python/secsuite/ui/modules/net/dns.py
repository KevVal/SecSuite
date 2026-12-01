"""Page « DNS » (sous-fonctionnalité Réseau isolée) : blocage DNS (sinkhole anti-traceurs / malwares).

Un petit résolveur DNS local (127.0.0.1) répond « domaine inexistant » pour les domaines malveillants
et les traceurs. L'activation (bascule du DNS des cartes) est une tâche élevée ; le résolveur lui-même
tourne sans droits. Indépendant du kill switch et du pare-feu."""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk

from ....system import is_admin
from ....i18n import tr
from ... import theme as T
from ...widgets import Card, alert, label, make_tree, run_in_background, set_toggle, status_pill
from ...elevate import admin_call, describe_error, is_cancel
from ...risk import risk_confirm


class DnsTab(tk.Frame):
    def __init__(self, master, net):
        super().__init__(master, bg=T.BG)
        self.net = net            # NetworkPage : net.app + bases de sites partagées (app.shared_lists)
        self.app = net.app
        self.sink = None          # type: ignore[assignment]
        self.sink_lists = None
        self._build_sinkhole()
        self.after(2500, self._sink_autostart)

    def _pill(self, holder, text, state):
        for w in holder.winfo_children():
            w.destroy()
        status_pill(holder, text, state).pack()

    def _build_sinkhole(self):
        card = Card(self, padding=18)
        card.pack(fill="both", expand=True)
        head = tk.Frame(card.body, bg=T.SURFACE)
        head.pack(fill="x")
        label(head, tr("Blocage DNS (anti-traceurs et malwares)"), 12, "bold").pack(side="left")
        self.sink_pill = tk.Frame(head, bg=T.SURFACE)
        self.sink_pill.pack(side="left", padx=12)
        self.sink_btn = ttk.Button(head, text=tr("Activer"), style="Start.TButton", command=self.toggle_sink)
        self.sink_btn.pack(side="right")
        label(card.body, tr("Un petit résolveur DNS local (127.0.0.1) répond « domaine inexistant » pour les domaines "
                            "malveillants et les traceurs, et transmet le reste à votre DNS habituel. Agit sur tout le "
                            "système ; la configuration DNS des cartes est sauvegardée et restaurée."), 9, fg=T.MUTED,
              wraplength=900, justify="left", anchor="w").pack(fill="x", pady=(8, 8))
        cats = tk.Frame(card.body, bg=T.SURFACE)
        cats.pack(fill="x")
        prefs = self.app.state.prefs
        enabled = set(prefs.get("dns_sink_categories", ["malware", "phishing", "scam", "tracker"]))
        self.sink_cats = {}
        for key, lbl in (("malware", tr("Logiciels malveillants")), ("phishing", tr("Hameçonnage")),
                         ("scam", tr("Arnaques")), ("tracker", tr("Traceurs publicitaires"))):
            var = tk.BooleanVar(value=key in enabled)
            self.sink_cats[key] = var
            ttk.Checkbutton(cats, text=lbl, variable=var, command=self._sink_cats_changed).pack(side="left", padx=(0, 16))
        self.sink_info = label(card.body, "", 9, fg=T.MUTED, anchor="w", justify="left", wraplength=900)
        self.sink_info.pack(fill="x", pady=(8, 0))
        self.sink_recent = make_tree(card.body, [("time", tr("HEURE"), 80, False), ("host", tr("DOMAINE BLOQUÉ"), 500, True),
                                                 ("cat", tr("CATÉGORIE"), 150, False)], height=8)

    def _sink_enabled_cats(self) -> set:
        return {k for k, v in self.sink_cats.items() if v.get()}

    def _sink_cats_changed(self):
        self.app.state.set_pref("dns_sink_categories", sorted(self._sink_enabled_cats()))
        if self.sink and self.sink.running:
            self.sink.blocklist.enabled = self._sink_enabled_cats()

    def _make_blocklist(self):
        from ....network.dnssink import SinkBlocklist
        prefs = self.app.state.prefs
        return SinkBlocklist(category_of=lambda h: self.sink_lists.sinkhole_category(h) if self.sink_lists else None,
                             enabled=self._sink_enabled_cats(),
                             allow=set(prefs.get("dns_sink_allow", [])), deny=set(prefs.get("dns_sink_deny", [])))

    def _start_sink(self, upstream):
        from ....network.dnssink import DnsSink
        self.sink = DnsSink(self._make_blocklist(), upstream=upstream)
        self.sink.start()
        # bases de sites en arrière-plan : tant qu'elles ne sont pas prêtes, le résolveur transmet tout

        def loaded(res):
            if not isinstance(res, Exception):
                self.sink_lists = res
        run_in_background(self, self.app.shared_lists, loaded)

    def _sink_autostart(self):
        """Au lancement : si le DNS système pointe encore vers le sinkhole (témoin présent), relancer le résolveur
        local (sans droits admin) pour que la résolution DNS fonctionne de nouveau immédiatement."""
        from ....network.dnssink import DnsConfigurator
        marker = DnsConfigurator().active()
        if marker and not (self.sink and self.sink.running):
            self._start_sink(marker.get("upstream", []))
            self.app.notify(tr("Blocage DNS réactivé après le redémarrage de l'application."), "info", page="network")

    def toggle_sink(self):
        from ....network.dnssink import DnsConfigurator
        if self.sink and self.sink.running:
            if not risk_confirm(self, self.app, "dns_sink", "off"):
                return

            def done(res):
                if not isinstance(res, Exception) and not is_cancel(res):
                    if self.sink:
                        self.sink.stop()
                        self.sink = None
                    self.app.state.set_pref("dns_sink", False)
                    self.app.toast(tr("Blocage DNS désactivé"))
                elif isinstance(res, Exception):
                    alert(self, tr("Blocage DNS"), describe_error(res)[0], "danger")
                self.net.refresh()
            admin_call(self, "dns-sink", {"action": "off"}, DnsConfigurator().disable, done)
            return
        if not self._sink_enabled_cats():
            return alert(self, tr("Blocage DNS"), tr("Choisissez au moins une catégorie à bloquer."), "warn")
        if not risk_confirm(self, self.app, "dns_sink", "on"):
            return

        def done(res):
            if is_cancel(res):
                self.app.toast(tr("Élévation annulée"), "warn")
            elif isinstance(res, Exception):
                alert(self, tr("Blocage DNS"), describe_error(res)[0], "danger")
            else:
                self._start_sink(res or [])             # res = résolveurs amont capturés par la tâche élevée
                self.app.state.set_pref("dns_sink", True)
                self.app.toast(tr("Blocage DNS activé"), "info")
            self.net.refresh()
        admin_call(self, "dns-sink", {"action": "on"}, DnsConfigurator().enable, done)

    def refresh(self):
        active = bool(self.sink and self.sink.running)
        self._pill(self.sink_pill, tr("Actif") if active else tr("Inactif"), "ok" if active else "off")
        set_toggle(self.sink_btn, active, tr("Activer"), tr("Désactiver"))
        if not active:
            self.sink_info.configure(text="")
            self.sink_recent.delete(*self.sink_recent.get_children())
            return
        s = self.sink.stats.snapshot()
        loading = "" if self.sink_lists else tr("  ·  chargement des listes…")
        cats = ", ".join(f"{k}: {v}" for k, v in s["by_category"].items()) or tr("aucun pour l'instant")
        self.sink_info.configure(text=tr("{q} requêtes  ·  {b} bloquées ({cats})  ·  {f} transmises", q=s["queries"],
                                         b=s["blocked"], cats=cats, f=s["forwarded"]) + loading
                                 + (tr("  ·  amont injoignable : {e}", e=self.sink.last_error) if self.sink.last_error and s["errors"] else ""))
        self.sink_recent.delete(*self.sink_recent.get_children())
        import time as _t
        for i, (ts, host, qtype, action, cat) in enumerate(self.sink.recent(40)):
            if action == "blocked":
                self.sink_recent.insert("", "end", iid=str(i), tags=("danger",),
                                        values=(_t.strftime("%H:%M:%S", _t.localtime(ts)), host, cat))

    def on_show(self, **_):
        pass
