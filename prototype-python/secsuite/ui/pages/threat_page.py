"""Page « Menaces actives » : attaques réseau en temps réel (DDoS, scans, force brute, usurpation ARP) et riposte.

La surveillance tourne en arrière-plan même quand la page n'est pas affichée (préférence « threat_monitor »,
activée par défaut) ; une attaque déclenche une notification et colore l'entrée du menu en rouge.
Logique : secsuite.network.threat (sans Tk). Activer / désactiver passe par l'invite « risque » (ui/risk.py).
"""

from __future__ import annotations

import time
import tkinter as tk
from tkinter import ttk

from ...i18n import tr
from ...network import netprofile
from ...network.threat import ThreatMonitor, ThreatResponder
from ...pcinfo.inventory import fmt_bytes
from ...system import is_admin
from ...system.elevated import ElevationCancelled
from .. import theme as T
from ..elevate import admin_call
from ..risk import risk_confirm
from ..widgets import Card, Sparkline, alert, label, make_tree, page_header, set_toggle, status_pill

SEV = {"critical": ("Critique", "danger"), "high": ("Élevé", "danger"), "medium": ("Moyen", "warn")}


class ThreatPage(tk.Frame):
    def __init__(self, master, app):
        super().__init__(master, bg=T.BG)
        self.app = app
        self.responder = ThreatResponder()
        self.monitor = ThreatMonitor(self.responder, auto=bool(app.state.prefs.get("threat_auto", False)),
                                     can_respond=is_admin)
        self._threat_rows: dict[str, object] = {}
        page_header(self, tr("Menaces actives"),
                    tr("Attaques réseau en temps réel : DDoS, scans de ports, force brute, usurpation ARP — détection et riposte.")
                    ).pack(fill="x", pady=(0, 12))
        hero = Card(self, padding=18)
        hero.pack(fill="x")
        self.icon = tk.Label(hero.body, text=T.icon("warning"), font=T.icon_font(40), bg=T.SURFACE, fg=T.MUTED)
        self.icon.pack(side="left", padx=(0, 18))
        txt = tk.Frame(hero.body, bg=T.SURFACE)
        txt.pack(side="left", fill="both", expand=True)
        self.title = label(txt, "", 16, "bold", anchor="w")
        self.title.pack(fill="x")
        self.subtitle = label(txt, "", 9, fg=T.MUTED, anchor="w", justify="left", wraplength=640)
        self.subtitle.pack(fill="x", pady=(2, 6))
        netrow = tk.Frame(txt, bg=T.SURFACE)
        netrow.pack(fill="x")
        self.net_pill = tk.Frame(netrow, bg=T.SURFACE)
        self.net_pill.pack(side="left")
        self.trust_btn = ttk.Button(netrow, text=tr("C'est mon réseau (confiance)"), style="Ghost.TButton",
                                    command=self.toggle_trust)
        self.trust_btn.pack(side="left", padx=8)
        right = tk.Frame(hero.body, bg=T.SURFACE)
        right.pack(side="right", anchor="n")
        self.toggle_btn = ttk.Button(right, text=tr("Activer la surveillance"), style="Start.TButton", command=self.toggle)
        self.toggle_btn.pack(fill="x")
        self.auto_var = tk.BooleanVar(value=self.monitor.auto)
        ttk.Checkbutton(right, text=tr("Riposte automatique"), variable=self.auto_var,
                        command=self.toggle_auto).pack(anchor="w", pady=(8, 0))
        ttk.Button(right, text=tr("Tester la détection"), style="Ghost.TButton",
                   command=self.simulate).pack(fill="x", pady=(8, 0))

        stats = tk.Frame(self, bg=T.BG)
        stats.pack(fill="x", pady=(10, 10))
        self.spark = {}
        for key, title, color in (("pps", tr("Paquets entrants / s"), T.ACCENT), ("bps", tr("Débit entrant"), T.OK)):
            c = Card(stats, padding=12)
            c.pack(side="left", fill="both", expand=True, padx=(0, 8))
            head = tk.Frame(c.body, bg=T.SURFACE)
            head.pack(fill="x")
            label(head, title, 9, fg=T.MUTED).pack(side="left")
            val = label(head, "—", 10, "bold", fg=color)
            val.pack(side="right")
            sp = Sparkline(c.body, color=color, height=46, maximum=None)
            sp.pack(fill="x", pady=(4, 0))
            self.spark[key] = (sp, val)
        sh = Card(stats, padding=12)
        sh.pack(side="left", fill="both")
        label(sh.body, tr("Mode bouclier"), 9, fg=T.MUTED).pack(anchor="w")
        self.shield_btn = ttk.Button(sh.body, text=tr("Activer"), style="Start.TButton", command=self.toggle_shield)
        self.shield_btn.pack(fill="x", pady=(6, 0))

        pw = ttk.PanedWindow(self, orient="vertical")
        pw.pack(fill="both", expand=True)
        top = Card(pw, padding=0)
        self.tree = make_tree(top.body, [("sev", tr("GRAVITÉ"), 90, False), ("kind", tr("ATTAQUE"), 260, False),
                                         ("src", tr("SOURCES"), 230, False), ("ports", tr("PORTS VISÉS"), 120, False),
                                         ("peak", tr("PIC"), 110, False), ("since", tr("DÉBUT"), 90, False),
                                         ("state", tr("ÉTAT"), 100, True)], height=5)
        self.tree.bind("<<TreeviewSelect>>", lambda e: self._show_detail())
        pw.add(top, weight=2)
        mid = Card(pw, padding=14)
        self.detail = label(mid.body, tr("Sélectionnez une attaque pour voir l'explication et les ripostes possibles."),
                            9, fg=T.MUTED, anchor="w", justify="left", wraplength=1050)
        self.detail.pack(fill="x")
        self.actions = tk.Frame(mid.body, bg=T.SURFACE)
        self.actions.pack(fill="x", pady=(8, 0))
        pw.add(mid, weight=1)
        bottom = tk.Frame(pw, bg=T.BG)
        blk = Card(bottom, padding=0)
        blk.pack(side="left", fill="both", expand=True, padx=(0, 8))
        bhead = tk.Frame(blk.body, bg=T.SURFACE)
        bhead.pack(fill="x", padx=10, pady=6)
        label(bhead, tr("Blocages en place"), 10, "bold").pack(side="left")
        ttk.Button(bhead, text=tr("Débloquer"), style="Ghost.TButton", command=self.unblock).pack(side="right")
        self.blocks = make_tree(blk.body, [("ips", tr("ADRESSES / PORT"), 260, True), ("reason", tr("RAISON"), 110, False),
                                           ("exp", tr("EXPIRE"), 90, False)], height=4)
        logc = Card(bottom, padding=0)
        logc.pack(side="left", fill="both", expand=True)
        self.log = tk.Text(logc.body, height=6, bg=T.SURFACE, fg=T.MUTED, relief="flat", font=("Consolas", 9),
                           wrap="word", padx=10, pady=6)
        self.log.tag_configure("alert", foreground=T.DANGER)
        self.log.pack(fill="both", expand=True)
        self.log.configure(state="disabled")
        pw.add(bottom, weight=1)
        self._log_len = -1
        self.after(1500, self._autostart)
        self.after(1000, self._poll)

    # ------------------------------------------------------------------ surveillance
    def _autostart(self):
        if self.app.state.prefs.get("threat_monitor", True):
            self._start()

    def _start(self) -> bool:
        try:
            self.monitor.start()
            return True
        except OSError as exc:
            self.subtitle.configure(text=tr("Surveillance impossible : {e}", e=exc) + "  " +
                                    tr("Installez Npcap (Accueil → Pré-requis) ou lancez l'application en administrateur."),
                                    fg=T.WARN)
            return False

    def toggle(self):
        if self.monitor.running:
            if not risk_confirm(self, self.app, "threat", "off"):
                return
            self.monitor.stop()
            self.app.state.set_pref("threat_monitor", False)
        else:
            if not risk_confirm(self, self.app, "threat", "on"):
                return
            if self._start():
                self.app.state.set_pref("threat_monitor", True)
        self._refresh()

    def toggle_auto(self):
        on = self.auto_var.get()
        if not risk_confirm(self, self.app, "threat_auto", "on" if on else "off"):
            self.auto_var.set(not on)
            return
        self.monitor.auto = on
        self.app.state.set_pref("threat_auto", on)
        if on and not is_admin():
            alert(self, tr("Riposte automatique"),
                  tr("La riposte automatique modifie le pare-feu sans vous demander : elle ne fonctionne que si l'application "
                     "tourne en administrateur (Paramètres → « Toujours lancer en administrateur »). En attendant, les attaques "
                     "sont signalées et vous pouvez riposter d'un clic (invite UAC)."), "warn")

    def simulate(self):
        if not self.monitor.running:
            return alert(self, tr("Tester la détection"), tr("Activez d'abord la surveillance."), "warn")
        self.monitor.simulate("syn_flood")
        self.app.toast(tr("Simulation injectée : l'alerte apparaît dans quelques secondes"), "info")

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

    # ------------------------------------------------------------------ ripostes (pare-feu)
    def _respond(self, title: str, params: dict, local, ok_text: str):
        def done(res):
            if isinstance(res, ElevationCancelled):
                return self.app.toast(tr("Élévation annulée"), "warn")
            if isinstance(res, Exception):
                return alert(self, title, str(res), "danger")
            self.app.toast(ok_text)
            self._refresh(force_blocks=True)
        admin_call(self, "threat", params, local, done)

    def block_sources(self, t, minutes=30):
        import ipaddress
        ips = []
        for ip, _ in t.sources.most_common(200):
            try:
                ips.append(str(ipaddress.ip_address(ip)))
            except ValueError:  # adresse MAC (ARP) : rien à bloquer au pare-feu
                pass
        if not ips:
            return
        self._respond(tr("Bloquer les sources"), {"action": "block", "ips": ips, "minutes": minutes, "reason": t.kind},
                      lambda: self.responder.block_ips(ips, minutes, t.kind),
                      tr("{n} adresse(s) bloquée(s)", n=len(ips)))

    def block_port(self, port: int):
        self._respond(tr("Bloquer le port"), {"action": "port", "port": port, "proto": "TCP"},
                      lambda: self.responder.block_port(port), tr("Port {p} bloqué en entrée", p=port))

    def toggle_shield(self):
        on = not self.responder.shield_active()
        if not risk_confirm(self, self.app, "shield", "on" if on else "off"):
            return
        self._respond(tr("Mode bouclier"), {"action": "shield", "on": on},
                      lambda: self.responder.shield(on),
                      tr("Mode bouclier activé") if on else tr("Mode bouclier désactivé"))

    def pin_gateway(self, t):
        iface = getattr(getattr(self.app, "netinfo", None), "interface", "") or "Wi-Fi"
        self._respond(tr("Fixer la passerelle"), {"action": "pin", "interface": iface, "ip": t.gateway, "mac": t.good_mac},
                      lambda: self.responder.pin_gateway(iface, t.gateway, t.good_mac),
                      tr("Passerelle {ip} fixée sur {mac}", ip=t.gateway, mac=t.good_mac))

    def unblock(self):
        for name in self.blocks.selection():
            self._respond(tr("Débloquer"), {"action": "unblock", "name": name},
                          lambda n=name: self.responder.unblock(n), tr("Blocage retiré"))

    # ------------------------------------------------------------------ affichage
    def _poll(self):
        try:
            while True:
                kind, t = self.monitor.events.get_nowait()
                if kind == "new":
                    if t.kind == "arp_spoof" and not getattr(t, "simulated", False):
                        net = getattr(self.app, "pages", {}).get("network")
                        if net is not None:
                            net.guard_trip(t.title)   # kill switch automatique (si l'option est cochée)
                    self.app.notify(tr("Attaque détectée : {t}", t=t.title), "danger", page="threat", system=True)
        except Exception:
            pass
        self._refresh()
        self.after(1000, self._poll)

    def _refresh(self, force_blocks: bool = False):
        m = self.monitor
        set_toggle(self.toggle_btn, m.running, tr("Activer la surveillance"), tr("Désactiver la surveillance"))
        active = m.detector.active if m.detector else []
        nav = getattr(self.app, "nav_items", {}).get("threat")
        if active:
            worst = max(active, key=lambda t: ("medium", "high", "critical").index(t.severity))
            self.icon.configure(fg=T.DANGER)
            self.title.configure(text=tr("ATTAQUE EN COURS : {t}", t=worst.title), fg=T.DANGER)
            self.subtitle.configure(text=worst.explanation, fg=T.TEXT)
            if nav:
                nav.icon.configure(fg=T.DANGER)
        elif m.running:
            self.icon.configure(fg=T.OK)
            self.title.configure(text=tr("Aucune attaque en cours"), fg=T.TEXT)
            self.subtitle.configure(text=tr("Surveillance active : trafic entrant analysé en temps réel (moteur {e}).",
                                            e=getattr(m, "engine", "?")), fg=T.MUTED)
            if nav and not nav.selected:
                nav.icon.configure(fg=T.MUTED)
        else:
            self.icon.configure(fg=T.WARN)
            self.title.configure(text=tr("Surveillance désactivée"), fg=T.WARN)
            if not str(self.subtitle.cget("text")).startswith(tr("Surveillance impossible : {e}", e="").split("{")[0]):
                self.subtitle.configure(text=tr("Les attaques réseau ne sont ni détectées ni bloquées."), fg=T.WARN)
        self._net_pill()
        set_toggle(self.shield_btn, self.responder.shield_active(), tr("Activer"), tr("Désactiver"))
        if self.app.current != "threat" and not force_blocks:
            return
        if m.detector and m.detector.history:
            h = m.detector.history[-1]
            self.spark["pps"][0].push(h[1])
            self.spark["pps"][1].configure(text=f"{int(h[1])}")
            self.spark["bps"][0].push(h[2])
            self.spark["bps"][1].configure(text=f"{fmt_bytes(h[2] / 8)}/s")
        sel = self.tree.selection()
        self.tree.delete(*self.tree.get_children())
        self._threat_rows.clear()
        for t in sorted(m.detector.threats if m.detector else [], key=lambda t: (-t.active, -t.last))[:200]:
            sev, tag = SEV[t.severity]
            srcs = t.sources.most_common(3)
            src = ", ".join(s for s, _ in srcs) + (f" +{len(t.sources) - 3}" if len(t.sources) > 3 else "")
            ports = ", ".join(str(p) for p, _ in t.ports.most_common(4))
            peak = f"{int(t.peak_pps)} pkt/s" if t.peak_pps else "—"
            iid = str(t.id)
            self._threat_rows[iid] = t
            self.tree.insert("", "end", iid=iid, tags=(tag if t.active else "muted",),
                             values=(tr(sev), t.title, src, ports, peak, time.strftime("%H:%M:%S", time.localtime(t.first)),
                                     tr("En cours") if t.active else tr("Terminée")))
        if sel and self.tree.exists(sel[0]):
            self.tree.selection_set(sel[0])
        self.blocks.delete(*self.blocks.get_children())
        for name, b in self.responder.blocks().items():
            what = ", ".join(b.get("ips", [])[:4]) + (f" +{len(b['ips']) - 4}" if len(b.get("ips", [])) > 4 else "") \
                if b.get("ips") else f"{b.get('proto', '')} {b.get('port', '')}"
            exp = time.strftime("%H:%M", time.localtime(b["expires"])) if b.get("expires") else tr("jamais")
            self.blocks.insert("", "end", iid=name, values=(what, b.get("reason", ""), exp))
        if len(m.log) != self._log_len:
            self._log_len = len(m.log)
            self.log.configure(state="normal")
            self.log.delete("1.0", "end")
            for i, (ts, e) in enumerate(m.log[-200:]):
                self.log.insert("end", ("\n" if i else "") + time.strftime("%H:%M:%S", time.localtime(ts)) + "  " + e,
                                ("alert",) if e.startswith("⚠") else ())
            self.log.see("end")
            self.log.configure(state="disabled")

    def _net_pill(self):
        for w in self.net_pill.winfo_children():
            w.destroy()
        net = getattr(self.app, "netinfo", None)
        if not net:
            return
        state = {"public": "warn", "private": "ok", "domain": "info", "offline": "off"}[net.kind]
        text = tr(netprofile.KIND_LABELS[net.kind]) + (f" · {net.name}" if net.name else "")
        status_pill(self.net_pill, text, state).pack()
        trusted = net.key in set(self.app.state.prefs.get("trusted_networks", []))
        self.trust_btn.configure(text=tr("Retirer de la confiance") if trusted else tr("C'est mon réseau (confiance)"))
        if net.kind == "offline":
            self.trust_btn.pack_forget()

    def _show_detail(self):
        sel = self.tree.selection()
        t = self._threat_rows.get(sel[0]) if sel else None
        for w in self.actions.winfo_children():
            w.destroy()
        if not t:
            return
        lines = [t.explanation, "", tr("Que faire : {a}", a=t.advice)]
        if t.responses:
            lines += ["", tr("Riposte appliquée : {r}", r="; ".join(t.responses))]
        if t.peak_bps:
            lines.append(tr("Débit maximal observé : {b}/s", b=fmt_bytes(t.peak_bps / 8)))
        self.detail.configure(text="\n".join(lines), fg=T.TEXT)
        if t.kind == "arp_spoof":
            ttk.Button(self.actions, text=tr("Fixer la passerelle (ARP statique)"), style="Stop.TButton",
                       command=lambda: self.pin_gateway(t)).pack(side="left")
            ttk.Button(self.actions, text=tr("Connecter le VPN"), style="Accent.TButton",
                       command=lambda: self.app.navigate("network")).pack(side="left", padx=8)
            return
        ttk.Button(self.actions, text=tr("Bloquer les sources (30 min)"), style="Stop.TButton",
                   command=lambda: self.block_sources(t, 30)).pack(side="left")
        ttk.Button(self.actions, text=tr("Bloquer définitivement"), style="Ghost.TButton",
                   command=lambda: self.block_sources(t, 0)).pack(side="left", padx=8)
        if t.ports:
            port = t.ports.most_common(1)[0][0]
            ttk.Button(self.actions, text=tr("Bloquer le port {p}", p=port), style="Ghost.TButton",
                       command=lambda: self.block_port(port)).pack(side="left")
        ttk.Button(self.actions, text=tr("Mode bouclier"), style="Ghost.TButton",
                   command=self.toggle_shield).pack(side="left", padx=8)

    def on_show(self, **_):
        self._refresh(force_blocks=True)
