"""Page « Kill switch » (sous-fonctionnalité Réseau isolée) : kill switch manuel (blocage de tout le
trafic hors VPN/Tor) et kill switch automatique (surveillance du VPN, coupure seulement en cas d'anomalie).

Le blocage DNS (sinkhole) et le pare-feu applicatif ont leurs propres pages (`dns.py`, `firewall.py`).

Fonction de SÉCURITÉ : le pare-feu (`net.fw`) et la surveillance (`net.guard`) restent portés par
NetworkPage car `app.py` / `home.py` / la page Menaces les lisent (état, arrêt, déclenchement ARP).
Cette page opère sur `self.net.fw` / `self.net.guard` et lit le profil VPN choisi via
`self.net._selected_profile()`. NetworkPage reprend `guard_trip()` en façade (page Menaces)."""

from __future__ import annotations

import tkinter as tk
from pathlib import Path
from tkinter import ttk

from ....network import vpn as V
from ....network.firewall import TunnelAddressUnknown, parse_addresses, wait_for_tunnel
from ....network.leaktest import run_leak_test
from ....system import is_admin
from ....i18n import tr
from ... import theme as T
from ...widgets import Card, Dialog, alert, confirm, label, run_in_background, set_toggle, status_pill
from ...elevate import admin_call, describe_error, is_cancel
from ...risk import risk_confirm


class KillSwitchTab(tk.Frame):
    def __init__(self, master, net):
        super().__init__(master, bg=T.BG)
        self.net = net            # NetworkPage : contrôleurs partagés (net.fw, net.guard, net.vpn) + net.app
        self.app = net.app
        self._ks_busy = False
        self._build()
        self.after(3000, self._guard_autostart)   # kill switch automatique réarmé au lancement si activé
        self.after(1000, self._guard_loop)

    def _pill(self, holder, text, state):
        for w in holder.winfo_children():
            w.destroy()
        status_pill(holder, text, state).pack()

    # ============================================================== Kill switch (manuel + automatique)
    def _build(self):
        ks = Card(self, padding=18)
        ks.pack(fill="x")
        head = tk.Frame(ks.body, bg=T.SURFACE)
        head.pack(fill="x")
        label(head, tr("Kill Switch"), 12, "bold").pack(side="left")
        self.ks_pill = tk.Frame(head, bg=T.SURFACE)
        self.ks_pill.pack(side="left", padx=12)
        self.ks_btn = ttk.Button(head, text=tr("Activer"), style="Start.TButton", command=self.toggle_ks)
        self.ks_btn.pack(side="right")
        ttk.Button(head, text=tr("Voir les règles"), style="Ghost.TButton", command=self.show_plan).pack(side="right", padx=8)
        ttk.Button(head, text=tr("Tester l'étanchéité"), style="Ghost.TButton", command=self.leak_test).pack(side="right")
        label(ks.body, tr("Bloque tout le trafic Internet qui ne passe pas par le VPN (ou par Tor). Si la protection "
                       "tombe, plus rien ne sort : votre IP réelle ne fuit jamais. La configuration du pare-feu est "
                       "sauvegardée intégralement et restaurée à la désactivation."), 9, fg=T.MUTED, wraplength=900,
              justify="left", anchor="w").pack(fill="x", pady=(8, 8))
        label(ks.body, tr("Pendant l'activation, les règles sortantes « Autoriser » de Windows et des applications "
                          "sont suspendues (sinon elles laisseraient sortir svchost/DNS, les applications du Store, "
                          "Teams… avec votre IP réelle) : elles sont rétablies à la désactivation."), 9, fg=T.MUTED,
              wraplength=900, justify="left", anchor="w").pack(fill="x", pady=(0, 8))
        opts = tk.Frame(ks.body, bg=T.SURFACE)
        opts.pack(fill="x")
        self.ks_mode = tk.StringVar(value="vpn")
        for val, text in (("vpn", tr("VPN (profil sélectionné dans l'onglet VPN)")), ("tor", tr("Tor uniquement"))):
            ttk.Radiobutton(opts, text=text, value=val, variable=self.ks_mode).pack(side="left", padx=(0, 18))
        self.allow_lan = tk.BooleanVar(value=True)
        ttk.Checkbutton(opts, text=tr("Autoriser le réseau local (imprimante, NAS…)"), variable=self.allow_lan).pack(side="left")
        self.ks_info = label(ks.body, "", 9, fg=T.WARN, anchor="w")
        self.ks_info.pack(fill="x", pady=(8, 0))

        # Kill switch AUTOMATIQUE : surveillance du VPN, coupure seulement en cas d'anomalie (façon Norton)
        auto = Card(self, padding=18)
        auto.pack(fill="x", pady=(14, 0))
        head = tk.Frame(auto.body, bg=T.SURFACE)
        head.pack(fill="x")
        label(head, tr("Kill switch automatique"), 12, "bold").pack(side="left")
        self.guard_pill = tk.Frame(head, bg=T.SURFACE)
        self.guard_pill.pack(side="left", padx=12)
        self.guard_btn = ttk.Button(head, text=tr("Activer la surveillance"), style="Start.TButton",
                                    command=self.toggle_guard)
        self.guard_btn.pack(side="right")
        label(auto.body, tr("Surveille le VPN en permanence et coupe Internet tout seul si quelque chose d'anormal se "
                            "produit : VPN déconnecté, trafic qui sort hors du tunnel, tunnel qui ne répond plus ou "
                            "attaque critique. L'accès revient quand le VPN est rétabli. Une déconnexion volontaire "
                            "depuis l'application ne bloque rien."), 9, fg=T.MUTED, wraplength=900, justify="left",
              anchor="w").pack(fill="x", pady=(6, 6))
        gopts = tk.Frame(auto.body, bg=T.SURFACE)
        gopts.pack(fill="x")
        prefs = self.app.state.prefs
        self.guard_restore = tk.BooleanVar(value=prefs.get("ks_auto_restore", True))
        self.guard_threat = tk.BooleanVar(value=prefs.get("ks_on_threat", True))
        ttk.Checkbutton(gopts, text=tr("Rétablir Internet quand le VPN revient"), variable=self.guard_restore,
                        command=self._guard_opts).pack(side="left", padx=(0, 18))
        ttk.Checkbutton(gopts, text=tr("Déclencher aussi en cas d'attaque critique (usurpation ARP)"),
                        variable=self.guard_threat, command=self._guard_opts).pack(side="left")
        self.guard_info = label(auto.body, "", 9, fg=T.MUTED, anchor="w", justify="left", wraplength=900)
        self.guard_info.pack(fill="x", pady=(6, 0))

    # ------------------------------------------------------------------ kill switch automatique
    def _guard_profile(self):
        path = self.app.state.prefs.get("ks_auto_profile")
        if path and Path(path).is_file():
            return V.load_profile(Path(path))
        return None

    def _guard_kwargs(self, p) -> dict:
        """Paramètres du blocage, calculés à l'armement : le serveur VPN est résolu MAINTENANT (au moment de la
        coupure, le DNS peut ne plus répondre)."""
        ips, port = self.net.fw.endpoint_ips(p.endpoint)
        host = f"[{ips[0]}]" if ":" in ips[0] else ips[0]
        client = V.find_wireguard()
        tunnel = p.tunnel_address or ",".join(V.tunnel_adapter_addresses())
        return {"vpn_program": str(client or ""), "endpoint": f"{host}:{port}" if port else host,
                "tunnel_address": tunnel, "allow_lan": bool(self.allow_lan.get()), "vpn_kind": p.kind}

    def _arm_guard(self, p) -> None:
        from ....network.ksguard import KillSwitchGuard, WireGuardProbe
        import queue
        self._guard_kw = self._guard_kwargs(p)
        self._guard_events = getattr(self, "_guard_events", None) or queue.Queue()
        self._guard_engaged = False
        if self.net.guard:
            self.net.guard.stop()
        self.net.guard = KillSwitchGuard(WireGuardProbe(p.name, p.full_tunnel), self._guard_engage, self._guard_release,
                                         auto_restore=bool(self.guard_restore.get()))
        self.net.guard.arm()
        self.net.guard.start()

    def _guard_engage(self, reason: str) -> None:
        """Appelé par le thread de surveillance. En administrateur : blocage immédiat, sans attendre l'interface."""
        if self.net.fw.killswitch_active():
            self._guard_events.put(("notice", tr("Kill switch déjà actif : {r}", r=reason)))
            return
        if is_admin():
            try:
                self.net.fw.enable_killswitch("vpn", **self._guard_kw)
                self._guard_engaged = True
                self._guard_events.put(("engaged", reason))
            except Exception as exc:
                self._guard_events.put(("error", str(exc)))
        else:
            self._guard_events.put(("need_admin_engage", reason))

    def _guard_release(self, reason: str) -> None:
        if not self._guard_engaged:
            return
        if is_admin():
            try:
                self.net.fw.disable_killswitch()
                self._guard_engaged = False
                self._guard_events.put(("released", reason))
            except Exception as exc:
                self._guard_events.put(("error", str(exc)))
        else:
            self._guard_events.put(("need_admin_release", reason))

    def guard_trip(self, reason: str) -> None:
        """Déclenchement externe (Menaces actives) si l'option est cochée."""
        if self.net.guard and self.net.guard.state in ("armed", "waiting") and self.guard_threat.get():
            self.net.guard.trip(reason)

    def toggle_guard(self):
        if self.net.guard and self.net.guard.state != "off":
            if not risk_confirm(self, self.app, "ks_auto", "off"):
                return
            self.net.guard.disarm()
            self.net.guard.stop()
            self.app.state.set_pref("ks_auto", False)
            self._refresh_guard()
            return
        p = self.net._selected_profile() or self.net.vpn.active or self._guard_profile()
        if not p or p.kind != "wireguard":
            return alert(self, tr("Kill switch automatique"), tr("Sélectionnez un profil WireGuard dans l'onglet VPN : "
                                                                 "c'est ce tunnel qui sera surveillé."), "warn")
        if not risk_confirm(self, self.app, "ks_auto", "on"):
            return
        try:
            self._arm_guard(p)
        except (ValueError, OSError) as exc:
            return alert(self, tr("Kill switch automatique"), str(exc), "danger")
        self.app.state.set_pref("ks_auto", True)
        self.app.state.set_pref("ks_auto_profile", str(p.path))
        if not is_admin():
            alert(self, tr("Kill switch automatique"),
                  tr("L'application n'est pas en administrateur : en cas d'anomalie, une invite Windows (UAC) demandera "
                     "l'autorisation de couper Internet, ce qui retarde la protection. Pour une coupure instantanée, "
                     "activez Paramètres → « Toujours lancer en administrateur »."), "warn")
        self._refresh_guard()

    def _guard_opts(self):
        self.app.state.set_pref("ks_auto_restore", bool(self.guard_restore.get()))
        self.app.state.set_pref("ks_on_threat", bool(self.guard_threat.get()))
        if self.net.guard:
            self.net.guard.auto_restore = bool(self.guard_restore.get())

    def _guard_autostart(self):
        p = self._guard_profile()
        if self.app.state.prefs.get("ks_auto") and p:
            try:
                self._arm_guard(p)
            except (ValueError, OSError):
                pass

    def _guard_loop(self):
        """Toujours actif (même page cachée) : applique les demandes du thread de surveillance et notifie."""
        q = getattr(self, "_guard_events", None)
        while q is not None and not q.empty():
            kind, info = q.get_nowait()
            if kind == "engaged":
                self.app.notify(tr("Kill switch déclenché : {r}. Internet est bloqué pour protéger votre IP.", r=info),
                                "danger", page="network", system=True)
            elif kind == "released":
                self.app.notify(tr("VPN rétabli : accès Internet restauré."), "info", page="network", system=True)
            elif kind == "error":
                alert(self, tr("Kill switch automatique"), info, "danger")
            elif kind == "need_admin_engage":
                def done(res, reason=info):
                    if not isinstance(res, Exception):
                        self._guard_engaged = True
                        self.app.toast(tr("Kill switch déclenché : {r}. Internet est bloqué pour protéger votre IP.", r=reason), "danger")
                admin_call(self, "killswitch-on", {"mode": "vpn", "kwargs": self._guard_kw},
                           lambda: self.net.fw.enable_killswitch("vpn", **self._guard_kw), done)
            elif kind == "need_admin_release":
                def done(res):
                    if not isinstance(res, Exception):
                        self._guard_engaged = False
                        self.app.toast(tr("VPN rétabli : accès Internet restauré."))
                admin_call(self, "killswitch-off", {}, self.net.fw.disable_killswitch, done)
            elif kind == "notice":
                self.app.toast(info, "warn")
        if self.app.current == "network":
            self._refresh_guard()
        self.after(1000, self._guard_loop)

    def _refresh_guard(self):
        g = self.net.guard
        state = g.state if g else "off"
        for w in self.guard_pill.winfo_children():
            w.destroy()
        labels = {"off": (tr("Inactif"), "off"), "waiting": (tr("En attente du VPN"), "info"),
                  "armed": (tr("Surveillance active"), "ok"), "tripped": (tr("Déclenché : Internet bloqué"), "danger")}
        text, st = labels[state]
        status_pill(self.guard_pill, text, st).pack()
        set_toggle(self.guard_btn, state != "off", tr("Activer la surveillance"), tr("Désactiver la surveillance"))
        if not g or state == "off":
            self.guard_info.configure(text="", fg=T.MUTED)
            return
        h = g.last
        if state == "tripped":
            self.guard_info.configure(text=tr("Raison : {r}", r=g.reason), fg=T.DANGER)
        elif h:
            parts = [tr("Tunnel : {name}", name=Path(self.app.state.prefs.get("ks_auto_profile", "")).stem),
                     tr("service actif") if h.service else tr("service arrêté"),
                     tr("trafic via le tunnel") if h.via_tunnel else (tr("route via {i}", i=h.best_iface) if h.via_tunnel is False else "")]
            if h.handshake_age is not None:
                parts.append(tr("dernier échange avec le serveur il y a {s} s", s=int(h.handshake_age)))
            self.guard_info.configure(text="  ·  ".join(x for x in parts if x), fg=T.MUTED)

    # ------------------------------------------------------------------ kill switch manuel
    def _ks_kwargs(self) -> dict:
        allow_lan = self.allow_lan.get()
        if self.ks_mode.get() == "tor":
            exe = self.net.tor.exe or self.net.tor_tab.tor_exe
            if not exe:
                raise ValueError(tr("tor.exe introuvable (onglet Proxy & Tor)."))
            return {"tor_program": str(exe), "allow_lan": allow_lan}
        p = self.net._selected_profile() or self.net.vpn.active
        if not p:
            raise ValueError(tr("Sélectionnez un profil VPN dans l'onglet VPN."))
        client = V.find_wireguard() if p.kind == "wireguard" else V.find_openvpn()
        tunnel = p.tunnel_address or ",".join(V.tunnel_adapter_addresses())  # OpenVPN : adresse attribuée à la connexion
        return {"vpn_program": str(client or ""), "endpoint": p.endpoint, "tunnel_address": tunnel,
                "allow_lan": allow_lan, "vpn_kind": p.kind}

    def show_plan(self):
        try:
            plan = self.net.fw.killswitch_plan(self.ks_mode.get(), **self._ks_kwargs())
        except ValueError as exc:
            return alert(self, tr("Kill switch"), str(exc), "warn")
        d = Dialog(self, tr("Règles qui seront appliquées"), width=760)
        t = tk.Text(d.body, height=16, bg=T.SURFACE_2, fg=T.TEXT, relief="flat", font=("Consolas", 9), wrap="none")
        t.insert("1.0", "netsh advfirewall export <backup>\n"
                 "Get-NetFirewallRule -Direction Outbound -Action Allow -Enabled True | Disable-NetFirewallRule\n"
                 + "\n".join(" ".join(c) for c in plan))
        t.configure(state="disabled")
        t.pack(fill="both", expand=True)
        ttk.Button(d.buttons, text=tr("Fermer"), style="Accent.TButton", command=d.destroy).pack(side="right")
        d.show_modal()

    def leak_test(self):
        ks = self.net.fw.killswitch_active() or {}
        tunnel = parse_addresses(ks.get("tunnel_address", "")) + V.tunnel_adapter_addresses()
        self._leak_running = True
        self.ks_info.configure(text=tr("Test d'étanchéité en cours…"), fg=T.MUTED)

        def done(rep):
            self._leak_running = False
            self.net.refresh()
            if isinstance(rep, Exception):
                return alert(self, tr("Test d'étanchéité"), str(rep), "danger")
            state, msg = rep.verdict()
            lines = [msg, ""]
            for fam in (4, 6):
                probes = [pr for pr in rep.physical if pr.family == fam]
                if not probes:
                    lines.append(tr("IPv{v} : aucune adresse publique à tester.", v=fam))
                    continue
                lines.append(f"IPv{fam} :")
                for pr in probes:
                    lines.append(f"   {pr.source} → {pr.target} : " + (tr("FUITE") if pr.reached else tr("bloqué")))
            if not ks:
                lines += ["", tr("Le kill switch est inactif : ce résultat montre le comportement normal sans protection.")]
            alert(self, tr("Test d'étanchéité"), "\n".join(lines), state)
        run_in_background(self, lambda: run_leak_test(tunnel), done)

    def _ks_start(self, text: str) -> None:
        import time
        self._ks_busy = True
        self._ks_started = time.monotonic()
        self.ks_btn.configure(text=text)
        self.ks_btn.state(["disabled"])
        self.net.refresh()

    def _ks_end(self) -> None:
        self._ks_busy = False
        self.ks_btn.state(["!disabled"])
        self.net.refresh()

    def toggle_ks(self):
        if self._ks_busy:
            return
        state, _ = self.net.fw.killswitch_state()
        if state in ("activating", "deactivating"):   # opération lancée par un autre processus (UAC, surveillance)
            return self.app.toast(tr("Opération en cours… patientez."), "info")
        if state != "off":
            if not risk_confirm(self, self.app, "killswitch", "off"):
                return

            def done(res):
                self._ks_end()
                if is_cancel(res):
                    self.app.toast(tr("Élévation annulée : le kill switch reste actif"), "warn")
                elif isinstance(res, Exception):
                    alert(self, tr("Kill switch"), tr("Désactivation impossible : {exc}\nLe kill switch reste actif ; "
                                                      "réessayez.", exc=res), "danger")
                elif res:   # avertissements (repli sans sauvegarde)
                    alert(self, tr("Kill switch"), "\n".join(map(str, res)), "warn")
                else:
                    self.app.toast(tr("Kill switch désactivé : configuration du pare-feu restaurée"))
            self._ks_start(tr("Désactivation…"))
            admin_call(self, "killswitch-off", {}, self.net.fw.disable_killswitch, done)
            return
        mode = self.ks_mode.get()
        try:
            kw = self._ks_kwargs()
            self.net.fw.killswitch_plan(mode, **kw)   # mêmes vérifications que l'activation, AVANT l'invite UAC
        except TunnelAddressUnknown:
            return self._ks_wait_tunnel()
        except ValueError as exc:
            return alert(self, tr("Kill switch"), str(exc), "warn")
        if not risk_confirm(self, self.app, "killswitch", "on"):
            return
        self._ks_enable(mode, kw)

    def _ks_enable(self, mode: str, kw: dict) -> None:
        def done(res):
            self._ks_end()
            if is_cancel(res):
                self.app.toast(tr("Élévation annulée"), "warn")
            elif isinstance(res, Exception):
                alert(self, tr("Kill switch"), tr('Activation annulée (configuration restaurée) :\n{exc}', exc=res), "danger")
            else:
                self.app.toast(tr("Kill switch activé"), "info")
        self._ks_start(tr("Activation…"))
        admin_call(self, "killswitch-on", {"mode": mode, "kwargs": kw},
                   lambda: self.net.fw.enable_killswitch(mode, **kw), done)

    def _ks_wait_tunnel(self) -> None:
        """Le VPN n'a pas encore d'adresse (OpenVPN pas encore connecté) : proposer d'attendre la connexion."""
        if not confirm(self, tr("Kill switch"),
                       tr("Le VPN n'a pas encore d'adresse : il n'est pas connecté (ou se connecte encore). Sans cette "
                          "adresse, le kill switch ne saurait pas quel trafic laisser passer.\n\nAttendre la connexion "
                          "du VPN (60 secondes au plus) puis activer le kill switch ?")):
            return
        self._ks_waiting = True
        self.ks_info.configure(fg=T.MUTED, text=tr("En attente de l'adresse du tunnel VPN…"))

        def done(addrs):
            self._ks_waiting = False
            if isinstance(addrs, Exception) or not addrs:
                self.net.refresh()
                return alert(self, tr("Kill switch"), tr("Le VPN n'a pas obtenu d'adresse en 60 secondes : "
                                                         "kill switch non activé. Connectez le VPN puis réessayez."), "warn")
            try:
                kw = {**self._ks_kwargs(), "tunnel_address": ",".join(addrs)}
                self.net.fw.killswitch_plan(self.ks_mode.get(), **kw)
            except ValueError as exc:
                return alert(self, tr("Kill switch"), str(exc), "warn")
            if risk_confirm(self, self.app, "killswitch", "on"):
                self._ks_enable(self.ks_mode.get(), kw)
            else:
                self.net.refresh()
        run_in_background(self, lambda: wait_for_tunnel(V.tunnel_adapter_addresses, timeout=60), done)

    # ------------------------------------------------------------------ état
    def _ks_step_text(self, state: str, ks: dict) -> str:
        """Étape réelle lue dans le témoin (écrit aussi par le processus élevé UAC)."""
        if state in ("deactivating", "active", "outdated", "interrupted"):
            return tr("Restauration de la configuration du pare-feu…")
        phase = ks.get("phase")
        if phase == "backup":
            return tr("Étape 1/3 : sauvegarde complète du pare-feu…")
        if phase == "suspend":
            return tr("Étape 2/3 : suspension des règles « Autoriser » de Windows (l'étape la plus longue)…")
        if phase == "rules":
            return tr("Étape 3/3 : pose des règles de blocage ({i}/{n})…", i=ks.get("step", "?"), n=ks.get("total", "?"))
        return tr("Préparation (autorisation administrateur)…")

    def _refresh_ks(self) -> None:
        import time
        state, ks = self.net.fw.killswitch_state()
        busy = self._ks_busy or state in ("activating", "deactivating")
        if busy:   # opération en cours : ni « actif » ni avertissement trompeur
            self._pill(self.ks_pill, tr("Opération en cours…"), "info")
            self.ks_btn.state(["disabled"])
        else:
            labels = {"active": (tr('Actif ({v})', v=str(ks.get("mode", "")).upper()), "ok"),
                      "outdated": (tr('Actif ({v})', v=str(ks.get("mode", "")).upper()), "warn"),
                      "interrupted": (tr("Interrompu"), "warn"), "off": (tr("Inactif"), "off")}
            text, st = labels[state]
            self._pill(self.ks_pill, text, st)
            self.ks_btn.state(["!disabled"])
            set_toggle(self.ks_btn, state != "off", tr("Activer"), tr("Désactiver"))
        if getattr(self, "_leak_running", False) or getattr(self, "_ks_waiting", False):
            pass
        elif busy:
            started = getattr(self, "_ks_started", None) if self._ks_busy else None
            elapsed = f" ({int(time.monotonic() - started)} s)" if started else ""
            self.ks_info.configure(fg=T.MUTED, text=self._ks_step_text(state, ks) + elapsed + "\n" +
                                   tr("Patientez environ 20 secondes. Internet peut être brièvement coupé ; "
                                      "ne fermez pas l'application."))
        elif state == "interrupted":
            self.ks_info.configure(fg=T.WARN, text=tr("La dernière opération du kill switch a été interrompue : le "
                                                      "pare-feu est peut-être dans un état intermédiaire. Cliquez sur "
                                                      "« Désactiver » pour restaurer la sauvegarde."))
        elif ks.get("last_error") == "disable":
            self.ks_info.configure(fg=T.WARN, text=tr("La dernière désactivation a échoué : le kill switch est toujours "
                                                      "actif. Réessayez « Désactiver »."))
        elif state == "outdated":
            self.ks_info.configure(fg=T.WARN, text=tr("Kill switch activé par une version précédente, qui laissait sortir "
                                                      "les programmes déjà autorisés : désactivez-le puis réactivez-le."))
        else:
            self.ks_info.configure(fg=T.MUTED, text="" if is_admin() else
                                   tr("Le kill switch demande l'autorisation administrateur (invite UAC) à chaque "
                                      "modification."))

    def refresh(self):
        self._refresh_ks()

    def on_show(self, **_):
        pass
