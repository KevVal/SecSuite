"""Page Confidentialité : accès webcam / micro (voir et bloquer) et détection d'enregistreurs de frappe.

Logique dans secsuite.privacy (sans Tk). Un moniteur en arrière-plan alerte quand une application commence à
utiliser la caméra ou le micro. Le blocage se fait par le magasin de consentement de Windows (sans droits
administrateur, réversible) ; limites affichées honnêtement.
"""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk

from ...i18n import tr
from ...privacy import devices, hardware, keyloggers
from .. import theme as T
from ..elevate import admin_call, describe_error, is_cancel
from ..widgets import (Card, ScrollFrame, alert, confirm, label, make_tree, page_header, run_in_background,
                       set_toggle, status_pill)

KIND_TITLE = {"webcam": "Caméra", "microphone": "Microphone"}


class PrivacyPage(tk.Frame):
    def __init__(self, master, app):
        super().__init__(master, bg=T.BG)
        self.app = app
        scroll = ScrollFrame(self, bg=T.BG)
        scroll.pack(fill="both", expand=True)
        self._body = scroll.inner
        page_header(self._body, tr("Confidentialité"),
                    tr("Qui accède à votre caméra et à votre micro, et détection d'enregistreurs de frappe.")).pack(
            fill="x", pady=(0, 16))
        self.cards = {}
        self._disabled: dict[str, bool] = {}
        self._apps: dict[str, dict] = {}
        self._inuse: dict[str, bool] = {}
        for kind in ("webcam", "microphone"):
            self._build_device(kind)
        self._build_keyloggers()
        self._alerted: set[str] = set()      # périphériques déjà signalés « en cours d'utilisation »
        self.after(1200, self._monitor)

    # ------------------------------------------------------------------ webcam / micro
    def _build_device(self, kind: str):
        card = Card(self._body, padding=18)
        card.pack(fill="x", pady=(0, 14))
        head = tk.Frame(card.body, bg=T.SURFACE)
        head.pack(fill="x")
        label(head, tr(KIND_TITLE[kind]), 12, "bold").pack(side="left")
        pill = tk.Frame(head, bg=T.SURFACE)
        pill.pack(side="left", padx=12)
        # La désactivation MATÉRIELLE coupe pour TOUTES les applications : caméra = périphérique PnP
        # (Disable-PnpDevice) ; micro = endpoint audio via IPolicyConfig (comme les Réglages Son). Les deux
        # exigent l'administrateur (tâche élevée).
        hw_btn = ttk.Button(head, text=tr("Désactiver le périphérique (matériel)"), style="Stop.TButton",
                            command=lambda k=kind: self._toggle_hardware(k))
        hw_btn.pack(side="right")
        desc = tr("Applications ayant demandé l'accès à ce périphérique (lecture du magasin Windows, pour information). "
                  "Le blocage par application de Windows n'étant pas respecté par les applications « classiques » "
                  "(Discord, jeux, navigateurs), la seule coupure fiable pour TOUTES les applications est "
                  "« Désactiver le périphérique » (administrateur). Pour régler une application précise, ouvrez "
                  "« Réglages Windows ».")
        label(card.body, desc, 9, fg=T.MUTED, wraplength=900, justify="left", anchor="w").pack(fill="x", pady=(8, 8))
        self.usage = getattr(self, "usage", {})
        self.usage[kind] = label(card.body, "", 10, fg=T.MUTED, wraplength=900, justify="left", anchor="w")
        self.usage[kind].pack(fill="x", pady=(0, 8))
        tree = make_tree(card.body, [("app", tr("APPLICATION"), 300, True), ("access", tr("ACCÈS"), 120, False),
                                     ("type", tr("TYPE"), 110, False), ("use", tr("ÉTAT"), 130, False)], height=6)
        row = tk.Frame(card.body, bg=T.SURFACE)
        row.pack(fill="x", pady=(8, 0))
        ttk.Button(row, text=tr("Actualiser"), style="Ghost.TButton",
                   command=lambda k=kind: self._load_apps(k)).pack(side="left")
        ttk.Button(row, text=tr("Réglages Windows…"), style="Ghost.TButton",
                   command=lambda k=kind: self._open_windows_settings(k)).pack(side="right")
        self.cards[kind] = (pill, hw_btn, tree)
        self._apps[kind] = {}

    def _load_apps(self, kind: str):
        def done(rows):
            self._fill_apps(kind, [] if isinstance(rows, Exception) else rows)
        run_in_background(self, lambda: devices.read_access(kind), done)

    def _fill_apps(self, kind: str, rows):
        tree = self.cards[kind][2]
        tree.delete(*tree.get_children())
        self._apps[kind] = {}
        labels = {"Allow": tr("Autorisé"), "Deny": tr("Bloqué"), "Prompt": tr("Demander")}
        for i, a in enumerate(rows):
            iid = f"a{i}"
            self._apps[kind][iid] = a
            access = labels.get(a.value, tr("Par défaut"))
            # « Store » = blocage par app appliqué par Windows ; « Classique » = peut l'ignorer (→ désactiver le périph.)
            typ = tr("Store") if a.packaged else tr("Classique")
            use = tr("en cours") if a.in_use else (tr("déjà utilisé") if a.last_start is not None else "")
            tag = "danger" if a.in_use else ("warn" if not a.packaged else ("muted" if a.value == "Deny" else ""))
            tree.insert("", "end", iid=iid, tags=(tag,) if tag else (), values=(a.display, access, typ, use))

    def _open_windows_settings(self, kind: str):
        import os
        uri = "ms-settings:privacy-webcam" if kind == "webcam" else "ms-settings:privacy-microphone"
        try:
            os.startfile(uri)   # type: ignore[attr-defined]
        except OSError:
            pass

    def _toggle_hardware(self, kind: str):
        def after_list(devs):
            if isinstance(devs, Exception) or not devs:
                return alert(self, tr(KIND_TITLE[kind]), tr("Aucun périphérique de ce type détecté."), "warn")
            disabled = any(not d.enabled for d in devs)
            enable = disabled                                 # si désactivé → on réactive
            names = ", ".join(d.name for d in devs)
            verb = tr("réactiver") if enable else tr("désactiver")
            if not confirm(self, tr(KIND_TITLE[kind]),
                           tr("Voulez-vous {verb} : {names} ?\n\nUne autorisation administrateur va être demandée.",
                              verb=verb, names=names), danger=not enable):
                return

            def done(res):
                if is_cancel(res):
                    self.app.toast(tr("Autorisation refusée"), "warn")
                elif isinstance(res, Exception):
                    alert(self, tr(KIND_TITLE[kind]), describe_error(res)[0], "danger")
                else:
                    self.app.toast(tr("{dev} : {verb}", dev=tr(KIND_TITLE[kind]),
                                      verb=tr("réactivé(e)") if enable else tr("désactivé(e)")))
                self.refresh_device(kind)
            # Une tâche élevée par périphérique (en général un seul)
            self._chain_devices(kind, [d.instance_id for d in devs], enable, done)
        run_in_background(self, lambda: hardware.list_devices(kind), after_list)

    def _chain_devices(self, kind, ids, enable, done):
        if not ids:
            return done(True)
        iid = ids[0]
        admin_call(self, "privacy-device", {"kind": kind, "instance_id": iid, "enable": enable},
                   lambda: hardware.set_enabled(kind, iid, enable),
                   lambda res: done(res) if (is_cancel(res) or isinstance(res, Exception))
                   else self._chain_devices(kind, ids[1:], enable, done))

    def refresh_device(self, kind: str):
        self._load_apps(kind)
        self._refresh_hardware(kind)
        self._refresh_usage(kind)

    def _update_pill(self, kind: str):
        pill = self.cards[kind][0]
        for w in pill.winfo_children():
            w.destroy()
        if self._disabled.get(kind):
            status_pill(pill, tr("Désactivé (matériel)"), "off").pack()
        elif self._inuse.get(kind):
            status_pill(pill, tr("Actif · en cours d'utilisation"), "danger").pack()
        else:
            status_pill(pill, tr("Actif"), "ok").pack()

    def _refresh_hardware(self, kind: str):
        """État matériel coupé/actif (lent : Get-PnpDevice). À l'ouverture, après action, et de temps en temps."""
        if self.cards[kind][1] is None:   # pas de contrôle matériel (micro)
            self._disabled[kind] = False
            self._update_pill(kind)
            return

        def hw_done(devs):
            self._disabled[kind] = not isinstance(devs, Exception) and bool(devs) and any(not d.enabled for d in devs)
            set_toggle(self.cards[kind][1], self._disabled[kind], tr("Désactiver le périphérique (matériel)"),
                       tr("Réactiver le périphérique"))
            self._update_pill(kind)
        run_in_background(self, lambda: hardware.list_devices(kind), hw_done)

    def _refresh_usage(self, kind: str):
        """Indicateur « en cours d'utilisation » (rapide) : caméra = service FrameServer, micro = ConsentStore.
        Donne aussi, quand c'est possible, l'application qui l'utilise."""
        def work():
            if kind == "webcam":
                return hardware.camera_in_use(), []
            used = [a.display for a in devices.read_access("microphone") if a.in_use]
            return bool(used), used

        def done(res):
            if isinstance(res, Exception):
                return
            in_use, apps = res
            self._inuse[kind] = in_use
            self._update_pill(kind)
            lbl = self.usage[kind]
            if self._disabled.get(kind):
                lbl.configure(text=tr("Périphérique désactivé : aucune application n'y a accès."), fg=T.MUTED)
            elif in_use and apps:
                lbl.configure(text=tr("En cours d'utilisation par : {apps}", apps=", ".join(apps)), fg=T.DANGER)
            elif in_use:
                lbl.configure(text=tr("Une application utilise actuellement ce périphérique. Windows ne révèle pas "
                                      "toujours laquelle pour la caméra — utilisez « Désactiver le périphérique » pour "
                                      "l'arrêter."), fg=T.DANGER)
            else:
                lbl.configure(text=tr("Aucune application ne l'utilise actuellement."), fg=T.OK)
        run_in_background(self, work, done)

    # ------------------------------------------------------------------ keyloggers
    def _build_keyloggers(self):
        card = Card(self._body, padding=18)
        card.pack(fill="x")
        head = tk.Frame(card.body, bg=T.SURFACE)
        head.pack(fill="x")
        label(head, tr("Enregistreurs de frappe (keyloggers)"), 12, "bold").pack(side="left")
        self.kl_btn = ttk.Button(head, text=tr("Analyser les processus"), style="Accent.TButton", command=self.scan_keyloggers)
        self.kl_btn.pack(side="right")
        label(card.body, tr("Recherche parmi les programmes en cours ceux qui lisent le clavier ET la fenêtre active "
                            "(profil de keylogger). Détection seulement : le blocage des frappes au niveau du pilote "
                            "viendra avec le pilote noyau. Un keylogger en .NET, en script ou injecté dans un autre "
                            "programme peut échapper à cette analyse."), 9, fg=T.MUTED, wraplength=900, justify="left",
              anchor="w").pack(fill="x", pady=(8, 8))
        self.kl_info = label(card.body, "", 9, fg=T.MUTED, anchor="w")
        self.kl_info.pack(fill="x")
        self.kl_tree = make_tree(card.body, [("name", tr("PROGRAMME"), 200, False), ("pid", tr("PID"), 70, False),
                                             ("sev", tr("RISQUE"), 100, False), ("signed", tr("SIGNATURE"), 110, False),
                                             ("exe", tr("CHEMIN"), 380, True)], height=7)

    def scan_keyloggers(self):
        self.kl_btn.state(["disabled"])
        self.kl_info.configure(text=tr("Analyse des processus en cours…"))
        self.kl_tree.delete(*self.kl_tree.get_children())

        def done(res):
            self.kl_btn.state(["!disabled"])
            if isinstance(res, Exception):
                return self.kl_info.configure(text=str(res))
            for i, s in enumerate(res):
                self.kl_tree.insert("", "end", iid=str(i), tags=("danger" if s.severity == "high" else "warn",),
                                    values=(s.name, s.pid, tr("Élevé") if s.severity == "high" else tr("Moyen"),
                                            s.signed, s.exe))
            high = sum(1 for s in res if s.severity == "high")
            self.kl_info.configure(text=tr("{n} suspect(s) ({h} à risque élevé). Un résultat signé est souvent "
                                           "légitime.", n=len(res), h=high) if res else
                                   tr("Aucun programme au profil de keylogger détecté."),
                                   fg=T.DANGER if high else T.MUTED)
        run_in_background(self, keyloggers.scan_processes, done)

    # ------------------------------------------------------------------ moniteur d'usage
    def _monitor(self):
        """Toujours actif (même page cachée) : met à jour l'indicateur « en cours d'utilisation » et ALERTE quand
        la caméra ou le micro commence à être utilisé(e)."""
        def compute():
            cam = hardware.camera_in_use()
            mic_apps = [a.display for a in devices.read_access("microphone") if a.in_use]
            return cam, mic_apps

        def done(res):
            if not isinstance(res, Exception):
                cam, mic_apps = res
                self._usage_alert("webcam", cam, [])
                self._usage_alert("microphone", bool(mic_apps), mic_apps)
            self._ticks = getattr(self, "_ticks", 0) + 1
            if self.app.current == "privacy":          # affichage à jour quand la page est visible
                for kind in ("webcam", "microphone"):
                    self._refresh_usage(kind)
                    if self._ticks % 5 == 0:           # état coupé/actif (lent, PnP) toutes les ~15 s
                        self._refresh_hardware(kind)
            self.after(3000, self._monitor)
        run_in_background(self, compute, done)

    def _usage_alert(self, kind: str, in_use: bool, apps: list):
        """Notifie une seule fois quand un périphérique passe à « en cours d'utilisation »."""
        if in_use and kind not in self._alerted:
            self._alerted.add(kind)
            by = " " + tr("par {apps}", apps=", ".join(apps)) if apps else ""
            self.app.notify(tr("{dev} en cours d'utilisation{by}", dev=tr(KIND_TITLE[kind]), by=by),
                            "warn", page="privacy", system=True)
        elif not in_use:
            self._alerted.discard(kind)

    def on_show(self, **_):
        for kind in ("webcam", "microphone"):
            self.refresh_device(kind)
