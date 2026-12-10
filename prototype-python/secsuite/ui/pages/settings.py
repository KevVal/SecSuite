"""Page Paramètres : moteurs de détection, whitelist, emplacement des données."""

from __future__ import annotations

import os
import tkinter as tk
from tkinter import filedialog, ttk

from ... import __version__, config
from ...scanner import Whitelist, sha256_file
from ... import i18n
from ...system import autostart
from ..tray import TRAY_OK
from .. import theme as T
from ..elevate import admin_call, is_cancel
from ..widgets import Card, confirm, label, page_header, run_in_background, status_pill
from ...i18n import tr


class SettingsPage(tk.Frame):
    def __init__(self, master, app):
        super().__init__(master, bg=T.BG)
        self.app = app
        self._lang_at_start = i18n.current()
        page_header(self, tr("Paramètres"), tr("Security Suite AIO · version {v} (prototype)", v=__version__)).pack(fill="x", pady=(0, 18))

        self._build_language()
        self.engines = Card(self, padding=20)
        self.engines.pack(fill="x", pady=(16, 0))
        self._build_startup()
        self._build_license()

        wl = Card(self, padding=0)
        wl.pack(fill="both", expand=True, pady=(16, 0))
        head = tk.Frame(wl.body, bg=T.SURFACE)
        head.pack(fill="x", padx=20, pady=(18, 10))
        txt = tk.Frame(head, bg=T.SURFACE)
        txt.pack(side="left")
        label(txt, tr("Liste blanche"), 12, "bold").pack(anchor="w")
        label(txt, tr("Fichiers et dossiers exclus de l'analyse (empreinte SHA-256 ou chemin exact)."), 9, fg=T.MUTED).pack(anchor="w")
        ttk.Button(head, text=tr("Retirer"), style="Danger.TButton", command=self.remove).pack(side="right")
        ttk.Button(head, text=tr("+  Chemin"), style="Ghost.TButton", command=self.add_path).pack(side="right", padx=8)
        ttk.Button(head, text=tr("+  Fichier (empreinte)"), style="Accent.TButton", command=self.add_file).pack(side="right")
        wrap = tk.Frame(wl.body, bg=T.SURFACE)
        wrap.pack(fill="both", expand=True, padx=1, pady=(0, 1))
        self.tree = ttk.Treeview(wrap, columns=("type", "value"), show="headings")
        self.tree.heading("type", text=tr("TYPE"), anchor="w")
        self.tree.column("type", width=120, stretch=False)
        self.tree.heading("value", text=tr("VALEUR"), anchor="w")
        self.tree.column("value", width=700)
        sb = ttk.Scrollbar(wrap, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

    # --- Langue -----------------------------------------------------------------------------
    def _build_language(self):
        card = Card(self, padding=20)
        card.pack(fill="x")
        row = tk.Frame(card.body, bg=T.SURFACE)
        row.pack(fill="x")
        txt = tk.Frame(row, bg=T.SURFACE)
        txt.pack(side="left", fill="x", expand=True)
        label(txt, tr("Langue"), 12, "bold").pack(anchor="w")
        detected = i18n.LANGUAGES[i18n.match(i18n.system_languages())]
        label(txt, tr("Par défaut, la langue de Windows est utilisée (détectée : {lang}).", lang=detected), 9,
              fg=T.MUTED).pack(anchor="w")
        self._lang_codes = ["auto"] + list(i18n.LANGUAGES)
        names = [tr("Automatique ({lang})", lang=detected)] + list(i18n.LANGUAGES.values())
        self.lang_cb = ttk.Combobox(row, state="readonly", values=names, width=28)
        saved = self.app.state.prefs.get("language", "auto")
        self.lang_cb.current(self._lang_codes.index(saved) if saved in self._lang_codes else 0)
        self.lang_cb.pack(side="right")
        self.lang_cb.bind("<<ComboboxSelected>>", lambda e: self._language_chosen())

    def _language_chosen(self):
        code = self._lang_codes[self.lang_cb.current()]
        if code == self.app.state.prefs.get("language", "auto"):
            return
        self.app.state.set_pref("language", code)
        new = i18n.resolve(code)
        if new == i18n.current():
            return
        # Le message est affiché dans la NOUVELLE langue : c'est celle que l'utilisateur sait lire
        i18n.set_language(new)
        title, msg = tr("Changer de langue"), tr("L'application doit redémarrer pour appliquer la langue. "
                                                "Redémarrer maintenant ?")
        i18n.set_language(self._lang_at_start)  # l'interface en cours reste dans sa langue
        if confirm(self, title, msg):
            self.app.restart()
        else:
            self.app.toast(tr("La langue sera appliquée au prochain démarrage."), "info")

    # --- Démarrage et arrière-plan -----------------------------------------------------
    def _build_startup(self):
        card = Card(self, padding=20)
        card.pack(fill="x", pady=(16, 0))
        b = card.body
        label(b, tr("Démarrage et arrière-plan"), 12, "bold").pack(anchor="w", pady=(0, 8))
        self.admin_var = tk.BooleanVar(value=bool(self.app.state.prefs.get("always_admin")))
        self.autostart_var = tk.BooleanVar(value=autostart.is_enabled())
        self.tray_var = tk.BooleanVar(value=self.app.state.prefs.get("close_to_tray", True))
        cb = ttk.Checkbutton(b, text=tr("Lancer au démarrage de Windows (réduite dans la zone de notification)"),
                             variable=self.autostart_var, command=self._toggle_autostart)
        cb.pack(anchor="w")
        cba = ttk.Checkbutton(b, text=tr("Toujours lancer en administrateur"), variable=self.admin_var,
                              command=self._toggle_always_admin)
        cba.pack(anchor="w", pady=(6, 0))
        label(b, tr("Au démarrage de Windows : tâche planifiée « privilèges les plus élevés », sans invite UAC. "
                    "Ouverture manuelle : une seule invite UAC. Inconvénient : l'interface entière (coffre-fort, "
                    "analyse de fichiers) tourne alors avec tous les droits."), 9, fg=T.MUTED, wraplength=900,
              justify="left", anchor="w").pack(fill="x", padx=(22, 0))
        if not autostart.is_supported():
            cb.state(["disabled"])
            cba.state(["disabled"])
        if self.admin_var.get():  # l'état réel de la tâche planifiée est lu sans bloquer l'interface
            run_in_background(self, autostart.admin_task_enabled,
                              lambda on: self.autostart_var.set(on is True or autostart.is_enabled()))
        cb2 = ttk.Checkbutton(b, text=tr("Le bouton × réduit dans la zone de notification au lieu de quitter"),
                              variable=self.tray_var, command=lambda: self.app.state.set_pref("close_to_tray",
                                                                                             self.tray_var.get()))
        cb2.pack(anchor="w", pady=(6, 0))
        if not TRAY_OK:
            cb2.state(["disabled"])
            label(b, tr("Installez pystray pour l'icône de notification : pip install pystray"), 9,
                  fg=T.WARN).pack(anchor="w", padx=(22, 0))
        label(b, tr("Pour quitter complètement : clic droit sur l'icône du bouclier (près de l'horloge) → Quitter."),
              9, fg=T.MUTED).pack(anchor="w", pady=(6, 0))

    def _build_license(self):
        """Carte de TRANSPARENCE : affichée uniquement si une vérification de licence est configurée.
        Elle rappelle, mot pour mot, ce qui est transmis en ligne (rien d'autre n'est collecté)."""
        from ... import licensing
        if not licensing.license_url():
            return
        card = Card(self, padding=20)
        card.pack(fill="x", pady=(16, 0))
        b = card.body
        label(b, tr("Vérification de licence"), 12, "bold").pack(anchor="w", pady=(0, 8))
        label(b, tr(licensing.DISCLOSURE_TEXT), 9, fg=T.MUTED, wraplength=900, justify="left",
              anchor="w").pack(fill="x")

    def _admin_task(self, on: bool, then=None):
        """Crée / supprime la tâche planifiée élevée (invite UAC si l'interface n'est pas administrateur)."""
        def done(res):
            if is_cancel(res):
                self.app.toast(tr("Élévation annulée"), "warn")
            elif isinstance(res, Exception):
                self.app.toast(tr("Impossible de modifier le démarrage : {err}", err=res), "warn")
            if then:
                then(res)
        task = "autostart-admin-on" if on else "autostart-admin-off"
        local = (lambda: autostart.enable_admin_task()) if on else autostart.disable_admin_task
        admin_call(self, task, {"user": autostart.current_user()}, local, done)

    def _toggle_always_admin(self):
        on = self.admin_var.get()
        self.app.state.set_pref("always_admin", on)
        if self.autostart_var.get():
            if on:
                def after(res):
                    if isinstance(res, Exception):  # tâche non créée : on reste sur la clé HKCU
                        autostart.enable()
                self._admin_task(True, after)
            else:
                self._admin_task(False, lambda res: autostart.enable())
        if on and not self.app.admin:
            if confirm(self, tr("Toujours lancer en administrateur"),
                       tr("Option enregistrée. Relancer l'application en administrateur maintenant ?")):
                self.app.elevate_now()
        elif not on:
            self.app.toast(tr("L'application se lancera avec les droits utilisateur standard"), "info")

    def _toggle_autostart(self):
        if self.admin_var.get():
            on = self.autostart_var.get()

            def after(res):
                if isinstance(res, Exception):
                    self.autostart_var.set(not on)
                else:
                    self.app.toast(tr("Lancement au démarrage de Windows activé") if on
                                   else tr("Lancement au démarrage désactivé"), "ok" if on else "info")
            if not on:
                autostart.disable()
            self._admin_task(on, after)
            return
        try:
            if self.autostart_var.get():
                autostart.enable()
                self.app.toast(tr("Lancement au démarrage de Windows activé"))
            else:
                autostart.disable()
                self.app.toast(tr("Lancement au démarrage désactivé"), "info")
        except OSError as exc:
            self.autostart_var.set(autostart.is_enabled())
            self.app.toast(tr("Impossible de modifier le démarrage : {err}", err=exc), "warn")

    def _row(self, parent, name, value, state, pill, action=None):
        r = tk.Frame(parent, bg=T.SURFACE)
        r.pack(fill="x", pady=5)
        label(r, name, 10, "bold", width=22, anchor="w").pack(side="left")
        label(r, value, 9, fg=T.MUTED, anchor="w").pack(side="left", fill="x", expand=True)
        if action:
            ttk.Button(r, text=action[0], style="Ghost.TButton", command=action[1]).pack(side="right", padx=(8, 0))
        status_pill(r, pill, state).pack(side="right")

    def on_show(self, **_):
        b = self.engines.body
        for w in b.winfo_children():
            w.destroy()
        label(b, tr("Moteurs et données"), 12, "bold").pack(anchor="w", pady=(0, 8))
        st = self.app.state
        n = st.yara_rule_count()
        if st.yara_available():
            self._row(b, tr("Moteur YARA"), tr("{n} fichier(s) de règles", n=n), "ok" if n else "warn", tr("Actif") if n else tr("Sans règles"))
        else:
            self._row(b, tr("Moteur YARA"), tr("pip install yara-python"), "warn", tr("Non installé"))
        self._row(b, tr("VirusTotal"), tr("Clé VT_API_KEY dans le fichier .env"), *(("ok", tr("Configuré")) if st.vt_configured() else ("warn", tr("Absent"))))
        self._row(b, tr("Données"), str(config.data_dir()), "info", tr("Local"),
                  (tr("Ouvrir"), lambda: os.startfile(config.data_dir())) if os.name == "nt" else None)
        self._row(b, tr("Droits"), tr("Administrateur : accès complet aux fichiers protégés, kill switch, pare-feu") if self.app.admin else tr("Utilisateur standard : relancez en administrateur pour un accès complet"), *(("ok", tr("Admin")) if self.app.admin else ("warn", tr("Limité"))))
        self._row(b, tr("Protection temps réel"), tr("Pilote noyau (minifilter) — phase 4"), "off", tr("Indisponible"))
        self._fill_whitelist()

    def _fill_whitelist(self):
        self.wl = Whitelist.load(config.whitelist_path())
        self.tree.delete(*self.tree.get_children())
        for h in sorted(self.wl.hashes):
            self.tree.insert("", "end", iid=f"h:{h}", values=(tr("SHA-256"), h))
        for p in sorted(self.wl.paths):
            self.tree.insert("", "end", iid=f"p:{p}", values=(tr("Chemin"), p))

    def add_file(self):
        f = filedialog.askopenfilename(parent=self, title=tr("Fichier de confiance"))
        if not f:
            return

        def done(res):
            if isinstance(res, Exception):
                self.app.toast(str(res), "danger")
                return
            self.wl.add_hash(res)
            self.wl.save()
            self._fill_whitelist()
            self.app.toast(tr("Empreinte ajoutée à la liste blanche"))
        run_in_background(self, lambda: sha256_file(f), done)

    def add_path(self):
        d = filedialog.askopenfilename(parent=self, title=tr("Chemin à exclure"))
        if d:
            self.wl.add_path(d)
            self.wl.save()
            self._fill_whitelist()
            self.app.toast(tr("Chemin ajouté à la liste blanche"))

    def remove(self):
        sel = self.tree.selection()
        if not sel or not confirm(self, tr("Retirer de la liste blanche"), tr("Retirer {n} élément(s) ?", n=len(sel)), danger=True):
            return
        for iid in sel:
            kind, value = iid.split(":", 1)
            (self.wl.remove_hash if kind == "h" else self.wl.remove_path)(value)
        self.wl.save()
        self._fill_whitelist()
