"""Page « Support & assistance » (jalon 1 : rapport de diagnostic anonymisé + ticket par e-mail).

Lecture seule / local : le rapport est construit par allow-list (support/diagnostic.py), AFFICHÉ en
entier, puis envoyé À LA MAIN par l'utilisateur (copie, enregistrement, ou e-mail pré-rempli). Aucune
transmission automatique, aucun serveur. Le chat et l'accès distant (jalons 2-3) viendront plus tard
(voir docs/support-remote-access.md).
"""

from __future__ import annotations

import tkinter as tk
import urllib.parse
import webbrowser
from tkinter import ttk

from ... import config, version
from ...fim import monitor as fim_monitor
from ...i18n import tr
from ...scanner.schedule import Schedule
from ...support import diagnostic
from ...system import health, prereqs
from ...updater import settings as upd_settings
from .. import theme as T
from ..risk import risk_confirm
from ..widgets import Card, ScrollFrame, alert, label, page_header, run_in_background


def _facts(app) -> health.HealthFacts:
    """Mêmes faits que la page « Santé de la suite » (lecture de l'état courant)."""
    p = app.state.prefs
    try:
        sched_on = Schedule.from_dict(p.get("scan_schedule")).enabled
    except Exception:  # noqa: BLE001
        sched_on = False
    return health.HealthFacts(
        realtime=app.realtime_running(),
        threat_monitor=bool(p.get("threat_monitor", True)),
        removable_autoscan=bool(p.get("removable_autoscan", True)),
        default_deny=app.default_deny_policy().enabled,
        schedule_enabled=bool(sched_on),
        fim_baseline=fim_monitor.has_baseline(),
        auto_update_enabled=bool(p.get("auto_update", True)),
        auto_update_configured=upd_settings.is_configured(),
        updates_available=getattr(app, "_update_available", None) is not None,
    )


def collect_report(app):
    """Construit le rapport + la table {clé prérequis: nom} pour l'affichage. Peut être lent
    (détection des prérequis) → à exécuter hors du thread Tk."""
    items = health.evaluate_protections(_facts(app))
    statuses = prereqs.check_all()
    report = diagnostic.build_report(
        app_version=version.__version__,
        os_info=diagnostic.collect_os(),
        health_items=items,
        prereq_statuses=statuses,
        anomalies=(),   # jalon 1 : pas d'anomalies détaillées (ajout ultérieur)
    )
    names = {p.key: p.name for p in prereqs.catalog()}
    return report, names


class SupportPage(tk.Frame):
    def __init__(self, master, app):
        super().__init__(master, bg=T.BG)
        self.app = app
        self._report = None
        self._report_text = ""
        self._busy = False

        scroll = ScrollFrame(self, bg=T.BG)
        scroll.pack(fill="both", expand=True)
        body = scroll.inner

        page_header(body, tr("Support & assistance"),
                    tr("Préparez une demande d'assistance avec un rapport de diagnostic anonymisé.")) \
            .pack(fill="x", pady=(0, 16))

        # --- rapport de diagnostic ---------------------------------------
        rep = Card(body, padding=16)
        rep.pack(fill="x", pady=(0, 12))
        label(rep.body, tr("Rapport de diagnostic (anonymisé)"), 12, "bold").pack(anchor="w")
        label(rep.body,
              tr("Résume l'état de vos protections, votre version de Windows et les composants installés. "
                 "Il ne contient aucun mot de passe, fichier personnel, e-mail ni identifiant de votre "
                 "machine. Vous le voyez entièrement avant tout envoi."),
              9, fg=T.MUTED, wraplength=820, justify="left").pack(anchor="w", pady=(4, 10))

        btns = tk.Frame(rep.body, bg=T.SURFACE)
        btns.pack(fill="x")
        self.btn_gen = ttk.Button(btns, text=tr("Générer le rapport"), style="Accent.TButton",
                                  command=self._generate)
        self.btn_gen.pack(side="left")
        self.btn_copy = ttk.Button(btns, text=tr("Copier"), style="Ghost.TButton", command=self._copy)
        self.btn_copy.pack(side="left", padx=8)
        self.btn_save = ttk.Button(btns, text=tr("Enregistrer…"), style="Ghost.TButton", command=self._save)
        self.btn_save.pack(side="left")
        self.btn_copy.state(["disabled"])
        self.btn_save.state(["disabled"])

        prev = tk.Frame(rep.body, bg=T.SURFACE)
        prev.pack(fill="both", expand=True, pady=(12, 0))
        self.preview = tk.Text(prev, height=14, wrap="word", bg=T.BG, fg=T.TEXT,
                               insertbackground=T.TEXT, relief="flat", font=("Consolas", 9),
                               padx=10, pady=8, state="disabled")
        sb = ttk.Scrollbar(prev, orient="vertical", command=self.preview.yview)
        self.preview.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.preview.pack(side="left", fill="both", expand=True)
        self._set_preview(tr("Cliquez sur « Générer le rapport » pour voir ce qui serait partagé."))

        # --- contacter un prestataire ------------------------------------
        tic = Card(body, padding=16)
        tic.pack(fill="x")
        label(tic.body, tr("Nous contacter"), 12, "bold").pack(anchor="w")
        label(tic.body,
              tr("Décrivez votre problème, puis ouvrez l'e-mail pré-rempli dans votre messagerie. "
                 "Vous indiquez vous-même le destinataire (votre prestataire informatique)."),
              9, fg=T.MUTED, wraplength=820, justify="left").pack(anchor="w", pady=(4, 10))
        self.desc = tk.Text(tic.body, height=5, wrap="word", bg=T.BG, fg=T.TEXT,
                            insertbackground=T.TEXT, relief="flat", font=T.font(10), padx=10, pady=8)
        self.desc.pack(fill="x")
        self.attach = tk.BooleanVar(value=True)
        ttk.Checkbutton(tic.body, text=tr("Joindre le rapport de diagnostic (anonymisé)"),
                        variable=self.attach).pack(anchor="w", pady=(10, 10))
        ttk.Button(tic.body, text=tr("Ouvrir dans votre messagerie…"), style="Accent.TButton",
                   command=self._compose).pack(anchor="w")

    def on_show(self, **_):
        pass

    # ------------------------------------------------------------------ rapport
    def _set_preview(self, text: str) -> None:
        self.preview.configure(state="normal")
        self.preview.delete("1.0", "end")
        self.preview.insert("1.0", text)
        self.preview.configure(state="disabled")

    def _generate(self) -> None:
        if self._busy:
            return
        if not risk_confirm(self, self.app, "support_report", "on"):
            return
        self._busy = True
        self.btn_gen.state(["disabled"])
        self._set_preview(tr("Génération en cours…"))

        def work():
            return collect_report(self.app)

        def done(result):
            self._busy = False
            self.btn_gen.state(["!disabled"])
            if isinstance(result, Exception):
                self._set_preview("")
                alert(self.winfo_toplevel(), tr("Erreur"),
                      tr("Impossible de générer le rapport : {e}", e=str(result)), "danger")
                return
            report, names = result
            self._report = report
            self._report_text = diagnostic.render_text(report, component_names=names)
            self._set_preview(self._report_text)
            self.btn_copy.state(["!disabled"])
            self.btn_save.state(["!disabled"])

        run_in_background(self, work, done)

    def _copy(self) -> None:
        if not self._report_text:
            return
        self.clipboard_clear()
        self.clipboard_append(self._report_text)
        self.app.notify(tr("Rapport de diagnostic copié."), "ok", page="support")

    def _save(self) -> None:
        if not self._report_text:
            return
        from tkinter import filedialog
        path = filedialog.asksaveasfilename(
            parent=self.winfo_toplevel(), title=tr("Enregistrer le rapport"),
            defaultextension=".txt", initialfile="diagnostic-secsuite.txt",
            filetypes=[(tr("Texte"), "*.txt"), ("JSON", "*.json")])
        if not path:
            return
        try:
            data = diagnostic.to_json(self._report) if path.lower().endswith(".json") else self._report_text
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(data)
        except OSError as exc:
            alert(self.winfo_toplevel(), tr("Erreur"),
                  tr("Enregistrement impossible : {e}", e=str(exc)), "danger")
            return
        self.app.notify(tr("Rapport enregistré."), "ok", page="support")

    # ------------------------------------------------------------------ e-mail
    def _compose(self) -> None:
        desc = self.desc.get("1.0", "end").strip()
        body = desc
        if self.attach.get():
            if not self._report_text:
                # générer d'abord pour pouvoir joindre
                if not risk_confirm(self, self.app, "support_report", "on"):
                    return
                try:
                    report, names = collect_report(self.app)
                    self._report = report
                    self._report_text = diagnostic.render_text(report, component_names=names)
                    self._set_preview(self._report_text)
                    self.btn_copy.state(["!disabled"])
                    self.btn_save.state(["!disabled"])
                except Exception as exc:  # noqa: BLE001
                    alert(self.winfo_toplevel(), tr("Erreur"),
                          tr("Impossible de générer le rapport : {e}", e=str(exc)), "danger")
                    return
            body = (desc + "\n\n" if desc else "") + \
                tr("--- Rapport de diagnostic (anonymisé) ---") + "\n" + self._report_text
        subject = tr("SecSuite — demande d'assistance")
        url = "mailto:?subject=" + urllib.parse.quote(subject) + "&body=" + urllib.parse.quote(body)
        try:
            webbrowser.open(url)
        except Exception as exc:  # noqa: BLE001
            alert(self.winfo_toplevel(), tr("Erreur"),
                  tr("Impossible d'ouvrir la messagerie : {e}", e=str(exc)), "danger")
