"""Fenêtre « Analyser en sandbox » : choix du moteur, observation en direct, rapport et verdict.

Logique : secsuite.sandbox (sans Tk). Ici : vérifications préalables (analyse antivirus, invite de risque),
fil d'exécution, journal, enregistrement du rapport dans data_dir/sandbox/rapports.
"""

from __future__ import annotations

import os
import queue
import threading
import tkinter as tk
from pathlib import Path
from tkinter import ttk
from typing import Callable

from ..config import data_dir
from ..i18n import tr
from ..sandbox import guest
from ..sandbox.report import Report, build_report, describe, save_report
from ..scanner import Verdict
from ..system import sandbox as wsb_basic
from . import theme as T
from .risk import risk_confirm
from .widgets import alert, label, run_in_background, status_pill

DURATIONS = (30, 60, 120, 300)
SEV_STATE = {"critical": "danger", "high": "danger", "medium": "warn", "info": "info"}


def reports_dir() -> Path:
    return data_dir() / "sandbox" / "rapports"


class SandboxDialog(tk.Toplevel):
    def __init__(self, master, app, path: str | os.PathLike, on_quarantine: Callable[[], None] | None = None,
                 on_close: Callable[[], None] | None = None):
        super().__init__(master)
        self.app, self.path, self.on_quarantine, self.on_close = app, Path(path), on_quarantine, on_close
        self.title(tr("Analyser en sandbox"))
        self.configure(bg=T.SURFACE)
        self.geometry("880x640")
        self.minsize(760, 520)
        self.events: queue.Queue = queue.Queue()
        self.stop = threading.Event()
        self.running = False
        self.session: guest.WsbSession | None = None
        self.scan_verdict: Verdict | None = None
        self._shown = 0
        self.protocol("WM_DELETE_WINDOW", self.close)

        body = tk.Frame(self, bg=T.SURFACE)
        body.pack(fill="both", expand=True, padx=22, pady=18)
        label(body, tr("Analyser en sandbox"), 14, "bold").pack(anchor="w")
        label(body, str(self.path), 9, fg=T.MUTED, anchor="w").pack(fill="x", pady=(2, 10))

        self.engine = tk.StringVar(value="wsb" if wsb_basic.available() else "ac")
        opts = tk.Frame(body, bg=T.SURFACE)
        opts.pack(fill="x")
        self.rb_wsb = ttk.Radiobutton(opts, value="wsb", variable=self.engine, command=self._sync,
                                      text=tr("Windows Sandbox — machine virtuelle jetable (recommandé)"))
        self.rb_wsb.pack(anchor="w")
        self.rb_ac = ttk.Radiobutton(opts, value="ac", variable=self.engine, command=self._sync,
                                     text=tr("Exécution restreinte sur ce PC (AppContainer, léger)"))
        self.rb_ac.pack(anchor="w", pady=(2, 0))
        self.hint = label(body, "", 9, fg=T.MUTED, wraplength=820, justify="left", anchor="w")
        self.hint.pack(fill="x", pady=(6, 6))

        row = tk.Frame(body, bg=T.SURFACE)
        row.pack(fill="x")
        label(row, tr("Durée d'observation"), 9, fg=T.MUTED).pack(side="left")
        self.duration = ttk.Combobox(row, values=[f"{d} s" for d in DURATIONS], width=8, state="readonly")
        self.duration.current(1)
        self.duration.pack(side="left", padx=(8, 18))
        self.net = tk.BooleanVar(value=False)
        self.cb_net = ttk.Checkbutton(row, text=tr("Autoriser le réseau dans la Windows Sandbox (pour observer les "
                                                   "connexions)"), variable=self.net)
        self.cb_net.pack(side="left")
        self.start_btn = ttk.Button(row, text=tr("Lancer l'analyse"), style="Start.TButton", command=self.start)
        self.start_btn.pack(side="right")

        top = tk.Frame(body, bg=T.SURFACE)
        top.pack(fill="x", pady=(12, 4))
        self.pill = tk.Frame(top, bg=T.SURFACE)
        self.pill.pack(side="left")
        self.verdict = label(top, "", 10, wraplength=640, justify="left", anchor="w")
        self.verdict.pack(side="left", fill="x", expand=True, padx=10)

        self.findings = tk.Text(body, height=6, bg=T.SURFACE_2, fg=T.TEXT, relief="flat", wrap="word", font=T.font(9))
        self.findings.pack(fill="x", pady=(4, 6))
        for sev, st in SEV_STATE.items():
            self.findings.tag_configure(sev, foreground=T.STATUS_COLORS[st])
        self.log = tk.Text(body, bg=T.SURFACE_2, fg=T.MUTED, relief="flat", wrap="none", font=("Consolas", 9))
        self.log.pack(fill="both", expand=True)

        btns = tk.Frame(body, bg=T.SURFACE)
        btns.pack(fill="x", pady=(10, 0))
        ttk.Button(btns, text=tr("Fermer"), style="Ghost.TButton", command=self.close).pack(side="right")
        self.q_btn = ttk.Button(btns, text=tr("Mettre en quarantaine"), style="Danger.TButton",
                                command=self._quarantine)
        if on_quarantine:
            self.q_btn.pack(side="right", padx=8)
        ttk.Button(btns, text=tr("Dossier des rapports"), style="Ghost.TButton",
                   command=lambda: os.startfile(str(reports_dir()))).pack(side="left")   # type: ignore[attr-defined]
        self.finish_btn = ttk.Button(btns, text=tr("Terminer l'observation"), style="Stop.TButton", command=self.finish)

        self._precheck()
        self._sync()
        self.transient(master.winfo_toplevel())
        self.after(150, self._poll)

    # ----------------------------------------------------------------------- préparation
    def _precheck(self):
        """Analyse antivirus d'abord : une menace connue n'est jamais exécutée sur ce PC (AppContainer)."""
        from ..cli import build_scanner

        def done(res):
            if isinstance(res, Exception):
                return
            self.scan_verdict = res.verdict
            if res.verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS):
                self._line(tr("Analyse antivirus : {v} ({src}) — exécution sur ce PC refusée.", v=res.verdict.value,
                              src=res.source))
                if self.engine.get() == "ac":
                    self.engine.set("wsb")
            self._sync()
        run_in_background(self, lambda: build_scanner(use_vt=False).scan_file(self.path), done)

    def _sync(self):
        wsb_ok = wsb_basic.available()
        threat = self.scan_verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS)
        self.rb_wsb.state(["!disabled"] if wsb_ok else ["disabled"])
        self.rb_ac.state(["disabled"] if threat else ["!disabled"])
        if self.engine.get() == "wsb":
            self.cb_net.state(["!disabled"])
            self.hint.configure(text=tr("Un Windows vierge démarre dans une petite machine virtuelle ; seule une COPIE du "
                                        "fichier y est déposée, en lecture seule. Un script observe processus, "
                                        "connexions, fichiers, démarrage automatique, tâches et services, puis la VM est "
                                        "effacée à sa fermeture.") if wsb_ok else
                                tr("Windows Sandbox n'est pas activé (analyse approfondie → « Activer Windows Sandbox », "
                                   "Windows Pro requis)."))
        else:
            self.cb_net.state(["disabled"])
            self.hint.configure(text=tr("Le programme tourne sur CE PC, dans un conteneur Windows sans réseau ni accès à "
                                        "vos fichiers personnels, limité en processus et en mémoire, puis tout est arrêté "
                                        "et effacé. Moins isolé qu'une machine virtuelle : réservé aux fichiers non "
                                        "détectés comme menaces. Types : .exe, .bat, .cmd, .ps1, .vbs, .js."))

    # ----------------------------------------------------------------------- exécution
    def _seconds(self) -> int:
        return DURATIONS[max(0, self.duration.current())]

    def start(self):
        if self.running:
            return
        engine = self.engine.get()
        if engine == "ac" and self.scan_verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS):
            return alert(self, tr("Analyser en sandbox"), tr("Ce fichier est détecté comme menace : il ne sera pas "
                                                             "exécuté sur ce PC. Utilisez Windows Sandbox."), "warn")
        if not risk_confirm(self, self.app, "sandbox_wsb" if engine == "wsb" else "sandbox_ac", "on"):
            return
        self.running = True
        self.stop.clear()
        self.start_btn.state(["disabled"])
        self.log.delete("1.0", "end")
        self.findings.delete("1.0", "end")
        self._shown = 0
        self._set_verdict("info", tr("Observation en cours…"), "")
        if engine == "ac":
            from ..sandbox import appcontainer
            self.finish_btn.pack(side="right", padx=8)

            def work():
                return appcontainer.run(self.path, self._seconds(), on_event=lambda e: self.events.put(("event", e)),
                                        stop=self.stop)
            run_in_background(self, work, self._done)
        else:
            try:
                self.session = guest.prepare(self.path, self._seconds(), self.net.get())
                guest.launch(self.session)
            except OSError as exc:
                self.running = False
                self.start_btn.state(["!disabled"])
                if self.session:
                    self.session.cleanup()
                    self.session = None
                return alert(self, tr("Windows Sandbox"), str(exc), "danger")
            self.finish_btn.pack(side="right", padx=8)
            self._line(tr("Windows Sandbox démarre (environ 30 s). L'observation dure {s} s ; fermez ensuite la "
                          "fenêtre de la Sandbox.", s=self.session.seconds))

    def _poll(self):
        try:
            while True:
                kind, data = self.events.get_nowait()
                if kind == "event":
                    self._line(describe(data))
        except queue.Empty:
            pass
        if self.running and self.session is not None:
            events, _ = self.session.collect()
            for e in events[self._shown:]:
                self._line(describe(e))
            self._shown = len(events)
            if self.session.finished:
                self.finish()
        try:
            self.after(700 if self.session else 200, self._poll)
        except tk.TclError:
            pass

    def finish(self):
        if not self.running:
            return
        if self.session is None:          # AppContainer : on demande l'arrêt, le fil rend le rapport
            self.stop.set()
            return
        events, truncated = self.session.collect()
        rep = build_report("windows-sandbox", str(self.path), events, self.session.started, truncated)
        if not self.session.finished:
            rep.findings.append(_finding("medium", tr("Le script de surveillance ne s'est pas terminé (Sandbox fermée "
                                                      "trop tôt, ou programme qui l'a arrêté) : rapport partiel.")))
        self.session.cleanup()
        self.session = None
        self._done(rep)

    def _done(self, rep):
        self.running = False
        self.start_btn.state(["!disabled"])
        self.finish_btn.pack_forget()
        if isinstance(rep, Exception):
            self._set_verdict("danger", tr("Analyse impossible"), str(rep))
            return
        self.report: Report = rep
        state, text = rep.verdict()
        try:
            saved = save_report(rep, reports_dir())
            self._line(tr("Rapport enregistré : {p}", p=saved))
        except OSError:
            pass
        self._set_verdict(state, text, "")
        self.findings.delete("1.0", "end")
        for f in rep.findings or []:
            self.findings.insert("end", f"● {f.title}" + (f" — {f.detail}" if f.detail else "") + "\n", f.severity)
        if not rep.findings:
            self.findings.insert("end", tr("Aucun comportement notable."))
        self.app.notify(tr("Sandbox : {v}", v=text), state if state != "ok" else "info", page="scan")

    # ----------------------------------------------------------------------- affichage
    def _set_verdict(self, state: str, text: str, detail: str):
        for w in self.pill.winfo_children():
            w.destroy()
        labels = {"ok": tr("Rien de notable"), "warn": tr("Suspect"), "danger": tr("Malveillant probable"),
                  "info": tr("En cours")}
        status_pill(self.pill, labels.get(state, state), state).pack()
        self.verdict.configure(text=text + (f"\n{detail}" if detail else ""))

    def _line(self, text: str):
        self.log.insert("end", text + "\n")
        self.log.see("end")

    def _quarantine(self):
        if self.on_quarantine:
            self.on_quarantine()
            self.close()

    def close(self):
        if self.running and self.session is None:
            self.stop.set()            # AppContainer : arrêt et nettoyage par le fil
        if self.session is not None:   # Windows Sandbox : la VM reste ouverte, on retire nos fichiers à sa fermeture
            self.session = None
        if self.on_close:
            self.on_close()
        self.destroy()


def _finding(sev: str, title: str):
    from ..sandbox.report import Finding
    return Finding(sev, title)
