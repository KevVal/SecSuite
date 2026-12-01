"""Fenêtre « Analyse approfondie » : rapport de secsuite.scanner.deep (rien n'est exécuté).

Onglets : constats (expliqués en clair), fichiers examinés (contenu des archives), indicateurs (URL,
domaines, IP, webhooks). Actions : surveiller l'exécution (Analyse du trafic), lancer dans Windows
Sandbox (ou l'activer), mettre en quarantaine, exporter le rapport.
"""

from __future__ import annotations

import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, ttk

from .. import config
from ..i18n import tr
from ..pcinfo.inventory import fmt_bytes
from ..scanner import deep
from ..system import sandbox
from ..system.elevated import ElevationCancelled
from . import theme as T
from .elevate import admin_call
from .widgets import Tabs, alert, confirm, label, make_tree, run_in_background, status_pill

SEV_STATE = {"critical": "danger", "high": "danger", "medium": "warn", "low": "info", "info": "off"}
SEV_TAG = {"critical": "danger", "high": "danger", "medium": "warn", "low": "info", "info": "muted"}


def pick_and_analyze(parent, app) -> None:
    path = filedialog.askopenfilename(parent=parent, title=tr("Fichier ou archive à analyser en profondeur"))
    if path:
        DeepReportWindow(parent, app, Path(path))


class DeepReportWindow(tk.Toplevel):
    def __init__(self, master, app, path: Path):
        super().__init__(master)
        self.app, self.path, self.report = app, Path(path), None
        self.title(tr("Analyse approfondie — {name}", name=self.path.name))
        self.configure(bg=T.BG)
        self.geometry("1150x760")
        head = tk.Frame(self, bg=T.BG)
        head.pack(fill="x", padx=18, pady=(16, 6))
        label(head, self.path.name, 15, "bold", bg=T.BG).pack(side="left")
        self.pill = tk.Frame(head, bg=T.BG)
        self.pill.pack(side="left", padx=12)
        self.verdict = label(self, tr("Analyse en cours… (le fichier n'est pas exécuté)"), 10, fg=T.MUTED, bg=T.BG,
                             anchor="w", justify="left", wraplength=1100)
        self.verdict.pack(fill="x", padx=18)

        actions = tk.Frame(self, bg=T.BG)
        actions.pack(fill="x", padx=18, pady=(10, 8))
        ttk.Button(actions, text=tr("Surveiller son exécution"), style="Accent.TButton",
                   command=self.watch).pack(side="left")
        ttk.Button(actions, text=tr("Analyser en sandbox…"), style="Accent.TButton",
                   command=self.sandbox_observe).pack(side="left", padx=(8, 0))
        self.sandbox_btn = ttk.Button(actions, style="Ghost.TButton", command=self.sandbox)
        self.sandbox_btn.pack(side="left", padx=8)
        self.sb_net = tk.BooleanVar(value=False)
        self.sb_auto = tk.BooleanVar(value=False)
        ttk.Checkbutton(actions, text=tr("Réseau dans la Sandbox"), variable=self.sb_net,
                        style="Bg.TCheckbutton").pack(side="left")
        ttk.Checkbutton(actions, text=tr("Lancer automatiquement"), variable=self.sb_auto,
                        style="Bg.TCheckbutton").pack(side="left", padx=(8, 0))
        ttk.Button(actions, text=tr("Exporter le rapport…"), style="Ghost.TButton", command=self.export).pack(side="right")
        ttk.Button(actions, text=tr("Mettre en quarantaine"), style="Stop.TButton",
                   command=self.quarantine).pack(side="right", padx=8)
        self._sandbox_label()

        self.tabs = Tabs(self)
        self.tabs.pack(fill="both", expand=True, padx=18, pady=(4, 16))
        f = self.tabs.add("findings", tr("Constats"))
        pw = ttk.PanedWindow(f, orient="vertical")
        pw.pack(fill="both", expand=True)
        top = tk.Frame(pw, bg=T.SURFACE)
        self.ftree = make_tree(top, [("sev", tr("GRAVITÉ"), 110, False), ("title", tr("CONSTAT"), 380, False),
                                     ("path", tr("FICHIER"), 520, True)])
        self.ftree.bind("<<TreeviewSelect>>", lambda e: self._show_finding())
        pw.add(top, weight=3)
        bottom = tk.Frame(pw, bg=T.SURFACE)
        self.detail = tk.Text(bottom, height=7, bg=T.SURFACE, fg=T.TEXT, relief="flat", wrap="word", font=T.font(10),
                              padx=12, pady=10)
        self.detail.pack(fill="both", expand=True)
        self.detail.tag_configure("ev", font=("Consolas", 9), foreground=T.WARN)
        self.detail.configure(state="disabled")
        pw.add(bottom, weight=1)
        self.etree = make_tree(self.tabs.add("files", tr("Fichiers examinés")), [
            ("path", tr("FICHIER"), 560, True), ("kind", tr("TYPE"), 80, False), ("size", tr("TAILLE"), 90, False),
            ("n", tr("CONSTATS"), 90, False), ("sha", "SHA-256", 300, False)])
        self.itree = make_tree(self.tabs.add("iocs", tr("Indicateurs")), [("kind", tr("TYPE"), 160, False),
                                                                           ("value", tr("VALEUR"), 800, True)])
        self.itree.bind("<Double-1>", lambda e: self._copy_ioc())
        run_in_background(self, lambda: deep.analyze(self.path), self._fill)

    # ------------------------------------------------------------------ affichage
    def _fill(self, rep):
        if isinstance(rep, Exception):
            self.verdict.configure(text=tr("Analyse impossible : {e}", e=rep), fg=T.DANGER)
            return
        self.report = rep
        state, msg = rep.verdict()
        for w in self.pill.winfo_children():
            w.destroy()
        status_pill(self.pill, tr(deep.SEV_LABELS[rep.severity]) if rep.findings else tr("Aucun indice"),
                    state, bg=T.BG).pack()
        self.verdict.configure(text=msg + "  ·  " + tr("{n} fichier(s) examiné(s)", n=len(rep.entries))
                               + ("\n" + "  ".join(rep.notes[:-1]) if len(rep.notes) > 1 else ""),
                               fg=T.STATUS_COLORS[state] if state != "ok" else T.TEXT)
        self._findings = rep.findings
        for i, f in enumerate(self._findings):
            self.ftree.insert("", "end", iid=str(i), values=(tr(deep.SEV_LABELS[f.severity]), f.title, f.path),
                              tags=(SEV_TAG[f.severity],))
        for e in rep.entries:
            self.etree.insert("", "end", values=(e.path, e.kind, fmt_bytes(e.size), len(e.findings) or "", e.sha256),
                              tags=(SEV_TAG[max((x.severity for x in e.findings), key=deep.SEVERITIES.index)],)
                              if e.findings else ())
        for kind, values in sorted(rep.iocs.items()):
            for v in sorted(values):
                self.itree.insert("", "end", values=(tr(kind), v))
        if self._findings:
            self.ftree.selection_set("0")

    def _show_finding(self):
        sel = self.ftree.selection()
        if not sel:
            return
        f = self._findings[int(sel[0])]
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("end", f.title + "\n\n")
        self.detail.insert("end", f.explanation + "\n")
        if f.evidence:
            self.detail.insert("end", "\n" + tr("Extrait :") + " ")
            self.detail.insert("end", f.evidence, "ev")
        self.detail.configure(state="disabled")

    def _copy_ioc(self):
        sel = self.itree.selection()
        if sel:
            self.clipboard_clear()
            self.clipboard_append(self.itree.item(sel[0], "values")[1])
            self.app.toast(tr("Copié"))

    # ------------------------------------------------------------------ actions
    def watch(self):
        traffic = getattr(self.app, "pages", {}).get("traffic")
        if traffic is None:
            return
        panel = traffic.watch_panel
        if traffic.watch:
            return alert(self, tr("Surveiller un programme"), tr("Arrêtez d'abord la surveillance en cours."), "warn")
        panel.set_file(str(self.path))
        self.app.navigate("traffic")
        traffic.tabs.select("watch")
        self.app.show()

    def sandbox_observe(self):
        """Exécution observée avec rapport (Windows Sandbox ou AppContainer) : ui/sandbox_dialog.py."""
        from .sandbox_dialog import SandboxDialog
        SandboxDialog(self, self.app, self.path, on_quarantine=self.quarantine)

    def _sandbox_label(self):
        self.sandbox_btn.configure(text=tr("Lancer dans Windows Sandbox") if sandbox.available()
                                   else tr("Activer Windows Sandbox"))

    def sandbox(self):
        if not sandbox.available():
            if not confirm(self, tr("Activer Windows Sandbox"),
                           tr("Windows Sandbox va être activé (invite UAC, quelques minutes). Il faut Windows Pro et la "
                              "virtualisation activée dans le BIOS. Un redémarrage sera nécessaire.")):
                return

            def done(res):
                if isinstance(res, ElevationCancelled):
                    return self.app.toast(tr("Élévation annulée"), "warn")
                if isinstance(res, Exception):
                    return alert(self, tr("Activer Windows Sandbox"), str(res), "danger")
                alert(self, tr("Activer Windows Sandbox"), tr("Windows Sandbox est activé : redémarrez le PC pour "
                                                              "pouvoir l'utiliser."), "ok")
            self.app.toast(tr("Activation de Windows Sandbox…"), "info")
            admin_call(self, "enable-sandbox", {}, lambda: __import__("subprocess").run(sandbox.ENABLE_CMD, check=True), done)
            return
        try:
            sandbox.launch(self.path, networking=self.sb_net.get(), autorun=self.sb_auto.get())
            self.app.toast(tr("Windows Sandbox démarre : le fichier est sur son Bureau, dossier « Analyse »"), "info")
        except OSError as exc:
            alert(self, tr("Windows Sandbox"), str(exc), "danger")

    def quarantine(self):
        if not confirm(self, tr("Mettre en quarantaine"), tr("Déplacer « {name} » en quarantaine (chiffré, restaurable) ?",
                                                            name=self.path.name), danger=True):
            return
        from ..quarantine import Quarantine, QuarantineError
        try:
            reason = self.report.findings[0].title if self.report and self.report.findings else tr("Analyse approfondie")
            Quarantine(config.quarantine_dir()).add(self.path, reason, tr("Analyse approfondie"))
            self.app.toast(tr("{name} mis en quarantaine", name=self.path.name))
            self.destroy()
        except (QuarantineError, OSError) as exc:
            alert(self, tr("Mettre en quarantaine"), str(exc), "danger")

    def export(self):
        if not self.report:
            return
        path = filedialog.asksaveasfilename(parent=self, defaultextension=".txt",
                                            initialfile=f"analyse-{self.path.stem}-{time.strftime('%Y%m%d-%H%M%S')}.txt",
                                            filetypes=[(tr("Texte"), "*.txt")])
        if path:
            Path(path).write_text("\n".join(self.report.to_text()), encoding="utf-8")
            self.app.toast(tr("Rapport enregistré"))
