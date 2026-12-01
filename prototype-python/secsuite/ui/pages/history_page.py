"""Page « Historique » : liste des rapports d'analyse (menu déroulant par date, style Notes de version) et
rendu formaté du rapport sélectionné. La logique (sauvegarde, liste, format strict) vit dans
secsuite.scanner.history (sans Tk). Cette page n'apparaît dans le menu qu'une fois la 1re analyse terminée.
"""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk

from ... import config
from ...scanner import history
from ...i18n import tr
from .. import theme as T
from ..widgets import Card, label, page_header


class HistoryPage(tk.Frame):
    def __init__(self, master, app):
        super().__init__(master, bg=T.BG)
        self.app = app
        page_header(self, tr("Historique des analyses"),
                    tr("Consultez le rapport de chaque analyse passée.")).pack(fill="x", pady=(0, 16))

        bar = Card(self, padding=14)
        bar.pack(fill="x", pady=(0, 12))
        row = tk.Frame(bar.body, bg=T.SURFACE)
        row.pack(fill="x")
        label(row, tr("Rapport"), 10, "bold").pack(side="left", padx=(0, 10))
        self.choice = tk.StringVar()
        self.combo = ttk.Combobox(row, textvariable=self.choice, state="readonly", width=42)
        self.combo.pack(side="left")
        self.combo.bind("<<ComboboxSelected>>", lambda e: self._render())

        card = Card(self, padding=0)
        card.pack(fill="both", expand=True)
        self.text = tk.Text(card.body, bg=T.SURFACE, fg=T.TEXT, bd=0, wrap="word", padx=16, pady=14,
                            font=("Consolas", 10), height=18, state="disabled")
        self.text.pack(fill="both", expand=True)
        self.text.tag_configure("h1", font=T.font(13, "bold"), foreground=T.TEXT, spacing3=10)
        self.text.tag_configure("threat", foreground=T.DANGER, spacing1=2)
        self.text.tag_configure("clean", foreground=T.OK)
        self._metas: list[history.ReportMeta] = []

    def on_show(self, **_):
        self._metas = history.list_reports(config.reports_dir())
        values = [m.label() + ("   " + tr("· {n} menace(s)", n=m.threats) if m.threats else "") for m in self._metas]
        self.combo.configure(values=values)
        if values:
            self.combo.current(0)
            self._render()
        else:
            self._show_text(tr("Aucun rapport pour le moment."), "clean")

    def _render(self):
        idx = self.combo.current()
        if idx < 0 or idx >= len(self._metas):
            return
        try:
            report = history.load(self._metas[idx].path)
        except (OSError, ValueError):
            return self._show_text(tr("Rapport illisible."), "threat")
        self.text.configure(state="normal")
        self.text.delete("1.0", "end")
        self.text.insert("end", report.header() + "\n\n", "h1")
        if report.threats:
            for line in report.threat_lines():
                self.text.insert("end", line + "\n", "threat")
        else:
            self.text.insert("end", tr("Aucune menace détectée."), "clean")
        self.text.configure(state="disabled")
        self.text.yview_moveto(0)

    def _show_text(self, msg: str, tag: str):
        self.text.configure(state="normal")
        self.text.delete("1.0", "end")
        self.text.insert("end", msg, tag)
        self.text.configure(state="disabled")
