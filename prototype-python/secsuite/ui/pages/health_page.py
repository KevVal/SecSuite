"""Page « Santé de la suite » : auto-diagnostic de l'état des protections et des prérequis externes.

Agrège l'état réel (protections actives, référence d'intégrité, mises à jour) via system/health.py et les
prérequis (Npcap, YARA, clés API…) via system/prereqs.py. Chaque ligne a un indicateur et, si une action est
possible, un bouton qui ouvre la bonne page. Le bandeau global résume le niveau (le pire des items).
"""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk

from ...fim import monitor as fim_monitor
from ...i18n import tr
from ...scanner.schedule import Schedule
from ...system import health, prereqs
from ...updater import settings as upd_settings
from .. import theme as T
from ..widgets import Card, ScrollFrame, label, page_header, status_pill

_STATUS_PILL = {"ok": ("Actif", "ok"), "info": ("Facultatif", "info"),
                "warn": ("À activer", "warn"), "danger": ("Problème", "danger")}
_GLOBAL = {"ok": ("Tout est en ordre", "ok"), "info": ("Tout est en ordre", "ok"),
           "warn": ("Quelques points à vérifier", "warn"), "danger": ("Action requise", "danger")}


class HealthPage(tk.Frame):
    def __init__(self, master, app):
        super().__init__(master, bg=T.BG)
        self.app = app
        scroll = ScrollFrame(self, bg=T.BG)
        scroll.pack(fill="both", expand=True)
        self._body = scroll.inner

        page_header(self._body, tr("Santé de la suite"),
                    tr("Vue d'ensemble de vos protections et des composants requis.")).pack(fill="x", pady=(0, 16))

        self.banner = Card(self._body, padding=16)
        self.banner.pack(fill="x", pady=(0, 12))
        self.banner_lbl = label(self.banner.body, "", 13, "bold")
        self.banner_lbl.pack(anchor="w")
        self.banner_sub = label(self.banner.body, "", 10, fg=T.MUTED)
        self.banner_sub.pack(anchor="w", pady=(4, 0))
        brow = tk.Frame(self.banner.body, bg=T.SURFACE)
        brow.pack(anchor="w", pady=(10, 0))
        ttk.Button(brow, text=tr("Actualiser"), style="Ghost.TButton",
                   command=self.refresh).pack(side="left")
        ttk.Button(brow, text=tr("Rapport de diagnostic…"), style="Ghost.TButton",
                   command=lambda: self.app.navigate("support")).pack(side="left", padx=8)

        self.prot_card = Card(self._body, padding=16)
        self.prot_card.pack(fill="x", pady=(0, 12))
        label(self.prot_card.body, tr("Protections"), 12, "bold").pack(anchor="w", pady=(0, 8))
        self.prot_rows = tk.Frame(self.prot_card.body, bg=T.SURFACE)
        self.prot_rows.pack(fill="x")

        self.prereq_card = Card(self._body, padding=16)
        self.prereq_card.pack(fill="x")
        label(self.prereq_card.body, tr("Composants externes"), 12, "bold").pack(anchor="w", pady=(0, 8))
        self.prereq_rows = tk.Frame(self.prereq_card.body, bg=T.SURFACE)
        self.prereq_rows.pack(fill="x")

        self.refresh()

    # ------------------------------------------------------------------ données
    def _facts(self) -> health.HealthFacts:
        p = self.app.state.prefs
        try:
            sched_on = Schedule.from_dict(p.get("scan_schedule")).enabled
        except Exception:  # noqa: BLE001
            sched_on = False
        return health.HealthFacts(
            realtime=self.app.realtime_running(),
            threat_monitor=bool(p.get("threat_monitor", True)),
            removable_autoscan=bool(p.get("removable_autoscan", True)),
            default_deny=self.app.default_deny_policy().enabled,
            schedule_enabled=bool(sched_on),
            fim_baseline=fim_monitor.has_baseline(),
            auto_update_enabled=bool(p.get("auto_update", True)),
            auto_update_configured=upd_settings.is_configured(),
            updates_available=getattr(self.app, "_update_available", None) is not None,
        )

    def on_show(self, **_):
        self.refresh()

    def refresh(self) -> None:
        items = health.evaluate_protections(self._facts())
        prereq_status = prereqs.check_all()
        # Niveau global : pire des protections + un prérequis requis manquant = warn.
        level = health.overall(items)
        if any(s.state == "missing" for s in prereq_status):
            level = health.worse("warn", level)
        title, state = _GLOBAL.get(level, _GLOBAL["ok"])
        self.banner_lbl.configure(text=tr(title), fg=T.STATUS_COLORS.get(state, T.TEXT))
        counts = health.summary_counts(items)
        self.banner_sub.configure(text=tr("{a} protection(s) active(s), {w} à activer, {m} composant(s) manquant(s).",
                                          a=counts.get("ok", 0), w=counts.get("warn", 0),
                                          m=sum(1 for s in prereq_status if s.state == "missing")))

        for w in self.prot_rows.winfo_children():
            w.destroy()
        for it in items:
            self._row(self.prot_rows, _STATUS_PILL.get(it.status, ("", "muted")), tr(it.label), it.detail,
                      nav=it.nav, action=tr("Ouvrir"))

        for w in self.prereq_rows.winfo_children():
            w.destroy()
        for s in prereq_status:
            if s.state == "found":
                pill = (tr("Installé"), "ok")
                detail = s.detail or tr("Présent.")
                nav = ""
            elif s.state == "optional":
                pill = (tr("Facultatif"), "info")
                detail = tr("Absent (facultatif) — {f}", f=s.prereq.feature)
                nav = "guides"
            else:
                pill = (tr("Manquant"), "warn")
                detail = tr("Requis pour : {f}", f=s.prereq.feature)
                nav = "guides"
            self._row(self.prereq_rows, pill, s.prereq.name, detail,
                      nav=nav, action=tr("Guide") if nav else "")

    # ------------------------------------------------------------------ rendu
    def _row(self, parent, pill, title: str, detail: str, nav: str = "", action: str = "") -> None:
        row = tk.Frame(parent, bg=T.SURFACE)
        row.pack(fill="x", pady=3)
        txt, state = pill
        p = status_pill(row, txt, state)
        p.pack(side="left")
        if nav and action:
            ttk.Button(row, text=action, style="Ghost.TButton",
                       command=lambda k=nav: self._open(k)).pack(side="right")
        box = tk.Frame(row, bg=T.SURFACE)
        box.pack(side="left", fill="x", expand=True, padx=12)
        label(box, title, 10, "bold").pack(anchor="w")
        if detail:
            label(box, detail, 9, fg=T.MUTED, wraplength=640, justify="left").pack(anchor="w")

    def _open(self, nav: str) -> None:
        try:
            self.app.navigate(nav)
        except Exception:  # noqa: BLE001 — une page indisponible ne doit pas planter la vue
            pass
