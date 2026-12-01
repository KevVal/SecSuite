"""Page « Protection temps réel » : surveille les NOUVEAUX processus et les analyse à la volée.

Avant le pilote minifilter (Phase 4), on ne bloque pas l'exécution au niveau noyau : on détecte à la volée
(réutilise le moteur d'analyse) et on propose la réaction (terminer le processus). Source ETW (administrateur)
ou sondage (sans admin, repli automatique). Le service tourne en arrière-plan ; cette page l'active et montre le
journal.
"""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk

from ...scanner.engine import Verdict
from ...i18n import tr
from .. import theme as T
from ..elevate import admin_call, describe_error, is_cancel
from ..risk import risk_confirm
from ..widgets import Card, alert, label, make_tree, page_header, set_toggle, status_pill

_VERDICT_LABEL = {
    Verdict.MALICIOUS.value: ("Menace", "danger"),
    Verdict.SUSPICIOUS.value: ("Suspect", "warn"),
    Verdict.UNKNOWN.value: ("Inconnu", "muted"),
    Verdict.CLEAN.value: ("Sain", "ok"),
    Verdict.WHITELISTED.value: ("Autorisé", "info"),
    Verdict.LOCKED.value: ("Verrouillé", "muted"),
    Verdict.ERROR.value: ("Erreur", "muted"),
}


class RealtimePage(tk.Frame):
    def __init__(self, master, app):
        super().__init__(master, bg=T.BG)
        self.app = app
        page_header(self, tr("Protection en temps réel"),
                    tr("Analyse chaque nouveau programme au moment où il démarre.")).pack(fill="x", pady=(0, 16))

        head = Card(self, padding=16)
        head.pack(fill="x", pady=(0, 12))
        row = tk.Frame(head.body, bg=T.SURFACE)
        row.pack(fill="x")
        label(row, tr("Surveillance des processus"), 12, "bold").pack(side="left")
        self.pill = tk.Frame(row, bg=T.SURFACE)
        self.pill.pack(side="left", padx=12)
        self.toggle = ttk.Button(row, command=self._toggle)
        self.toggle.pack(side="right")
        self.etw_var = tk.BooleanVar(value=bool(app.state.prefs.get("realtime_etw", False)))
        ttk.Checkbutton(head.body, text=tr("Utiliser ETW si administrateur (capte même les processus très brefs ; "
                                           "repli automatique sur le sondage)"), variable=self.etw_var,
                        style="TCheckbutton", command=self._save_etw).pack(anchor="w", pady=(10, 0))
        label(head.body, tr("Sans le pilote noyau (Phase 4), l'exécution n'est pas bloquée au niveau système : les "
                            "menaces sont détectées à la volée et vous pouvez terminer le processus."), 9,
              fg=T.MUTED, wraplength=820, justify="left", anchor="w").pack(fill="x", pady=(8, 0))

        card = Card(self, padding=14)
        card.pack(fill="both", expand=True)
        label(card.body, tr("Processus analysés"), 11, "bold").pack(anchor="w", pady=(0, 6))
        self.tree = make_tree(card.body, [("proc", tr("PROCESSUS"), 240, True), ("verdict", tr("VERDICT"), 120, False),
                                          ("pid", tr("PID"), 70, False), ("why", tr("DÉTAILS"), 320, True)], height=12)
        self.tree.tag_configure("danger", foreground=T.DANGER)
        self.tree.tag_configure("warn", foreground=T.WARN)
        self.tree.tag_configure("muted", foreground=T.MUTED)
        btns = tk.Frame(card.body, bg=T.SURFACE)
        btns.pack(fill="x", pady=(8, 0))
        ttk.Button(btns, text=tr("Terminer le processus"), style="Stop.TButton", command=self._terminate).pack(
            side="left")
        ttk.Button(btns, text=tr("Effacer le journal"), style="Ghost.TButton", command=self._clear).pack(
            side="left", padx=8)
        self._rows: dict[str, object] = {}
        self._update_toggle()

    # ------------------------------------------------------------------ état / bascule
    def _update_toggle(self):
        on = self.app.realtime_running()
        set_toggle(self.toggle, on, tr("Activer"), tr("Désactiver"))
        for w in self.pill.winfo_children():
            w.destroy()
        if on:
            mode = self.app.realtime_mode()
            txt = tr("Actif · ETW") if mode == "etw" else tr("Actif · sondage")
            status_pill(self.pill, txt, "ok").pack()
        else:
            status_pill(self.pill, tr("Désactivé"), "off").pack()

    def _toggle(self):
        if self.app.realtime_running():
            if not risk_confirm(self, self.app, "realtime", "off"):
                return
            self.app.stop_realtime()
        else:
            if not risk_confirm(self, self.app, "realtime", "on"):
                return
            self.app.start_realtime()
        self._update_toggle()

    def _save_etw(self):
        self.app.state.set_pref("realtime_etw", bool(self.etw_var.get()))

    def _clear(self):
        self.app.realtime_clear()
        self.tree.delete(*self.tree.get_children())
        self._rows.clear()

    # ------------------------------------------------------------------ journal (poussé par l'app)
    def push(self, verdict):
        """Appelé par l'app (thread Tk) pour ajouter une ligne au journal."""
        if not self.tree.winfo_exists():
            return
        ev = verdict.event
        lbl, tone = _VERDICT_LABEL.get(verdict.verdict, ("—", "muted"))
        tag = tone if tone in ("danger", "warn", "muted") else ""
        iid = f"r{len(self._rows)}"
        self._rows[iid] = verdict
        name = ev.name or (ev.image.rsplit("\\", 1)[-1] if ev.image else str(ev.pid))
        self.tree.insert("", 0, iid=iid, tags=(tag,) if tag else (),
                         values=(name, tr(lbl), ev.pid, " · ".join(verdict.reasons[:4])))
        children = self.tree.get_children()
        if len(children) > 500:
            self.tree.delete(children[-1])

    def on_show(self, **_):
        self._update_toggle()
        # Recharge le journal existant conservé par l'app.
        self.tree.delete(*self.tree.get_children())
        self._rows.clear()
        for v in self.app.realtime_log():
            self.push(v)

    # ------------------------------------------------------------------ action
    def _terminate(self):
        sel = self.tree.selection()
        if not sel or sel[0] not in self._rows:
            return alert(self, tr("Protection temps réel"), tr("Sélectionnez un processus."), "warn")
        ev = self._rows[sel[0]].event

        def done(res):
            if is_cancel(res):
                self.app.toast(tr("Autorisation refusée"), "warn")
            elif isinstance(res, Exception):
                alert(self, tr("Protection temps réel"), describe_error(res)[0], "danger")
            else:
                self.app.toast(tr("Processus terminé"), "ok")

        admin_call(self, "process", {"action": "terminate", "pid": ev.pid, "create_time": ev.create_time},
                   lambda: _terminate_local(ev.pid, ev.create_time), done)


def _terminate_local(pid: int, create_time: float):
    from ...pcinfo import procactions
    procactions.terminate(pid, create_time or None)
    return True
