"""Page « Intégrité système » (FIM) : surveille les points de persistance Windows.

L'utilisateur établit une RÉFÉRENCE (instantané des clés de démarrage, Winlogon, IFEO, hosts) sur un
système qu'il estime sain, puis lance une analyse pour détecter toute altération silencieuse. Lecture
seule : rien n'est modifié dans le registre ni dans les fichiers. L'analyse tourne hors du thread Tk.
"""

from __future__ import annotations

import tkinter as tk

from ...fim import monitor
from ...i18n import tr
from .. import theme as T
from ..widgets import Card, alert, confirm, label, make_tree, page_header, run_in_background, status_pill

_KIND = {
    "added": ("Ajouté", "danger"),
    "removed": ("Supprimé", "warn"),
    "modified": ("Modifié", "danger"),
    "suspect": ("Suspect", "danger"),
}
_SEV_TAG = {"high": "danger", "medium": "warn", "low": "muted"}


def _short(text: str, limit: int = 70) -> str:
    text = (text or "").replace("\n", " ⏎ ")
    return text if len(text) <= limit else text[: limit - 1] + "…"


class FimPage(tk.Frame):
    def __init__(self, master, app):
        super().__init__(master, bg=T.BG)
        self.app = app
        self._snapshot: "dict[str, str] | None" = None
        self._busy = False

        page_header(self, tr("Intégrité système"),
                    tr("Détecte toute modification des points de démarrage et fichiers critiques de Windows."))\
            .pack(fill="x", pady=(0, 16))

        ref = Card(self, padding=16)
        ref.pack(fill="x", pady=(0, 12))
        row = tk.Frame(ref.body, bg=T.SURFACE)
        row.pack(fill="x")
        label(row, tr("Référence d'intégrité"), 12, "bold").pack(side="left")
        self.pill = status_pill(row, tr("Aucune référence"), "muted")
        self.pill.pack(side="left", padx=12)
        label(ref.body,
              tr("La référence est l'état « sain » enregistré. L'analyse compare le système actuel à cette "
                 "référence et signale les écarts. Établissez-la sur un système que vous jugez propre."),
              9, fg=T.MUTED, wraplength=820).pack(anchor="w", pady=(8, 10))
        btns = tk.Frame(ref.body, bg=T.SURFACE)
        btns.pack(fill="x")
        from tkinter import ttk
        self.btn_baseline = ttk.Button(btns, text=tr("Établir la référence"), command=self._set_baseline)
        self.btn_baseline.pack(side="left")
        self.btn_scan = ttk.Button(btns, text=tr("Analyser maintenant"), style="Start.TButton",
                                   command=self._scan)
        self.btn_scan.pack(side="left", padx=8)
        self.btn_accept = ttk.Button(btns, text=tr("Accepter ces changements"), command=self._accept)
        self.btn_accept.pack(side="left")

        res = Card(self, padding=16)
        res.pack(fill="both", expand=True)
        self.summary = label(res.body, tr("Lancez une analyse pour vérifier l'intégrité du système."),
                             11, "bold")
        self.summary.pack(anchor="w", pady=(0, 10))
        self.tree = make_tree(res.body, [
            (tr("Gravité"), tr("Gravité"), 90, False),
            (tr("Action"), tr("Action"), 90, False),
            (tr("Cible"), tr("Cible"), 240, False),
            (tr("Élément"), tr("Élément"), 160, False),
            (tr("Détail"), tr("Détail"), 360, True),
        ], height=12)

        self._refresh_state()

    def on_show(self, **_):
        self._refresh_state()

    # ------------------------------------------------------------------ état
    def _refresh_state(self) -> None:
        has = monitor.has_baseline()
        self.pill.destroy()
        if has:
            self.pill = status_pill(self.pill.master, tr("Référence établie"), "ok")
            self.btn_baseline.configure(text=tr("Mettre à jour la référence"))
        else:
            self.pill = status_pill(self.pill.master, tr("Aucune référence"), "muted")
            self.btn_baseline.configure(text=tr("Établir la référence"))
        self.pill.pack(side="left", padx=12)
        self.btn_scan.state(["!disabled"] if has else ["disabled"])
        self.btn_accept.state(["!disabled"] if (has and self._snapshot is not None) else ["disabled"])

    # -------------------------------------------------------------- référence
    def _set_baseline(self) -> None:
        if self._busy:
            return
        if monitor.has_baseline() and not confirm(
                self.winfo_toplevel(), tr("Remplacer la référence ?"),
                tr("La référence actuelle sera remplacée par l'état présent du système. "
                   "Toute modification déjà en place sera alors considérée comme normale.")):
            return
        self._busy = True
        self.btn_baseline.state(["disabled"])

        def work():
            snap = monitor.take_snapshot()
            monitor.save_baseline(snap)
            return snap

        def done(result):
            self._busy = False
            if isinstance(result, Exception):
                alert(self.winfo_toplevel(), tr("Erreur"),
                      tr("Impossible d'établir la référence : {e}", e=str(result)), "danger")
            else:
                self._snapshot = result
                self.app.notify(tr("Référence d'intégrité établie."), "ok", page="fim")
                for iid in self.tree.get_children():
                    self.tree.delete(iid)
                self.summary.configure(text=tr("Référence enregistrée. Lancez une analyse quand vous voulez."))
            self._refresh_state()

        run_in_background(self, work, done)

    # ---------------------------------------------------------------- analyse
    def _scan(self) -> None:
        if self._busy:
            return
        self._busy = True
        self.btn_scan.state(["disabled"])
        self.summary.configure(text=tr("Analyse en cours…"))

        def work():
            snap, changes = monitor.check()
            warnings = monitor.baseline_warnings(snap)
            return snap, changes, warnings

        def done(result):
            self._busy = False
            self.btn_scan.state(["!disabled"])
            if isinstance(result, Exception):
                self.summary.configure(text=tr("Échec de l'analyse."))
                alert(self.winfo_toplevel(), tr("Erreur"),
                      tr("L'analyse a échoué : {e}", e=str(result)), "danger")
                return
            snap, changes, warnings = result
            self._snapshot = snap
            self._show(changes or [], warnings)
            self._refresh_state()

        run_in_background(self, work, done)

    def _show(self, changes: list, warnings: list) -> None:
        for iid in self.tree.get_children():
            self.tree.delete(iid)
        rows = list(changes) + [w for w in warnings]
        if not rows:
            self.summary.configure(text=tr("Aucun écart : le système est conforme à la référence."))
            self.app.notify(tr("Intégrité système : aucun écart détecté."), "ok", page="fim")
            return
        high = sum(1 for c in rows if c.severity == "high")
        self.summary.configure(
            text=tr("{n} écart(s) détecté(s), dont {h} critique(s).", n=len(rows), h=high))
        for c in rows:
            kind_label, _ = _KIND.get(c.kind, (c.kind, "muted"))
            if c.kind == "modified":
                detail = tr("{a} → {b}", a=_short(c.before, 34), b=_short(c.after, 34))
            elif c.kind == "removed":
                detail = _short(c.before)
            else:
                detail = _short(c.after)
            self.tree.insert("", "end", values=(
                tr(monitor.SEVERITY_LABELS.get(c.severity, c.severity)),
                tr(kind_label), tr(c.label), c.detail, detail),
                tags=(_SEV_TAG.get(c.severity, "muted"),))
        self.app.notify(tr("Intégrité système : {n} écart(s) détecté(s).", n=len(rows)),
                        "danger" if high else "warn", page="fim", system=bool(high))

    # ---------------------------------------------------------------- accepter
    def _accept(self) -> None:
        if self._snapshot is None or self._busy:
            return
        if not confirm(self.winfo_toplevel(), tr("Accepter ces changements ?"),
                       tr("L'état actuel deviendra la nouvelle référence. "
                          "N'acceptez que si vous êtes sûr que ces modifications sont légitimes."),
                       danger=True):
            return
        try:
            monitor.save_baseline(self._snapshot)
        except OSError as exc:
            alert(self.winfo_toplevel(), tr("Erreur"),
                  tr("Enregistrement impossible : {e}", e=str(exc)), "danger")
            return
        for iid in self.tree.get_children():
            self.tree.delete(iid)
        self.summary.configure(text=tr("Référence mise à jour avec l'état actuel."))
        self.app.notify(tr("Nouvelle référence d'intégrité enregistrée."), "ok", page="fim")
        self._refresh_state()
