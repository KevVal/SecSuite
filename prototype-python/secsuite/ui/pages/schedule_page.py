"""Page « Planification » : configuration des analyses automatiques (fréquence, heure, détection d'inactivité,
redémarrage). La logique de déclenchement vit dans secsuite.scanner.schedule (sans Tk) ; cette page ne fait que
lire / écrire la configuration (prefs["scan_schedule"]) et afficher l'état courant que l'app met à jour.
"""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk

from ...scanner import schedule as sched_mod
from ...system import drives as drives_mod
from ...i18n import tr
from .. import theme as T
from ..risk import risk_confirm
from ..widgets import Card, ScrollFrame, alert, label, page_header, status_pill

# Fréquence interne → libellé affiché (clé tr).
FREQ_LABELS = {
    "daily": "Quotidienne", "weekly": "Hebdomadaire", "monthly": "Mensuelle",
    "quarterly": "Trimestrielle", "semiannual": "Semestrielle", "annual": "Annuelle",
}
STATE_LABELS = {
    sched_mod.OFF: ("Planification désactivée", "off"),
    sched_mod.SCHEDULED: ("En attente de la prochaine échéance", "info"),
    sched_mod.WAITING: ("Échéance atteinte : en attente d'inactivité", "warn"),
    sched_mod.COUNTING: ("Décompte d'inactivité en cours", "warn"),
    sched_mod.RUN: ("Analyse en cours de lancement", "ok"),
}


class SchedulePage(tk.Frame):
    def __init__(self, master, app):
        super().__init__(master, bg=T.BG)
        self.app = app
        scroll = ScrollFrame(self, bg=T.BG)
        scroll.pack(fill="both", expand=True)
        body = scroll.inner
        page_header(body, tr("Planification des analyses"),
                    tr("Lancez automatiquement des analyses, avec un mode « détection d'inactivité » qui attend "
                       "que le PC soit au repos.")).pack(fill="x", pady=(0, 16))

        s = sched_mod.Schedule.from_dict(app.state.prefs.get("scan_schedule"))

        # --- État courant ------------------------------------------------------
        head = Card(body, padding=16)
        head.pack(fill="x", pady=(0, 14))
        row = tk.Frame(head.body, bg=T.SURFACE)
        row.pack(fill="x")
        label(row, tr("État"), 11, "bold").pack(side="left")
        self.state_pill = tk.Frame(row, bg=T.SURFACE)
        self.state_pill.pack(side="left", padx=12)
        self.state_detail = label(head.body, "", 9, fg=T.MUTED, anchor="w")
        self.state_detail.pack(fill="x", pady=(8, 0))
        self._set_state(sched_mod.OFF if not s.enabled else sched_mod.SCHEDULED, "")

        # --- Configuration -----------------------------------------------------
        card = Card(body, padding=18)
        card.pack(fill="x")
        label(card.body, tr("Configuration"), 12, "bold").pack(anchor="w", pady=(0, 10))

        self.enabled = tk.BooleanVar(value=s.enabled)
        ttk.Checkbutton(card.body, text=tr("Activer les analyses planifiées"), variable=self.enabled,
                        style="TCheckbutton", command=self._on_enable).pack(anchor="w", pady=(0, 10))

        grid = tk.Frame(card.body, bg=T.SURFACE)
        grid.pack(fill="x", pady=(0, 8))
        label(grid, tr("Fréquence"), 10).grid(row=0, column=0, sticky="w", padx=(0, 10), pady=4)
        self.freq_label = tk.StringVar(value=tr(FREQ_LABELS[s.frequency]))
        self._freq_values = [tr(FREQ_LABELS[f]) for f in sched_mod.FREQUENCIES]
        freq_combo = ttk.Combobox(grid, textvariable=self.freq_label, values=self._freq_values, state="readonly",
                                  width=18)
        freq_combo.grid(row=0, column=1, sticky="w", pady=4)
        freq_combo.bind("<<ComboboxSelected>>", lambda e: self._refresh_day_widget())

        # Choix du jour : jour de semaine (hebdo) ou jour du mois (mensuel et +). Reconstruit selon la fréquence.
        self._weekday_labels = [tr(w) for w in sched_mod.WEEKDAYS]
        self.weekday_var = tk.StringVar(value=self._weekday_labels[s.weekday])
        self.dom_var = tk.StringVar(value=str(s.day_of_month))
        label(grid, tr("Jour"), 10).grid(row=1, column=0, sticky="w", padx=(0, 10), pady=4)
        self.day_holder = tk.Frame(grid, bg=T.SURFACE)
        self.day_holder.grid(row=1, column=1, sticky="w", pady=4)

        label(grid, tr("Heure de déclenchement (HH:MM)"), 10).grid(row=2, column=0, sticky="w", padx=(0, 10), pady=4)
        self.time = tk.StringVar(value=s.time)
        ttk.Entry(grid, textvariable=self.time, width=8).grid(row=2, column=1, sticky="w", pady=4)
        self._refresh_day_widget()

        self.idle_mode = tk.BooleanVar(value=s.idle_mode)
        ttk.Checkbutton(card.body, text=tr("Mode détection d'inactivité (Smart Idle)"), variable=self.idle_mode,
                        style="TCheckbutton").pack(anchor="w", pady=(8, 2))
        label(card.body, tr("À l'heure programmée, l'analyse attend que le PC soit totalement inactif (ni clavier/"
                            "souris, ni jeu plein écran, ni lecture audio/vidéo) pendant la durée ci-dessous avant de "
                            "démarrer. La moindre activité remet le compteur à zéro."), 9, fg=T.MUTED,
              wraplength=820, justify="left", anchor="w").pack(fill="x", pady=(0, 6))
        idle_row = tk.Frame(card.body, bg=T.SURFACE)
        idle_row.pack(fill="x", pady=(0, 10))
        label(idle_row, tr("Durée d'inactivité requise (heures)"), 10).pack(side="left", padx=(0, 10))
        self.idle_hours = tk.StringVar(value=_fmt_hours(s.idle_hours))
        ttk.Entry(idle_row, textvariable=self.idle_hours, width=6).pack(side="left")

        self.reboot = tk.BooleanVar(value=s.reboot_after)
        ttk.Checkbutton(card.body, text=tr("Redémarrer l'ordinateur une fois l'analyse terminée"),
                        variable=self.reboot, style="TCheckbutton").pack(anchor="w", pady=(0, 10))

        # --- Disques à analyser ------------------------------------------------
        label(card.body, tr("Disques à analyser"), 10, "bold").pack(anchor="w", pady=(4, 4))
        self.disk_vars: dict[str, tk.BooleanVar] = {}
        disks_box = tk.Frame(card.body, bg=T.SURFACE)
        disks_box.pack(fill="x", pady=(0, 10))
        fixed = drives_mod.fixed_drives()
        chosen = set(s.disks) if s.disks else None    # None = tous
        for root in fixed:
            disp = drives_mod.display(root)
            var = tk.BooleanVar(value=chosen is None or disp in chosen)
            self.disk_vars[disp] = var
            ttk.Checkbutton(disks_box, text=disp, variable=var, style="TCheckbutton").pack(side="left", padx=(0, 14))
        if not fixed:
            label(disks_box, tr("Aucun disque fixe détecté."), 9, fg=T.MUTED).pack(side="left")

        btns = tk.Frame(card.body, bg=T.SURFACE)
        btns.pack(fill="x", pady=(6, 0))
        ttk.Button(btns, text=tr("Enregistrer"), style="Accent.TButton", command=self._save).pack(side="left")

    # ------------------------------------------------------------------ helpers
    def _current_freq(self) -> str:
        return next((f for f in sched_mod.FREQUENCIES if tr(FREQ_LABELS[f]) == self.freq_label.get()), "weekly")

    def _refresh_day_widget(self):
        """Affiche le bon sélecteur de jour selon la fréquence (jour de semaine / jour du mois / aucun)."""
        for w in self.day_holder.winfo_children():
            w.destroy()
        freq = self._current_freq()
        if freq == "weekly":
            ttk.Combobox(self.day_holder, textvariable=self.weekday_var, values=self._weekday_labels,
                         state="readonly", width=12).pack(side="left")
        elif freq in sched_mod.MONTHLY_LIKE:
            ttk.Combobox(self.day_holder, textvariable=self.dom_var, values=[str(d) for d in range(1, 32)],
                         state="readonly", width=4).pack(side="left")
            label(self.day_holder, tr("du mois"), 9, fg=T.MUTED).pack(side="left", padx=(6, 0))
        else:
            label(self.day_holder, tr("tous les jours"), 9, fg=T.MUTED).pack(side="left")

    def _set_state(self, state: str, detail: str):
        for w in self.state_pill.winfo_children():
            w.destroy()
        text, tone = STATE_LABELS.get(state, STATE_LABELS[sched_mod.OFF])
        status_pill(self.state_pill, tr(text), tone).pack()
        self.state_detail.configure(text=detail)

    def update_status(self, state: str, detail: str = ""):
        """Appelé par l'app à chaque tick du planificateur pour refléter l'état réel."""
        if self.winfo_exists():
            self._set_state(state, detail)

    def _on_enable(self):
        if self.enabled.get():   # activation = invite de risque (comme les autres bascules)
            if not risk_confirm(self, self.app, "scan_schedule", "on"):
                self.enabled.set(False)

    def _collect(self) -> sched_mod.Schedule | None:
        try:
            sched_mod.parse_time(self.time.get())
        except ValueError:
            alert(self, tr("Planification"), tr("Heure invalide : utilisez le format HH:MM (ex. 18:00)."), "warn")
            return None
        try:
            hours = max(0.0, float(self.idle_hours.get().replace(",", ".")))
        except ValueError:
            alert(self, tr("Planification"), tr("Durée d'inactivité invalide."), "warn")
            return None
        freq = self._current_freq()
        chosen = [d for d, v in self.disk_vars.items() if v.get()]
        all_disks = list(self.disk_vars)
        disks = None if (not chosen or chosen == all_disks) else chosen
        weekday = self._weekday_labels.index(self.weekday_var.get()) if self.weekday_var.get() in self._weekday_labels else 0
        try:
            dom = min(31, max(1, int(self.dom_var.get())))
        except (ValueError, TypeError):
            dom = 1
        return sched_mod.Schedule(enabled=self.enabled.get(), frequency=freq,
                                  time=sched_mod.parse_time_str(self.time.get()), idle_mode=self.idle_mode.get(),
                                  idle_hours=hours, reboot_after=self.reboot.get(), disks=disks,
                                  weekday=weekday, day_of_month=dom)

    def _save(self):
        s = self._collect()
        if s is None:
            return
        self.app.state.set_pref("scan_schedule", s.to_dict())
        self.app.toast(tr("Planification enregistrée"), "ok")
        if hasattr(self.app, "schedule_changed"):
            self.app.schedule_changed()

    def on_show(self, **_):
        pass


def _fmt_hours(h: float) -> str:
    return str(int(h)) if float(h).is_integer() else f"{h:g}"
