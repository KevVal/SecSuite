"""Page Mon PC : vue d'ensemble temps réel (clic sur un composant = fiche détaillée), inventaire
matériel (HWID), processus, et affichages « épinglés à l'écran » (secsuite.ui.overlay)."""

from __future__ import annotations

import getpass
import os
import subprocess
import time
import uuid
import tkinter as tk
from tkinter import ttk

from ...pcinfo import components as C
from ...pcinfo import inventory
from ...pcinfo.inventory import fmt_bytes
from .. import theme as T
from ..overlay import OverlayDialog, OverlayGroup, OverlayWindow
from ..process_menu import ProcessMenu, ProcTarget
from ...pcinfo.processes import PRIORITY_NAMES, tree_order

# Couleurs de fond façon System Informer, adaptées au thème sombre
PROC_COLORS = {"service": "#35253f", "own": "#2e2c1b", "system": "#1d2b40", "suspended": "#3b3b3b"}
from ..widgets import (Card, Sparkline, Tabs, alert, confirm, label, make_tree, open_uri, page_header,
                       run_in_background)
from ..elevate import admin_call, describe_error, is_cancel
from ...system.hostsfile import hosts_path, read_hosts, write_hosts
from ...pcinfo import services as SVC
from ...pcinfo import startup as STARTUP
from ...i18n import tr

LHM_URL = "https://github.com/LibreHardwareMonitor/LibreHardwareMonitor/releases"
GAUGES = {  # composant → (titre, icône, couleur, échelle du graphique)
    "cpu": (tr("PROCESSEUR"), "settings", T.ACCENT, 100),
    "ram": (tr("MÉMOIRE"), "file", "#a77bf3", 100),
    "gpu": (tr("CARTE GRAPHIQUE"), "view", T.OK, 100),
    "disk": (tr("DISQUES"), "folder", T.WARN, None),
    "net": (tr("RÉSEAU"), "network", "#3fc1d9", None),
    "temp": (tr("TEMPÉRATURES"), "warning", T.DANGER, 100),
}


class Gauge(tk.Frame):
    """Carte de la vue d'ensemble : valeur principale, détails et mini-graphique."""

    def __init__(self, master, title, icon, color, maximum=100, on_click=None):
        super().__init__(master, bg=T.SURFACE, highlightthickness=1, highlightbackground=T.BORDER, highlightcolor=T.BORDER)
        body = tk.Frame(self, bg=T.SURFACE)
        body.pack(fill="both", expand=True, padx=16, pady=14)
        head = tk.Frame(body, bg=T.SURFACE)
        head.pack(fill="x")
        tk.Label(head, text=T.icon(icon), font=T.icon_font(13), fg=color, bg=T.SURFACE).pack(side="left")
        label(head, title, 10, "bold", T.MUTED).pack(side="left", padx=8)
        self.value = label(body, "—", 20, "bold")
        self.value.pack(anchor="w", pady=(6, 0))
        self.detail = label(body, "", 9, fg=T.MUTED, anchor="w", justify="left")
        self.detail.pack(fill="x")
        self.spark = Sparkline(body, color=color, maximum=maximum)
        self.spark.pack(fill="x", pady=(8, 0))
        if on_click:
            self._clickable(self, on_click)

    def _clickable(self, w, cb):
        w.configure(cursor="hand2")
        w.bind("<Button-1>", lambda e: cb())
        w.bind("<Enter>", lambda e: self.configure(highlightbackground=T.ACCENT))
        w.bind("<Leave>", lambda e: self.configure(highlightbackground=T.BORDER))
        for child in w.winfo_children():
            self._clickable(child, cb)

    def update(self, value_text, detail, sample):
        self.value.configure(text=value_text)
        self.detail.configure(text=detail)
        self.spark.push(sample)


class PcPage(tk.Frame):
    def __init__(self, master, app):
        super().__init__(master, bg=T.BG)
        self.app = app
        self.hub = None
        self.procmon = None
        self.minmax: dict[tuple, list] = {}
        self._job = None
        self._busy = False
        self.snap: dict | None = None
        self.detail: str | None = None          # composant affiché en fiche détaillée
        self.overlays: dict[str, OverlayWindow] = {}
        self.overlays_visible = True   # masquables d'un coup depuis l'icône de notification
        self.group = OverlayGroup(lambda: list(self.overlays.values()), self._save_overlays)
        self._overlay_due: dict[str, float] = {}
        self.show_ids = tk.BooleanVar(value=False)
        self._copy_values: dict[str, dict] = {}  # tableau → {ligne: (valeur, libellé, masquée)}
        page_header(self, tr("Mon PC"), tr("Matériel et processus en temps réel. Cliquez sur un composant pour afficher "
                                    "tous ses détails.")).pack(fill="x", pady=(0, 14))
        self.tabs = Tabs(self, on_change=self._tab_change)
        self.tabs.pack(fill="both", expand=True)
        self._build_overview(self.tabs.add("overview", tr("Vue d'ensemble")))
        self._build_hardware(self.tabs.add("hardware", tr("Matériel & HWID")))
        self._build_procs(self.tabs.add("procs", tr("Processus")))
        self._build_services(self.tabs.add("services", tr("Services")))
        self._build_startup(self.tabs.add("startup", tr("Démarrage")))
        self._build_hosts(self.tabs.add("hosts", tr("Fichier hosts")))

    def _tab_change(self, key: str) -> None:
        self._tick(force=True)
        if key == "services" and not self._services:   # chargement à la demande (PowerShell)
            self._load_services()
        elif key == "startup" and not self._startup:
            self._load_startup()

    # --- Services Windows ------------------------------------------------------
    def _build_services(self, f):
        self._services: list = []
        card = Card(f, padding=0)
        card.pack(fill="both", expand=True)
        head = tk.Frame(card.body, bg=T.SURFACE)
        head.pack(fill="x", padx=18, pady=(16, 8))
        label(head, tr("Services Windows"), 12, "bold").pack(side="left")
        self.svc_count = label(head, "", 9, fg=T.MUTED)
        self.svc_count.pack(side="left", padx=10)
        self.svc_search = tk.StringVar()
        self.svc_search.trace_add("write", lambda *_: self._fill_services())
        ttk.Entry(head, textvariable=self.svc_search, width=24).pack(side="right")
        label(head, tr("Rechercher :"), 9, fg=T.MUTED).pack(side="right", padx=(0, 6))
        ttk.Button(head, text=tr("Actualiser"), style="Ghost.TButton", command=self._load_services).pack(side="right", padx=(0, 12))
        btns = tk.Frame(card.body, bg=T.SURFACE)
        btns.pack(fill="x", padx=18, pady=(0, 8))
        ttk.Button(btns, text=tr("Démarrer"), style="Start.TButton", command=lambda: self._svc_action("start")).pack(side="left")
        ttk.Button(btns, text=tr("Arrêter"), style="Stop.TButton", command=lambda: self._svc_action("stop")).pack(side="left", padx=8)
        ttk.Button(btns, text=tr("Redémarrer"), style="Ghost.TButton", command=lambda: self._svc_action("restart")).pack(side="left")
        self.svc_tree = make_tree(card.body, [("disp", tr("SERVICE"), 300, True), ("state", tr("ÉTAT"), 110, False),
                                              ("mode", tr("DÉMARRAGE"), 110, False), ("pid", "PID", 70, False),
                                              ("name", tr("NOM"), 160, False)])

    def _load_services(self):
        self.svc_count.configure(text=tr("Lecture des services…"))

        def done(res):
            self._services = [] if isinstance(res, Exception) else res
            if isinstance(res, Exception):
                alert(self, tr("Services"), str(res), "danger")
            self._fill_services()
        run_in_background(self, SVC.list_services, done)

    def _fill_services(self):
        q = self.svc_search.get().strip().lower()
        self.svc_tree.delete(*self.svc_tree.get_children())
        states = {"running": tr("En cours"), "stopped": tr("Arrêté")}
        modes = {"auto": tr("Automatique"), "manual": tr("Manuel"), "disabled": tr("Désactivé"),
                 "boot": tr("Automatique"), "system": tr("Automatique")}
        shown = 0
        for s in self._services:
            if q and q not in s.display.lower() and q not in s.name.lower() and q not in s.description.lower():
                continue
            tag = "ok" if s.running else ("muted" if s.start_mode == "disabled" else "")
            self.svc_tree.insert("", "end", iid=s.name, tags=(tag,) if tag else (),
                                 values=(s.display, states.get(s.state, s.state), modes.get(s.start_mode, s.start_mode),
                                         s.pid or "—", s.name))
            shown += 1
        self.svc_count.configure(text=tr("{n} service(s)", n=shown))

    def _svc_action(self, action: str):
        sel = self.svc_tree.selection()
        if not sel:
            return alert(self, tr("Services"), tr("Sélectionnez un service."), "warn")
        name = sel[0]

        def done(res):
            if is_cancel(res):
                self.app.toast(tr("Élévation annulée"), "warn")
            elif isinstance(res, Exception):
                alert(self, tr("Services"), describe_error(res)[0], "danger")
            else:
                self.app.toast(tr("Service « {name} » : action effectuée", name=name))
            self._load_services()
        admin_call(self, "service-control", {"action": action, "name": name},
                   lambda: SVC.control_service(name, action), done)

    # --- Applications au démarrage ---------------------------------------------
    def _build_startup(self, f):
        self._startup: list = []
        card = Card(f, padding=0)
        card.pack(fill="both", expand=True)
        head = tk.Frame(card.body, bg=T.SURFACE)
        head.pack(fill="x", padx=18, pady=(16, 8))
        label(head, tr("Applications au démarrage"), 12, "bold").pack(side="left")
        self.su_count = label(head, "", 9, fg=T.MUTED)
        self.su_count.pack(side="left", padx=10)
        ttk.Button(head, text=tr("Actualiser"), style="Ghost.TButton", command=self._load_startup).pack(side="right")
        btns = tk.Frame(card.body, bg=T.SURFACE)
        btns.pack(fill="x", padx=18, pady=(0, 8))
        ttk.Button(btns, text=tr("Activer"), style="Start.TButton", command=lambda: self._su_set(True)).pack(side="left")
        ttk.Button(btns, text=tr("Désactiver"), style="Stop.TButton", command=lambda: self._su_set(False)).pack(side="left", padx=8)
        label(card.body, tr("Désactiver une entrée est réversible (même mécanisme que le Gestionnaire des tâches). Les "
                            "entrées « machine » demandent les droits administrateur."), 9, fg=T.MUTED,
              wraplength=900, justify="left", anchor="w").pack(fill="x", padx=18, pady=(0, 6))
        self.su_tree = make_tree(card.body, [("name", tr("NOM"), 230, False), ("cmd", tr("COMMANDE"), 420, True),
                                             ("loc", tr("EMPLACEMENT"), 160, False), ("state", tr("ÉTAT"), 110, False)])
        self._su_by_iid: dict = {}

    def _load_startup(self):
        def done(res):
            self._startup = [] if isinstance(res, Exception) else res
            if isinstance(res, Exception):
                alert(self, tr("Démarrage"), str(res), "danger")
            self._fill_startup()
        run_in_background(self, STARTUP.list_startup, done)

    def _fill_startup(self):
        self.su_tree.delete(*self.su_tree.get_children())
        self._su_by_iid.clear()
        for i, e in enumerate(self._startup):
            iid = f"su{i}"
            self._su_by_iid[iid] = e
            tag = "" if e.enabled else "muted"
            self.su_tree.insert("", "end", iid=iid, tags=(tag,) if tag else (),
                                values=(e.name, e.command, e.location, tr("Activé") if e.enabled else tr("Désactivé")))
        self.su_count.configure(text=tr("{n} au démarrage", n=len(self._startup)))

    def _su_set(self, enabled: bool):
        sel = self.su_tree.selection()
        if not sel or sel[0] not in self._su_by_iid:
            return alert(self, tr("Démarrage"), tr("Sélectionnez une application."), "warn")
        entry = self._su_by_iid[sel[0]]
        try:
            STARTUP.set_enabled(entry, enabled)
        except PermissionError:
            return alert(self, tr("Démarrage"), tr("Cette entrée « machine » demande les droits administrateur : "
                                                   "relancez l'application en administrateur."), "warn")
        except OSError as exc:
            return alert(self, tr("Démarrage"), str(exc), "danger")
        self.app.toast(tr("« {name} » : {state}", name=entry.name,
                          state=tr("activé") if enabled else tr("désactivé")))
        self._load_startup()

    # --- Éditeur du fichier hosts ----------------------------------------------
    def _build_hosts(self, f):
        card = Card(f, padding=18)
        card.pack(fill="both", expand=True)
        head = tk.Frame(card.body, bg=T.SURFACE)
        head.pack(fill="x")
        label(head, tr("Fichier hosts"), 12, "bold").pack(side="left")
        label(head, "  " + str(hosts_path()), 9, fg=T.MUTED).pack(side="left")
        ttk.Button(head, text=tr("Enregistrer"), style="Accent.TButton", command=self._save_hosts).pack(side="right")
        ttk.Button(head, text=tr("Recharger"), style="Ghost.TButton", command=self._load_hosts).pack(side="right", padx=8)
        label(card.body, tr("Le fichier hosts fait correspondre un nom de domaine à une adresse IP avant toute requête "
                            "DNS. Mettez « 0.0.0.0 domaine.com » pour bloquer un site. L'enregistrement modifie un "
                            "fichier système : il demande l'autorisation administrateur (UAC)."), 9, fg=T.MUTED,
              wraplength=900, justify="left", anchor="w").pack(fill="x", pady=(8, 10))
        box = tk.Frame(card.body, bg=T.SURFACE)
        box.pack(fill="both", expand=True)
        self.hosts_text = tk.Text(box, bg=T.SURFACE_2, fg=T.TEXT, insertbackground=T.TEXT, relief="flat",
                                  font=("Consolas", 10), wrap="none", undo=True, padx=10, pady=8)
        sb = ttk.Scrollbar(box, orient="vertical", command=self.hosts_text.yview)
        self.hosts_text.configure(yscrollcommand=sb.set)
        self.hosts_text.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        self._load_hosts()

    def _load_hosts(self):
        def done(res):
            self.hosts_text.delete("1.0", "end")
            self.hosts_text.insert("1.0", "" if isinstance(res, Exception) else res)
            self.hosts_text.edit_reset()
        run_in_background(self, read_hosts, done)

    def _save_hosts(self):
        content = self.hosts_text.get("1.0", "end-1c")
        if not confirm(self, tr("Fichier hosts"),
                       tr("Enregistrer les modifications du fichier hosts ? Cela peut rediriger ou bloquer des sites "
                          "pour tout le système."), danger=True):
            return

        def done(res):
            if is_cancel(res):
                self.app.toast(tr("Élévation annulée"), "warn")
            elif isinstance(res, Exception):
                alert(self, tr("Fichier hosts"), describe_error(res)[0], "danger")
            else:
                self.app.toast(tr("Fichier hosts enregistré"))
        admin_call(self, "write-hosts", {"content": content}, lambda: write_hosts(content), done)

    # --- Construction -----------------------------------------------------------
    def _build_overview(self, f):
        self.ov_main = tk.Frame(f, bg=T.BG)
        self.ov_main.pack(fill="both", expand=True)
        self.lhm_banner = tk.Frame(self.ov_main, bg=T.BG)
        self.lhm_banner.pack(fill="x")
        grid = tk.Frame(self.ov_main, bg=T.BG)
        grid.pack(fill="x")
        for c in range(3):
            grid.columnconfigure(c, weight=1, uniform="g")
        self.gauges: dict[str, Gauge] = {}
        for i, (key, (title, ico, color, maximum)) in enumerate(GAUGES.items()):
            g = Gauge(grid, title, ico, color, maximum, on_click=lambda k=key: self.show_detail(k))
            g.grid(row=i // 3, column=i % 3, sticky="nsew", padx=(0 if i % 3 == 0 else 7, 0 if i % 3 == 2 else 7),
                   pady=(0, 14))
            self.gauges[key] = g
        # Affichages épinglés
        pins = Card(self.ov_main, padding=14)
        pins.pack(fill="x")
        head = tk.Frame(pins.body, bg=T.SURFACE)
        head.pack(fill="x")
        label(head, tr("ÉPINGLÉS À L'ÉCRAN"), 10, "bold", T.MUTED).pack(side="left")
        self.grouped_var = tk.BooleanVar(value=bool(self.app.state.prefs.get("pc_overlays_grouped")))
        ttk.Checkbutton(head, text=tr("Regrouper en un seul bloc"), variable=self.grouped_var,
                        command=lambda: self.set_grouped(self.grouped_var.get())).pack(side="left", padx=18)
        ttk.Button(head, text=tr("+  Nouvel affichage"), style="Ghost.TButton",
                   command=lambda: self.pin(None)).pack(side="right")
        self.pin_list = tk.Frame(pins.body, bg=T.SURFACE)
        self.pin_list.pack(fill="x", pady=(8, 0))
        self._fill_pins()

        # Fiche détaillée d'un composant (remplace la grille quand on clique sur un composant)
        self.ov_detail = tk.Frame(f, bg=T.BG)
        bar = tk.Frame(self.ov_detail, bg=T.BG)
        bar.pack(fill="x", pady=(0, 12))
        ttk.Button(bar, text=tr("←  Vue d'ensemble"), style="Ghost.TButton", command=self.hide_detail).pack(side="left")
        self.d_title = label(bar, "", 15, "bold", bg=T.BG)
        self.d_title.pack(side="left", padx=14)
        self.pin_btn = ttk.Button(bar, text=tr("📌  Épingler à l'écran"), style="Accent.TButton",
                                  command=lambda: self.pin(self.detail))
        self.pin_btn.pack(side="right")
        ttk.Button(bar, text=tr("Réinitialiser min/max"), style="Ghost.TButton",
                   command=self.minmax.clear).pack(side="right", padx=8)
        self.d_info = label(self.ov_detail, "", 9, fg=T.MUTED, bg=T.BG, anchor="w")
        self.d_info.pack(fill="x", pady=(0, 10))
        cols = tk.Frame(self.ov_detail, bg=T.BG)
        cols.pack(fill="both", expand=True)
        cols.columnconfigure(0, weight=1, uniform="d")
        cols.columnconfigure(1, weight=1, uniform="d")
        cols.rowconfigure(0, weight=1)
        left = tk.Frame(cols, bg=T.BG)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 7))
        right = tk.Frame(cols, bg=T.BG)
        right.grid(row=0, column=1, sticky="nsew", padx=(7, 0))
        self.d_gauge_box = tk.Frame(left, bg=T.BG)
        self.d_gauge_box.pack(fill="x", pady=(0, 14))
        self.d_gauge = None
        ttk.Checkbutton(left, text=tr("Afficher les identifiants matériels (numéros de série, UUID, MAC)"),
                        variable=self.show_ids, style="Bg.TCheckbutton", command=self._ids_toggled).pack(anchor="w",
                                                                                                      pady=(0, 6))
        spec = Card(left, padding=0)
        spec.pack(fill="both", expand=True)
        self.d_spec = make_tree(spec.body, [("value", tr("VALEUR"), 260, True), ("copy", "", 34, False)],
                                tree_title=tr("CARACTÉRISTIQUES"), selectmode="browse")
        self.d_spec.column("#0", width=190)
        self._bind_copy(self.d_spec)
        sens = Card(right, padding=0)
        sens.pack(fill="both", expand=True)
        self.d_sensors = make_tree(sens.body, [("value", tr("VALEUR"), 95, False), ("min", tr("MIN"), 85, False),
                                               ("max", tr("MAX"), 85, False)], tree_title=tr("CAPTEURS EN TEMPS RÉEL"),
                                   selectmode="browse")
        self.d_sensors.column("#0", width=190, stretch=True)

    def _build_hardware(self, f):
        bar = tk.Frame(f, bg=T.BG)
        bar.pack(fill="x", pady=(0, 10))
        ttk.Checkbutton(bar, text=tr("Afficher les identifiants matériels (numéros de série, UUID, MAC)"),
                        variable=self.show_ids, style="Bg.TCheckbutton", command=self._ids_toggled).pack(side="left")
        ttk.Button(bar, text=tr("Copier le rapport"), style="Ghost.TButton", command=self.copy_report).pack(side="right")
        card = Card(f, padding=0)
        card.pack(fill="both", expand=True)
        self.hw_tree = make_tree(card.body, [("value", tr("VALEUR"), 620, True), ("copy", "", 40, False)],
                                 tree_title=tr("COMPOSANT"), selectmode="browse")
        self.hw_tree.column("#0", width=300)
        self._bind_copy(self.hw_tree)
        label(f, tr("Cliquez sur ⧉ (ou double-cliquez sur une ligne) pour copier la valeur."), 9, fg=T.MUTED,
              bg=T.BG).pack(anchor="w", pady=(6, 0))
        self.hw_tree.insert("", "end", text=tr("  Collecte des informations matérielles…"), tags=("muted",))
        self.hw_data = None

    def _build_procs(self, f):
        bar = tk.Frame(f, bg=T.BG)
        bar.pack(fill="x", pady=(0, 10))
        tk.Label(bar, text=T.icon("scan"), font=T.icon_font(12), fg=T.MUTED, bg=T.BG).pack(side="left", padx=(0, 8))
        self.proc_filter = ttk.Entry(bar, width=30)
        self.proc_filter.pack(side="left")
        self.proc_count = label(bar, "", 9, fg=T.MUTED, bg=T.BG)
        self.proc_count.pack(side="left", padx=12)
        self.proc_tree_mode = tk.BooleanVar(value=bool(self.app.state.prefs.get("proc_tree", True)))
        ttk.Checkbutton(bar, text=tr("Arborescence"), variable=self.proc_tree_mode, style="Bg.TCheckbutton",
                        command=self._toggle_proc_tree).pack(side="left", padx=(4, 0))
        # Barre d'actions façon System Informer (tout est aussi au clic droit)
        ttk.Button(bar, text=tr("Terminer"), style="Stop.TButton", command=self.kill).pack(side="right")
        self.suspend_btn = ttk.Button(bar, text=tr("Suspendre"), style="Ghost.TButton", command=self._toggle_suspend)
        self.suspend_btn.pack(side="right", padx=8)
        self.actions_btn = ttk.Button(bar, text=tr("Actions ▾"), style="Accent.TButton", command=self._actions_menu)
        self.actions_btn.pack(side="right")
        ttk.Button(bar, text=tr("Propriétés"), style="Ghost.TButton",
                   command=lambda: self._proc_properties()).pack(side="right", padx=8)
        ttk.Button(bar, text=tr("Analyser l'exécutable"), style="Ghost.TButton", command=self.scan_exe).pack(side="right")
        ttk.Button(bar, text=tr("Emplacement"), style="Ghost.TButton", command=self.open_exe).pack(side="right", padx=8)
        legend = tk.Frame(f, bg=T.BG)
        legend.pack(fill="x", pady=(0, 8))
        for color, text in ((PROC_COLORS["service"], tr("Service")), (PROC_COLORS["own"], tr("Vos processus")),
                            (PROC_COLORS["system"], tr("Système")), (PROC_COLORS["suspended"], tr("Suspendu"))):
            tk.Label(legend, text="  ", bg=color).pack(side="left", padx=(0, 4))
            label(legend, text, 9, fg=T.MUTED, bg=T.BG).pack(side="left", padx=(0, 14))
        label(legend, tr("Clic droit ou « Actions » : priorité, E/S, affinité, mode efficacité, vidage mémoire, "
                         "fenêtres, réseau, propriétés…"), 9, fg=T.MUTED, bg=T.BG).pack(side="right")
        card = Card(f, padding=0)
        card.pack(fill="both", expand=True)
        self.proc_tree = make_tree(card.body, [
            ("pid", tr("PID"), 64, False), ("cpu", tr("CPU"), 64, False), ("io", tr("E/S"), 84, False),
            ("private", tr("PRIVÉ"), 90, False), ("mem", tr("MÉMOIRE"), 90, False), ("handles", tr("HANDLES"), 74, False),
            ("threads", tr("THREADS"), 70, False), ("prio", tr("PRIORITÉ"), 160, False),
            ("user", tr("UTILISATEUR"), 110, False), ("exe", tr("CHEMIN"), 360, True)],
            tree_title=tr("PROCESSUS"), selectmode="browse")
        self.proc_tree.column("#0", width=250)
        self.proc_tree.configure(style="Compact.Treeview")  # lignes serrées, comme System Informer
        for tag, color in PROC_COLORS.items():
            self.proc_tree.tag_configure(tag, background=color)
        self.proc_sort = "cpu"
        for col in ("cpu", "mem", "pid", "io", "private", "handles", "threads"):
            self.proc_tree.heading(col, command=lambda c=col: self._sort(c))
        self.proc_tree.heading("#0", command=lambda: self._sort("name"))
        self.proc_tree.bind("<<TreeviewSelect>>", lambda e: self._refresh_suspend_btn())
        self._suspended: set[int] = set()
        # Clic droit : actions de System Informer (priorité, suspension, affinité, vidage, propriétés…)
        self.proc_menu = ProcessMenu(self, self.app, on_change=lambda: self._tick(force=True))
        self.proc_tree.bind("<Button-3>", self._proc_context)
        self.proc_tree.bind("<Double-1>", lambda e: self._proc_properties())
        self.proc_tree.bind("<Delete>", lambda e: self.kill())

    def _proc_target(self) -> ProcTarget | None:
        p = self._selected_proc()
        return ProcTarget.of(p[0], p[1], p[2]) if p else None

    def _proc_context(self, event):
        iid = self.proc_tree.identify_row(event.y)
        if iid:
            self.proc_tree.selection_set(iid)
            t = self._proc_target()
            if t:
                self.proc_menu.popup(event, t)

    def _proc_properties(self):
        t = self._proc_target()
        if t:
            from ..process_menu import ProcessProperties
            ProcessProperties(self, self.proc_menu, t)

    def _actions_menu(self):
        t = self._proc_target()
        if not t:
            return alert(self, tr("Processus"), tr("Sélectionnez un processus dans la liste."), "warn")
        b = self.actions_btn
        ev = type("Pos", (), {"x_root": b.winfo_rootx(), "y_root": b.winfo_rooty() + b.winfo_height()})()
        self.proc_menu.popup(ev, t)

    def _toggle_proc_tree(self):
        self.app.state.set_pref("proc_tree", self.proc_tree_mode.get())
        self.proc_tree.delete(*self.proc_tree.get_children())
        self._tick(force=True)

    def _refresh_suspend_btn(self):
        p = self._selected_proc()
        suspended = bool(p) and p[0] in self._suspended
        self.suspend_btn.configure(text=tr("Reprendre") if suspended else tr("Suspendre"))

    def _toggle_suspend(self):
        t = self._proc_target()
        if t:
            self.proc_menu.simple(t, "resume" if t.pid in self._suspended else "suspend")

    # --- Cycle de rafraîchissement -------------------------------------------------
    def _ensure_hub(self):
        if self.hub is None:
            from ...pcinfo.processes import ProcessMonitor
            from ...pcinfo.sensors import SensorHub
            self.hub, self.procmon = SensorHub(), ProcessMonitor()
            run_in_background(self, inventory.collect, self._hardware_ready)

    def on_show(self, **_):
        self._ensure_hub()
        self._tick(force=True)

    def _period_ms(self) -> int:
        periods = [1.5] if self.app.current == "pc" else []
        periods += [w.cfg.refresh for w in self.overlays.values()]
        return int(min(periods or [1.5]) * 1000)

    def _tick(self, force=False):
        if self._job:
            if not force:
                return
            self.after_cancel(self._job)
        self._job = None
        # La surveillance continue hors de la page tant qu'un affichage est épinglé
        if (self.app.current != "pc" and not self.overlays) or self.hub is None:
            return
        if not self._busy:
            self._busy = True
            want_procs = self.app.current == "pc" and self.tabs.current == "procs"

            def work():
                snap = self.hub.snapshot()
                procs = self.procmon.list() if want_procs else None
                return snap, procs
            run_in_background(self, work, self._apply)
        self._job = self.after(self._period_ms(), self._tick_due)

    def _tick_due(self):
        self._job = None
        self._tick()

    def _apply(self, res):
        self._busy = False
        if isinstance(res, Exception):
            return
        snap, procs = res
        self.snap = snap
        for sensor in snap["sensors"]:
            mm = self.minmax.setdefault((sensor.group, sensor.name, sensor.kind), [sensor.value, sensor.value])
            if sensor.value is not None:
                mm[0] = sensor.value if mm[0] is None else min(mm[0], sensor.value)
                mm[1] = sensor.value if mm[1] is None else max(mm[1], sensor.value)
        self._update_overlays(snap)
        if self.app.current != "pc":
            return
        self._update_overview(snap)
        if self.detail:
            self._update_detail(snap)
        if procs is not None:
            self._update_procs(procs)

    # --- Vue d'ensemble --------------------------------------------------------------
    def _gauge_data(self, comp: str, s: dict) -> tuple[str, str, float]:
        """(valeur principale, détail, échantillon du graphique) d'un composant."""
        if comp == "cpu":
            cpu, mhz = s.get("cpu_percent", 0), s.get("cpu_mhz")
            extra = [f"{mhz / 1000:.2f} GHz" if mhz else None,
                     f"{s['cpu_temp']:.0f} °C" if s.get("cpu_temp") else None,
                     f"{s['cpu_power']:.1f} W" if s.get("cpu_power") else None]
            return f"{cpu:.0f} %", "  ·  ".join(x for x in extra if x) or "—", cpu
        if comp == "ram":
            if "ram" not in s:
                return "—", "", 0
            used, total, pct = s["ram"]
            return f"{pct:.0f} %", f"{fmt_bytes(used)} / {fmt_bytes(total)}", pct
        if comp == "gpu":
            if "gpu_percent" not in s:
                return "—", tr("GPU NVIDIA non détecté (AMD/Intel : via LibreHardwareMonitor)"), 0
            extra = [f"{s['gpu_temp']:.0f} °C" if s.get("gpu_temp") is not None else None,
                     f"{s['gpu_power']:.1f} W" if s.get("gpu_power") is not None else None]
            return f"{s['gpu_percent']:.0f} %", "  ·  ".join(x for x in extra if x), s["gpu_percent"]
        if comp == "disk":
            r, w = s.get("disk_read", 0), s.get("disk_write", 0)
            return f"{fmt_bytes(r + w)}/s", tr("Lecture {r}/s  ·  Écriture {w}/s", r=fmt_bytes(r), w=fmt_bytes(w)), (r + w) / 2**20
        if comp == "net":
            d, u = s.get("net_down", 0), s.get("net_up", 0)
            return f"↓ {fmt_bytes(d)}/s", f"↑ {fmt_bytes(u)}/s", d / 1024
        temps = [x for x in (s.get("cpu_temp"), s.get("gpu_temp")) if x is not None]
        if not temps:
            return "—", tr("Aucun capteur de température lisible"), 0
        parts = [f"CPU {s['cpu_temp']:.0f} °C" if s.get("cpu_temp") else tr("CPU : n/d"),
                 f"GPU {s['gpu_temp']:.0f} °C" if s.get("gpu_temp") is not None else None]
        return f"{max(temps):.0f} °C", "  ·  ".join(p for p in parts if p), max(temps)

    def _paint_gauge(self, g: Gauge, comp: str, s: dict):
        g.update(*self._gauge_data(comp, s))
        if comp == "temp":
            hot = self._gauge_data("temp", s)[2]
            g.value.configure(fg=T.DANGER if hot >= 90 else T.WARN if hot >= 80 else T.TEXT)

    def _update_overview(self, s):
        for comp, g in self.gauges.items():
            self._paint_gauge(g, comp, s)
        for w in self.lhm_banner.winfo_children():
            w.destroy()
        if not self.hub.lhm_available:
            card = Card(self.lhm_banner, padding=12)
            card.pack(fill="x", pady=(0, 14))
            label(card.body, tr("Température et puissance du CPU : lire ces capteurs nécessite un pilote noyau. Lancez "
                             "LibreHardwareMonitor (libre) avec « Options → Remote Web Server → Run » : la suite "
                             "affichera alors tous ses capteurs (CPU, carte mère, SSD…)."), 9, fg=T.MUTED,
                  wraplength=800, justify="left", anchor="w").pack(side="left", fill="x", expand=True)
            ttk.Button(card.body, text=tr("Télécharger"), style="Ghost.TButton", command=lambda: open_uri(self, LHM_URL)).pack(side="right")

    # --- Fiche détaillée d'un composant ------------------------------------------------
    def show_detail(self, comp: str):
        self.detail = comp
        model = C.component_model(comp, self.hw_data)
        self.d_title.configure(text=tr(C.TITLES[comp]) + (f"  ·  {model}" if model else ""))
        self._refresh_pin_button()
        if self.d_gauge is not None:
            self.d_gauge.destroy()
        title, ico, color, maximum = GAUGES[comp]
        self.d_gauge = Gauge(self.d_gauge_box, title, ico, color, maximum)
        self.d_gauge.pack(fill="x")
        self.d_gauge.spark.values = list(self.gauges[comp].spark.values)  # reprend l'historique
        self.d_sensors.delete(*self.d_sensors.get_children())
        self._fill_spec()
        self.ov_main.pack_forget()
        self.ov_detail.pack(fill="both", expand=True)
        if self.snap:
            self._update_detail(self.snap)

    def hide_detail(self):
        self.detail = None
        self.ov_detail.pack_forget()
        self.ov_main.pack(fill="both", expand=True)

    def _fill_spec(self):
        t = self.d_spec
        t.delete(*t.get_children())
        if not self.detail:
            return
        if not self.hw_data:
            t.insert("", "end", text=tr("  Collecte des informations matérielles…"), tags=("muted",))
            return
        n = self._fill_inventory_tree(t, C.SECTIONS[self.detail])
        if not n:
            t.insert("", "end", text=tr("  Aucune caractéristique disponible"), tags=("muted",))

    def _update_detail(self, s):
        comp = self.detail
        self._paint_gauge(self.d_gauge, comp, s)
        t = self.d_sensors
        sensors = C.sensors_for(comp, s["sensors"], self.hw_data)
        kinds: dict[str, set] = {}
        for sensor in sensors:
            kinds.setdefault(sensor.group, set()).add(sensor.kind)
        seen = set()
        for sensor in sensors:
            gid = f"g:{sensor.group}"
            if not t.exists(gid):
                t.insert("", "end", iid=gid, text=f"  {C.tr_sensor(sensor.group)}", open=True, tags=("info",))
            parent = gid
            if len(kinds[sensor.group]) > 1:  # sous-groupes Températures / Tensions / Fréquences…
                parent = f"{gid}|{sensor.kind}"
                if not t.exists(parent):
                    t.insert(gid, "end", iid=parent, text=f"   {tr(C.KIND_TITLES.get(sensor.kind, sensor.kind))}",
                             open=True, tags=("muted",))
            iid = f"s:{sensor.group}|{sensor.name}|{sensor.kind}"
            if iid in seen:
                continue
            seen.add(iid)
            mm = self.minmax.get((sensor.group, sensor.name, sensor.kind), [None, None])
            vals = (C.fmt_value(sensor.value, sensor.unit), C.fmt_value(mm[0], sensor.unit),
                    C.fmt_value(mm[1], sensor.unit))
            tag = ("danger",) if sensor.kind == "temperature" and (sensor.value or 0) >= 85 else ()
            if t.exists(iid):
                t.item(iid, values=vals, tags=tag)
            else:
                t.insert(parent, "end", iid=iid, text=f"   {C.tr_sensor(sensor.name)}", values=vals, tags=tag)
        src = ["psutil", tr("compteurs Windows")] + (["nvidia-smi"] if "gpu_percent" in s else []) + \
              (["LibreHardwareMonitor"] if self.hub.lhm_available else [])
        hint = "" if self.hub.lhm_available or comp in ("ram", "disk", "net") else \
            tr("  ·  davantage de capteurs (températures, tensions, ventilateurs) avec LibreHardwareMonitor")
        self.d_info.configure(text=tr("{n} capteur(s)  ·  sources : {src}", n=len(seen), src=", ".join(src)) + hint)

    # --- Affichages épinglés à l'écran ----------------------------------------------------
    def restore_overlays(self):
        """Au démarrage : réaffiche les overlays enregistrés (la surveillance démarre en arrière-plan)."""
        saved = self.app.state.prefs.get("pc_overlays") or []
        for d in saved if isinstance(saved, list) else []:
            cfg = C.OverlayConfig.from_dict(d)
            if cfg.id not in self.overlays:
                self._open_overlay(cfg)
        if self.overlays:
            self._ensure_hub()
            self._tick(force=True)
        self._fill_pins()
        self._refresh_pin_button()

    def _open_overlay(self, cfg) -> OverlayWindow:
        w = OverlayWindow(self.winfo_toplevel(), cfg, on_change=lambda c: self._save_overlays(),
                          on_close=self.unpin, on_options=self.overlay_options, on_open_app=self._open_app,
                          on_toggle_group=lambda: self.set_grouped(not self.grouped))
        self.overlays[cfg.id] = w
        if self.grouped:
            w.group = self.group
            self.after_idle(self.group.layout)
        if not self.overlays_visible:
            self.overlays_visible = True
            for other in self.overlays.values():
                other.deiconify()
        self._overlay_due[cfg.id] = 0.0
        if self.snap:
            w.update_values({m.id: m for m in C.metrics(self.snap, self.hw_data)})
        return w

    def _available_metrics(self) -> list:
        return C.metrics(self.snap, self.hw_data) if self.snap else []

    def overlay_for(self, comp: str | None):
        """Overlay déjà épinglé pour ce composant, ou None."""
        if not comp:
            return None
        return next((w for w in self.overlays.values() if w.cfg.component == comp), None)

    def pin(self, comp: str | None):
        """Épingle un composant. S'il l'est déjà, ouvre ses options au lieu d'en créer un second."""
        existing = self.overlay_for(comp)
        if existing is not None:
            existing.lift()
            self.overlay_options(existing.cfg.id)
            return
        self._ensure_hub()
        available = self._available_metrics()
        ids = {m.id for m in available if m.value is not None}
        wanted = C.DEFAULT_METRICS.get(comp or "cpu", [])
        if comp is None:
            wanted = ["cpu.load", "cpu.temp", "ram.load", "gpu.load", "gpu.temp", "net.down"]
        chosen = [m for m in wanted if m in ids] or wanted
        cfg = C.OverlayConfig(id=uuid.uuid4().hex[:10], title=tr(C.TITLES[comp]) if comp else tr("Mon PC"), metrics=chosen,
                              component=comp or "", subtitle=C.component_model(comp or "", self.hw_data))
        w = self._open_overlay(cfg)
        res = OverlayDialog(self, cfg, available, preview=w.apply).show_modal()
        if res is None:
            self.unpin(cfg.id, save=False)
            self._refresh_pin_button()
            return
        w.apply(res)
        self._save_overlays()
        self._tick(force=True)
        self.app.toast(tr("Affichage épinglé à l'écran"))

    def overlay_options(self, oid: str):
        w = self.overlays.get(oid)
        if not w:
            return
        before = (w.cfg.position, w.cfg.x, w.cfg.y)
        res = OverlayDialog(self, w.cfg, self._available_metrics(), preview=w.apply, editing=True).show_modal()
        if res is not None:
            first = next(iter(self.overlays.values()))
            if self.grouped and w is not first and (res.position, res.x, res.y) != before:
                # En bloc, l'emplacement choisi s'applique au bloc entier (porté par le premier overlay)
                first.cfg.position, first.cfg.x, first.cfg.y = res.position, res.x, res.y
            w.apply(res)
            self._save_overlays()
            self._tick(force=True)

    def unpin(self, oid: str, save: bool = True):
        w = self.overlays.pop(oid, None)
        self._overlay_due.pop(oid, None)
        if w is not None:
            w.destroy()
        if self.grouped and self.overlays:
            self.group.layout()
        if save:
            self._save_overlays()

    @property
    def grouped(self) -> bool:
        return bool(self.app.state.prefs.get("pc_overlays_grouped"))

    def set_grouped(self, on: bool):
        """Regroupe tous les affichages épinglés en un seul bloc empilé, ou les sépare."""
        self.app.state.set_pref("pc_overlays_grouped", bool(on))
        self.grouped_var.set(bool(on))
        for w in self.overlays.values():
            if on:
                w.group = self.group
            else:
                OverlayGroup.release(w)
        if on and self.overlays:
            self.group.layout()
            self._save_overlays()

    def _save_overlays(self):
        self.app.state.set_pref("pc_overlays", [w.cfg.to_dict() for w in self.overlays.values()])
        self._fill_pins()
        self._refresh_pin_button()

    def _refresh_pin_button(self):
        pinned = self.overlay_for(self.detail) is not None
        self.pin_btn.configure(text=tr("📌  Modifier l'affichage épinglé") if pinned else tr("📌  Épingler à l'écran"))

    def _fill_pins(self):
        for w in self.pin_list.winfo_children():
            w.destroy()
        if not self.overlays:
            label(self.pin_list, tr("Aucun affichage épinglé. Cliquez sur un composant puis « Épingler à l'écran », "
                                 "ou sur « Nouvel affichage »."), 9, fg=T.MUTED).pack(anchor="w")
            return
        for oid, w in self.overlays.items():
            c = w.cfg
            row = tk.Frame(self.pin_list, bg=T.SURFACE)
            row.pack(fill="x", pady=2)
            label(row, f"📌  {tr(c.title) or tr('Sans titre')}" + (f"  {c.subtitle}" if c.subtitle else ""), 10,
                  "bold").pack(side="left")
            label(row, "   " + tr("{n} donnée(s)", n=len(c.metrics)) + f" · {tr(C.FORMATS[c.format]).lower()} · "
                       f"{tr(C.POSITIONS[c.position]).lower()} · {round(c.opacity * 100)} %"
                       + (tr(" · clics traversants") if c.click_through else ""), 9, fg=T.MUTED).pack(side="left")
            ttk.Button(row, text=tr("Retirer"), style="Danger.TButton",
                       command=lambda i=oid: self.unpin(i)).pack(side="right")
            ttk.Button(row, text=tr("Options"), style="Ghost.TButton",
                       command=lambda i=oid: self.overlay_options(i)).pack(side="right", padx=8)

    def _update_overlays(self, snap):
        if not self.overlays:
            return
        now = time.monotonic()
        by_id = None
        for oid, w in list(self.overlays.items()):
            if now + 0.05 < self._overlay_due.get(oid, 0.0):
                continue
            self._overlay_due[oid] = now + w.cfg.refresh
            if by_id is None:
                by_id = {m.id: m for m in C.metrics(snap, self.hw_data)}
            try:
                w.update_values(by_id)
            except tk.TclError:
                self.overlays.pop(oid, None)

    def toggle_overlays(self):
        self.overlays_visible = not self.overlays_visible
        for w in self.overlays.values():
            w.deiconify() if self.overlays_visible else w.withdraw()

    def _open_app(self):
        self.app.show("pc")
        self.tabs.select("overview")

    # --- Matériel ----------------------------------------------------------------------
    def _hardware_ready(self, data):
        self.hw_data = None if isinstance(data, Exception) else data
        self._fill_hardware()
        self._fill_spec()
        if self.detail:
            model = C.component_model(self.detail, self.hw_data)
            self.d_title.configure(text=tr(C.TITLES[self.detail]) + (f"  ·  {model}" if model else ""))
        changed = False
        for w in self.overlays.values():  # overlays créés avant la fin de l'inventaire : ajout du modèle
            if w.cfg.component and not w.cfg.subtitle:
                w.cfg.subtitle = C.component_model(w.cfg.component, self.hw_data)
                if w.cfg.subtitle:
                    w.apply(w.cfg)
                    changed = True
        if changed:
            self._save_overlays()

    def _ids_toggled(self):
        self._fill_hardware()
        self._fill_spec()

    def _fill_hardware(self):
        t = self.hw_tree
        t.delete(*t.get_children())
        if not self.hw_data:
            t.insert("", "end", text=tr("  Informations indisponibles"), tags=("muted",))
            return
        self._fill_inventory_tree(t)

    # --- Inventaire : remplissage et copie des valeurs -------------------------------------------------
    def _fill_inventory_tree(self, t, wanted=None) -> int:
        """Remplit un tableau d'inventaire (toutes les sections ou seulement `wanted`) ; chaque valeur
        utile reçoit l'icône ⧉ dans la dernière colonne. Retourne le nombre de lignes."""
        show = self.show_ids.get()
        store = self._copy_values.setdefault(str(t), {})
        store.clear()
        n = 0
        for i, (title, rows) in enumerate(inventory.sections(self.hw_data)):
            if wanted is not None and title not in wanted:
                continue
            gid = f"sec{i}"
            t.insert("", "end", iid=gid, text=f"  {tr(title)}", open=True, tags=("info",))
            for j, (lbl, value, sensitive) in enumerate(rows):
                masked = sensitive and not show and value != "—"
                shown = "•" * 12 + tr("  (masqué)") if masked else tr(value)
                iid = f"{gid}:{j}"
                copyable = value not in ("—", "", None)
                if copyable:
                    store[iid] = (tr(value), tr(lbl.strip()), masked)
                t.insert(gid, "end", iid=iid, text=f"   {tr(lbl.strip())}", values=(shown, "⧉" if copyable else ""),
                         tags=("muted",) if sensitive else ())
                n += 1
        return n

    def _bind_copy(self, tree):
        """Clic sur ⧉ ou double-clic sur une ligne : copie la valeur dans le presse-papiers."""
        def copy_row(iid):
            item = self._copy_values.get(str(tree), {}).get(iid)
            if not item:
                return
            value, what, masked = item
            if masked:  # un identifiant masqué ne se copie pas sans avoir été affiché volontairement
                self.app.toast(tr("Affichez les identifiants matériels pour copier cette valeur."), "warn")
                return
            self.clipboard_clear()
            self.clipboard_append(value)
            self.app.toast(tr("{what} copié", what=what))

        def on_click(e):
            if tree.identify_region(e.x, e.y) == "cell" and tree.identify_column(e.x) == "#2":
                copy_row(tree.identify_row(e.y))

        tree.bind("<Button-1>", on_click, add="+")
        tree.bind("<Double-1>", lambda e: copy_row(tree.identify_row(e.y)), add="+")
        tree.configure(cursor="hand2")

    def copy_report(self):
        if not self.hw_data:
            return
        show = self.show_ids.get()
        lines = []
        for title, rows in inventory.sections(self.hw_data):
            lines.append(f"[{tr(title)}]")
            lines += [f"  {tr(l)}: {tr(v) if (show or not s) else tr('(masqué)')}" for l, v, s in rows]
        self.clipboard_clear()
        self.clipboard_append("\n".join(lines))
        self.app.toast(tr("Rapport copié") + ("" if show else tr(" (identifiants masqués)")))

    # --- Processus ---------------------------------------------------------------------
    def _sort(self, col):
        self.proc_sort = col
        self._tick(force=True)

    def _update_procs(self, procs):
        q = self.proc_filter.get().strip().lower()
        if q:
            procs = [p for p in procs if q in p.name.lower() or q in p.exe.lower() or q == str(p.pid)]
        key = {"cpu": lambda p: -p.cpu, "mem": lambda p: -p.memory, "pid": lambda p: p.pid,
               "name": lambda p: p.name.lower(), "io": lambda p: -p.io_rate, "private": lambda p: -p.private,
               "handles": lambda p: -p.handles, "threads": lambda p: -p.threads}[self.proc_sort]
        if self.proc_tree_mode.get() and not q:  # arborescence parent → enfants (frères triés par la colonne)
            ordered = tree_order(procs, key)
            by_pid = {p.pid: p for p in procs}
            rows = []
            for p, depth in ordered:
                parent = by_pid.get(p.ppid)
                linked = depth > 0 and parent is not None
                rows.append((p, str(p.ppid) if linked else ""))
        else:
            rows = [(p, "") for p in sorted(procs, key=key)]
        t = self.proc_tree
        sel = t.selection()
        keep = {str(p.pid) for p, _ in rows}

        def all_items(parent=""):
            for iid in t.get_children(parent):
                yield iid
                yield from all_items(iid)
        for iid in list(all_items()):
            if iid not in keep and t.exists(iid):
                t.delete(iid)
        me = getpass.getuser().lower()
        self._suspended = {p.pid for p, _ in rows if p.suspended}
        position: dict[str, int] = {}
        for p, parent in rows:
            iid = str(p.pid)
            prio = PRIORITY_NAMES.get(p.priority)
            vals = (p.pid, f"{p.cpu:.1f} %" if p.cpu >= 0.05 else "", f"{fmt_bytes(p.io_rate)}/s" if p.io_rate >= 1 else "",
                    fmt_bytes(p.private) if p.private else "", fmt_bytes(p.memory), p.handles or "", p.threads,
                    tr(prio) if prio else (p.priority or ""), p.user or tr("SYSTEM"), p.exe)
            if p.suspended:
                kind = "suspended"
            elif p.pid in (0, 4) or p.name.lower() in ("registry", "memory compression", "secure system"):
                kind = "system"
            elif p.session == 0:
                kind = "service"
            elif p.user and p.user.lower() == me:
                kind = "own"
            else:
                kind = ""
            tags = tuple(x for x in (kind, "warn" if p.cpu >= 25 else "") if x)
            idx = position.get(parent, 0)
            position[parent] = idx + 1
            if t.exists(iid):
                t.item(iid, text=f"  {p.name}", values=vals, tags=tags)
                if t.parent(iid) != parent or t.index(iid) != idx:
                    t.move(iid, parent, idx)
            else:
                t.insert(parent, idx, iid=iid, text=f"  {p.name}", values=vals, tags=tags, open=True)
        if sel and t.exists(sel[0]):
            t.selection_set(sel[0])
        self._refresh_suspend_btn()
        self.proc_count.configure(text=tr("{n} processus", n=len(rows)))

    def _selected_proc(self):
        sel = self.proc_tree.selection()
        if not sel:
            return None
        v = self.proc_tree.item(sel[0], "values")
        return int(v[0]), self.proc_tree.item(sel[0], "text").strip(), v[5]

    def kill(self):
        t = self._proc_target()
        if t:
            self.proc_menu.terminate(t)

    def scan_exe(self):
        p = self._selected_proc()
        if p and p[2]:
            from ...cli import build_scanner

            def done(res):
                if isinstance(res, Exception):
                    return alert(self, tr("Analyse"), str(res), "danger")
                state = {"malicious": "danger", "suspicious": "warn", "clean": "ok"}.get(res.verdict.value, "info")
                alert(self, tr("Analyse de {name}", name=p[1]),
                      tr("Verdict : {v}\nMoteur : {src}", v=res.verdict.value, src=res.source) + "\n"
                      + "\n".join(res.details), state)
            run_in_background(self, lambda: build_scanner().scan_file(p[2]), done)

    def open_exe(self):
        p = self._selected_proc()
        if p and p[2] and os.name == "nt":
            subprocess.Popen(["explorer", "/select,", p[2]])
