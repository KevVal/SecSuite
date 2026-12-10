"""Fenêtre principale — prototype de desktop-ui.

Toute la logique métier vit dans les modules secsuite.* : l'UI ne fait qu'afficher et appeler
ces modules (même séparation que la future UI Tauri <-> core-engine).
"""

from __future__ import annotations

import sys
import tkinter as tk
from pathlib import Path

from ..system import autostart, enable_privileges, is_admin, relaunch_as_admin
from .. import config
from ..version import __version__
from . import instance
from . import theme as T
from .pages.guides_page import GuidesPage
from .pages.home import HomePage
from .pages.identity import IdentityPage
from .pages.network import NetworkPage
from .pages.pc_page import PcPage
from .pages.privacy_page import PrivacyPage
from .pages.quarantine_page import QuarantinePage
from .pages.scan import ScanPage
from .pages.settings import SettingsPage
from .pages.threat_page import ThreatPage
from .pages.traffic_page import TrafficPage
from .pages.uninstall import UninstallPage
from .pages.terminal_page import TerminalPage
from .pages.patchnote_page import PatchnotePage
from .pages.schedule_page import SchedulePage, FREQ_LABELS as _FREQ_LABELS
from .pages.history_page import HistoryPage
from .pages.twofa_page import TwoFAPage
from .pages.realtime_page import RealtimePage
from .pages.fim_page import FimPage
from .pages.defaultdeny_page import DefaultDenyPage
from .pages.health_page import HealthPage
from .pages.support_page import SupportPage
from .pages.updates_page import UpdatesPage
from .pages.vault_page import VaultPage
from .pages.web_page import WebPage
from .state import AppState
from .notify import NotificationCenter, route
from .status import Facts, evaluate
from .tray import Tray
from .widgets import (Dialog, NavItem, NavSection, ShieldBadge, Toast, confirm, install_entry_context_menu, label,
                      run_in_background, wheel_notches)
from .modules.category import ShredView
from ..i18n import tr

# Registre des pages (plat) : source unique des pages + parité avec la nav Tauri (desktop-ui/src/nav.ts,
# vérifiée par src/ui.test.ts). L'ordre suit l'ordre logique de la barre latérale.
NAV = [
    ("home", "home", tr("Accueil"), HomePage),
    ("scan", "scan", tr("Analyse antivirus"), ScanPage),
    ("quarantine", "shield", tr("Quarantaine"), QuarantinePage),
    ("privacy", "lock", tr("Confidentialité"), PrivacyPage),
    ("vault", "vault", tr("Coffre-fort"), VaultPage),
    ("identity", "identity", tr("Identité"), IdentityPage),
    ("web", "network", tr("Sites web"), WebPage),
    ("network", "key", tr("Réseau & VPN"), NetworkPage),
    ("traffic", "view", tr("Analyse du trafic"), TrafficPage),
    ("threat", "warning", tr("Menaces actives"), ThreatPage),
    ("fim", "shield", tr("Intégrité système"), FimPage),
    ("defaultdeny", "shield", tr("Zéro Confiance"), DefaultDenyPage),
    ("pc", "settings", tr("Mon PC"), PcPage),
    ("uninstall", "shield", tr("Désinstallation"), UninstallPage),
    ("guides", "info", tr("Guides"), GuidesPage),
    ("health", "shield", tr("Santé de la suite"), HealthPage),
    ("support", "info", tr("Support & assistance"), SupportPage),
    ("settings", "edit", tr("Paramètres"), SettingsPage),
]

# Classes de page montées (empilées) dans la zone principale. ShredView vient de ui/modules.
PAGE_CLASSES = {
    "scan": ScanPage, "quarantine": QuarantinePage, "shred": ShredView,
    "network": NetworkPage, "traffic": TrafficPage, "threat": ThreatPage,
    "privacy": PrivacyPage, "vault": VaultPage, "identity": IdentityPage, "web": WebPage,
    "pc": PcPage, "uninstall": UninstallPage, "terminal": TerminalPage, "guides": GuidesPage,
    "settings": SettingsPage, "patchnote": PatchnotePage,
    "schedule": SchedulePage, "history": HistoryPage, "twofa": TwoFAPage, "realtime": RealtimePage,
    "updates": UpdatesPage, "fim": FimPage, "defaultdeny": DefaultDenyPage, "health": HealthPage,
    "support": SupportPage,
}

# Barre latérale : 4 grandes catégories en sections REPLIABLES. Un sous-élément ouvre sa page ; pour le
# Réseau il pointe vers un onglet interne de NetworkPage (page.tabs.select).
# Section : (titre, icône, [ (nav_id, page_key, onglet|None, icône, libellé) ]).
SECTIONS = [
    (tr("Protection"), "shield", [
        ("scan", "scan", None, "scan", tr("Analyse antivirus")),
        ("realtime", "realtime", None, "view", tr("Protection temps réel")),
        ("schedule", "schedule", None, "refresh", tr("Planification")),
        ("scan-history", "history", None, "file", tr("Historique")),
        ("quarantine", "quarantine", None, "shield", tr("Quarantaine")),
        ("fim", "fim", None, "shield", tr("Intégrité système")),
        ("defaultdeny", "defaultdeny", None, "shield", tr("Zéro Confiance")),
    ]),
    (tr("Réseau"), "key", [
        ("threat", "threat", None, "warning", tr("Menaces actives")),
        ("traffic", "traffic", None, "view", tr("Analyse du trafic")),
        ("net-ks", "network", "killswitch", "key", tr("Kill switch")),
        ("net-dns", "network", "dns", "key", tr("DNS")),
        ("net-fw", "network", "firewall", "key", tr("Pare-feu")),
        ("net-vpn", "network", "vpn", "key", tr("VPN")),
        ("net-proxy", "network", "proxy", "key", tr("Proxy")),
        ("net-tor", "network", "tor", "key", tr("Tor")),
        ("net-mac", "network", "mac", "key", tr("Adresse MAC")),
    ]),
    (tr("Confidentialité"), "lock", [
        ("privacy", "privacy", None, "lock", tr("Caméra & micro")),
        ("vault", "vault", None, "vault", tr("Coffre-fort")),
        ("twofa", "twofa", None, "key", tr("2FA")),
        ("identity", "identity", None, "identity", tr("Identité")),
        ("web", "web", None, "network", tr("Sites web")),
    ]),
    (tr("Système"), "settings", [
        ("health", "health", None, "shield", tr("Santé de la suite")),
        ("support", "support", None, "info", tr("Support & assistance")),
        ("pc", "pc", None, "settings", tr("Mon PC")),
        ("shred", "shred", None, "edit", tr("Effacement sécurisé")),
        ("uninstall", "uninstall", None, "shield", tr("Désinstallation")),
        ("terminal", "terminal", None, "edit", tr("Terminal")),
        ("guides", "guides", None, "info", tr("Guides")),
        ("updates", "updates", None, "refresh", tr("Mises à jour")),
        ("settings", "settings", None, "edit", tr("Paramètres")),
        ("patchnote", "patchnote", None, "info", tr("Notes de version")),
    ]),
]


class SecuritySuiteApp:
    def __init__(self, root: tk.Tk, minimized: bool = False):
        self.root = root
        self.state = AppState.load()
        self.admin = is_admin()
        self.privileges = enable_privileges() if self.admin else set()
        self.netinfo = None            # type du réseau actuel (network/netprofile.py), relu toutes les 20 s
        self.notices = NotificationCenter()
        self.status = None             # état de protection global (ui/status.py), recalculé toutes les 3 s
        import threading
        self._site_lists = None        # bases de sites partagées (~1M domaines) : chargées une seule fois
        self._lists_lock = threading.Lock()
        self._auto_vpn_tried: dict[str, float] = {}
        # Initialisés AVANT la création des pages (certaines les lisent dès leur construction).
        import queue as _queue
        self._realtime_service = None
        self._realtime_q: "_queue.Queue" = _queue.Queue()
        self._realtime_log: list = []
        self._update_available = None    # manifeste de mise à jour détecté (page « Mises à jour »)
        self._dev = not config.is_installed()   # copie de développement (dossier projet), pas la copie installée
        root.title(tr("Security Suite AIO") + ("  (DEV)" if self._dev else "")
                   + (tr("  —  Administrateur") if self.admin else ""))
        root.geometry("1280x820")
        root.minsize(1100, 720)
        T.apply(root)
        install_entry_context_menu(root)   # clic droit Couper/Copier/Coller sur tous les champs

        # --- Barre latérale ------------------------------------------------
        side = tk.Frame(root, bg=T.SIDEBAR, width=232)
        side.pack(side="left", fill="y")
        side.pack_propagate(False)
        brand = tk.Frame(side, bg=T.SIDEBAR)
        brand.pack(fill="x", padx=18, pady=(20, 18))
        ShieldBadge(brand, size=38, bg=T.SIDEBAR).pack(side="left")
        names = tk.Frame(brand, bg=T.SIDEBAR)
        names.pack(side="left", padx=10)
        tk.Label(names, text=tr("SECURITY SUITE"), font=T.font(11, "bold"), fg=T.TEXT, bg=T.SIDEBAR).pack(anchor="w")
        tk.Label(names, text=tr("All-In-One") + ("  ·  DEV" if self._dev else ""), font=T.font(9),
                 fg=(T.WARN if self._dev else T.MUTED), bg=T.SIDEBAR).pack(anchor="w")

        from tkinter import ttk
        # Pied FIXE (bas) : construit AVANT la zone défilante pour qu'il réserve le bas de la barre.
        foot = tk.Frame(side, bg=T.SIDEBAR)
        foot.pack(side="bottom", fill="x", padx=14, pady=14)
        # État de protection (même source que l'icône de notification) + accès à l'historique des alertes
        self.status_box = tk.Frame(foot, bg=T.SURFACE, cursor="hand2", padx=10, pady=8)
        self.status_box.pack(fill="x", pady=(0, 10))
        self.status_title = tk.Label(self.status_box, text="", font=T.font(9, "bold"), fg=T.OK, bg=T.SURFACE,
                                     anchor="w", cursor="hand2")
        self.status_title.pack(fill="x")
        self.status_lines = tk.Label(self.status_box, text="", font=T.font(8), fg=T.MUTED, bg=T.SURFACE,
                                     anchor="w", justify="left", wraplength=190, cursor="hand2")
        self.status_lines.pack(fill="x")
        self.bell = tk.Label(self.status_box, text="", font=T.font(8, "bold"), fg=T.WARN, bg=T.SURFACE, anchor="w",
                             cursor="hand2")
        self.bell.pack(fill="x")
        for w in (self.status_box, self.status_title, self.status_lines, self.bell):
            w.bind("<Button-1>", lambda e: self.show_notifications())
        if self.admin:
            tk.Label(foot, text=f"{T.icon('shield')}  " + tr("Mode administrateur"), font=T.font(9, "bold"), fg=T.OK,
                     bg=T.SIDEBAR).pack(anchor="w")
        else:
            b = tk.Label(foot, text=f"{T.icon('unlock')}  " + tr("Relancer en administrateur"), font=T.font(9, "bold"),
                         fg=T.WARN, bg=T.SIDEBAR, cursor="hand2")
            b.pack(anchor="w")
            b.bind("<Button-1>", lambda e: self.elevate())
        tk.Label(foot, text=tr("Prototype Python · Phase 3"), font=T.font(8), fg=T.MUTED, bg=T.SIDEBAR).pack(anchor="w", pady=(6, 0))

        # Zone de navigation DÉFILANTE : toutes les sections dépliées peuvent dépasser la hauteur de la fenêtre.
        nav_wrap = tk.Frame(side, bg=T.SIDEBAR)
        nav_wrap.pack(side="top", fill="both", expand=True)
        nav_canvas = tk.Canvas(nav_wrap, bg=T.SIDEBAR, highlightthickness=0, bd=0, takefocus=0)
        nav_sb = ttk.Scrollbar(nav_wrap, orient="vertical", command=nav_canvas.yview)
        nav_canvas.configure(yscrollcommand=nav_sb.set)
        nav_canvas.pack(side="left", fill="both", expand=True)
        nav_inner = tk.Frame(nav_canvas, bg=T.SIDEBAR)
        nav_win = nav_canvas.create_window((0, 0), window=nav_inner, anchor="nw")
        self._nav_canvas = nav_canvas

        def _nav_layout(_=None):
            nav_canvas.configure(scrollregion=nav_canvas.bbox("all"))
            need = nav_inner.winfo_reqheight() > nav_canvas.winfo_height()   # barre visible seulement si nécessaire
            if need and not nav_sb.winfo_ismapped():
                nav_sb.pack(side="right", fill="y")
            elif not need and nav_sb.winfo_ismapped():
                nav_sb.pack_forget()
        nav_inner.bind("<Configure>", _nav_layout)
        nav_canvas.bind("<Configure>", lambda e: (nav_canvas.itemconfigure(nav_win, width=e.width), _nav_layout()))
        # Molette : liée DIRECTEMENT au canvas et à chaque élément de nav (survoler un élément ne doit pas couper
        # le défilement — l'ancienne approche Enter/Leave le coupait dès qu'on passait sur un item).
        self._nav_wheel_accum = 0.0

        def _nav_wheel(ev):
            # Accumule les petits deltas d'un pavé tactile (sinon défilement trop brusque).
            self._nav_wheel_accum, notches = wheel_notches(self._nav_wheel_accum, ev.delta)
            if notches:
                nav_canvas.yview_scroll(-notches, "units")
            return "break"
        self._nav_wheel = _nav_wheel
        nav_canvas.bind("<MouseWheel>", _nav_wheel)

        self.nav_items: dict[str, NavItem] = {}
        self._nav_target: dict[str, tuple[str, str | None]] = {}   # nav_id -> (page, onglet)
        self._nav_section: dict[str, NavSection] = {}              # nav_id -> section (pour la déplier)
        for i, (title, sico, entries) in enumerate(SECTIONS):
            section = NavSection(nav_inner, sico, title, expanded=(i == 0))   # Protection dépliée au départ
            section.pack(fill="x")
            for nav_id, page_key, tab, ico, text in entries:
                item = NavItem(section.body, ico, text, lambda p=page_key, t=tab: self.navigate(p, tab=t))
                item.pack(fill="x", padx=(10, 0))
                self.nav_items[nav_id] = item
                self._nav_target[nav_id] = (page_key, tab)
                self._nav_section[nav_id] = section
        # Molette sur toute la nav (canvas + chaque section/élément et leurs libellés).
        def _bind_wheel(w):
            w.bind("<MouseWheel>", self._nav_wheel)
            for child in w.winfo_children():
                _bind_wheel(child)
        _bind_wheel(nav_inner)
        # L'« Historique » reste masqué tant qu'aucune analyse n'a été effectuée (apparaît au 1er rapport).
        from ..scanner import history as _history
        if not _history.has_any(config.reports_dir()):
            self.nav_items["scan-history"].pack_forget()

        # --- Zone principale : 4 vues-catégories empilées ----------------------
        main = tk.Frame(root, bg=T.BG)
        main.pack(side="left", fill="both", expand=True)
        self.pages: dict[str, tk.Frame] = {}
        for key, cls in PAGE_CLASSES.items():
            page = cls(main, self)
            page.place(x=32, y=26, relwidth=1, relheight=1, width=-64, height=-52)
            self.pages[key] = page
        self.current: str | None = None
        self.navigate("scan")   # ouverture sur Protection (Analyse antivirus)
        # --- Arrière-plan : icône de notification, fermeture = réduction ----------
        self.tray = Tray(root, {"show": self.show, "pc": lambda: self.show("pc"),
                                "network": lambda: self.show("network"), "threat": lambda: self.show("threat"),
                                "quick_scan": self.quick_scan, "notifications": self.show_notifications,
                                "toggle_overlays": self.pages["pc"].toggle_overlays, "quit": self.quit},
                         overlays_shown=lambda: self.pages["pc"].overlays_visible)
        root.protocol("WM_DELETE_WINDOW", self.on_close)
        root.bind("<Destroy>", lambda e: self.tray.stop() if e.widget is root else None, add="+")
        if minimized and self.tray.available:
            root.withdraw()
        self._watch_show_requests()
        root.after(600, self._check_killswitch)
        root.after(800, self._watch_network)
        root.after(1500, self._watch_status)
        root.after(300, self.pages["pc"].restore_overlays)  # affichages épinglés lors de la session précédente
        from ..scanner.schedule import ScanScheduler
        self._scheduler = ScanScheduler()
        root.after(4000, self._watch_schedule)
        root.after(1200, self._drain_realtime)
        if self.state.prefs.get("realtime"):          # réactiver si l'utilisateur l'avait laissée active
            root.after(2600, self.start_realtime)
        import queue as _queue2
        self._removable_q: "_queue2.Queue" = _queue2.Queue()
        self._removable_watcher = None
        root.after(1400, self._drain_removable)
        if self.state.prefs.get("removable_autoscan", True):   # surveillance USB activée par défaut
            root.after(3200, self.start_removable_watch)
        try:                                           # nettoyer un ancien exe laissé par une mise à jour
            from ..updater import apply as _ua, service as _us
            _ua.cleanup_old(_us.target_exe())
        except Exception:                              # noqa: BLE001
            pass
        root.after(5000, self._check_updates_startup)   # vérif mises à jour (si configuré + activé)
        self._start_license_gate()                       # activation (seulement si un serveur est configuré)

    # --- Activation / licence (DIVULGUÉE à l'utilisateur) ----------------------------
    def _start_license_gate(self) -> None:
        """Porte d'activation. No-op complet si aucun serveur n'est configuré (build public).

        Fail-open : on ne verrouille QUE sur un statut EXPLICITE « blocked » (dernier connu persistant,
        confirmé par le serveur). Hors ligne / serveur injoignable n'a jamais d'effet de blocage.
        """
        from .. import licensing
        self._license_lock = None
        if not licensing.license_url():
            return
        # Divulgation unique au 1er lancement (transparence).
        if not self.state.prefs.get("license_disclosed"):
            from . import license_ui
            license_ui.show_disclosure(self.root)
            self.state.set_pref("license_disclosed", True)
        self._license_state = licensing.load_state()
        if licensing.evaluate(self._license_state):
            self._show_license_lock()
        self.root.after(5200, self._license_poll)        # 1re vérif en ligne + boucle périodique

    def _show_license_lock(self) -> None:
        from . import license_ui
        if self._license_lock is None:
            self._license_lock = license_ui.LockScreen(self.root, self._license_state, self._license_check)

    def _hide_license_lock(self) -> None:
        if self._license_lock is not None:
            self._license_lock.dismiss()
            self._license_lock = None

    def _license_poll(self) -> None:
        self._license_check()
        self.root.after(6 * 3600 * 1000, self._license_poll)   # revérification toutes les 6 h

    def _license_check(self) -> None:
        """Vérification unique en arrière-plan (fail-open). Met à jour l'écran de blocage si besoin."""
        from .. import licensing
        state = self._license_state

        def work():
            return licensing.run_check(state, __version__)

        def done(res):
            if isinstance(res, Exception):
                if self._license_lock is not None:
                    self._license_lock.set_message(tr("Vérification impossible (hors ligne)."))
                return
            self._license_state = res
            licensing.save_state(res)
            if licensing.evaluate(res):
                self._hide_license_lock()      # recréer avec le message/support à jour
                self._show_license_lock()
            else:
                self._hide_license_lock()
        run_in_background(self.root, work, done)

    # --- Mises à jour ----------------------------------------------------------------
    def _check_updates_startup(self) -> None:
        from ..updater import settings
        if not settings.is_configured() or not self.state.prefs.get("auto_update", True):
            return

        def work():
            from ..updater import service
            return service.check_for_update()

        def done(res):
            if isinstance(res, Exception) or res is None:
                return
            self._update_available = res
            self.notify(tr("Mise à jour disponible : version {v}. Ouvrez « Mises à jour » pour l'installer.",
                           v=res.version), "info", page="updates", system=True)
        run_in_background(self.root, work, done)

    # --- Protection temps réel -------------------------------------------------------
    def realtime_running(self) -> bool:
        return self._realtime_service is not None and self._realtime_service.running

    def realtime_mode(self) -> str:
        return self._realtime_service.mode if self._realtime_service else ""

    def realtime_log(self) -> list:
        return list(self._realtime_log)

    def realtime_clear(self) -> None:
        self._realtime_log.clear()

    def start_realtime(self) -> None:
        if self.realtime_running():
            return
        from ..realtime.service import RealtimeService
        from ..scanner.policy import Policy
        try:
            self._realtime_service = RealtimeService(
                on_verdict=self._realtime_q.put,
                prefer_etw=bool(self.state.prefs.get("realtime_etw")), is_admin=self.admin,
                policy=Policy.from_prefs(self.state.prefs.get("default_deny")))
            self._realtime_service.start()
            self.state.set_pref("realtime", True)
            self.notify(tr("Protection temps réel activée ({m}).",
                           m=tr("ETW") if self._realtime_service.mode == "etw" else tr("sondage")), "ok",
                        page="realtime")
        except Exception as exc:  # noqa: BLE001 — ne jamais casser l'app si la surveillance échoue
            self._realtime_service = None
            self.notify(tr("Protection temps réel indisponible : {e}", e=str(exc)), "warn", page="realtime")

    def stop_realtime(self) -> None:
        if self._realtime_service is not None:
            self._realtime_service.stop()
            self._realtime_service = None
        self.state.set_pref("realtime", False)

    def default_deny_policy(self):
        from ..scanner.policy import Policy
        return Policy.from_prefs(self.state.prefs.get("default_deny"))

    def apply_default_deny(self, policy) -> None:
        """Enregistre la politique Zéro Confiance et l'applique à la surveillance en cours (à chaud)."""
        self.state.set_pref("default_deny", policy.to_dict())
        if self._realtime_service is not None:
            self._realtime_service.set_policy(policy)

    # --- Disques amovibles (analyse à l'insertion USB) -------------------------------
    def start_removable_watch(self) -> None:
        if self._removable_watcher is not None and self._removable_watcher.running:
            return
        try:
            from ..system.removable import RemovableWatcher
            self._removable_watcher = RemovableWatcher(on_insert=self._removable_q.put)
            self._removable_watcher.start()
        except Exception:  # noqa: BLE001 — ne jamais casser l'app si la surveillance USB échoue
            self._removable_watcher = None

    def stop_removable_watch(self) -> None:
        if self._removable_watcher is not None:
            self._removable_watcher.stop()
            self._removable_watcher = None

    def set_removable_watch(self, enabled: bool) -> None:
        """Active / désactive la surveillance des périphériques USB (enregistre la préférence)."""
        self.state.set_pref("removable_autoscan", bool(enabled))
        if enabled:
            self.start_removable_watch()
        else:
            self.stop_removable_watch()

    def _drain_removable(self) -> None:
        import queue as _queue
        try:
            while True:
                drive = self._removable_q.get_nowait()
                name = f"{drive.letter} {drive.label}".strip() if drive.label else drive.letter
                self.notify(tr("Périphérique amovible détecté : {d}", d=name), "info", page="scan")
                # Analyse auto si la fenêtre est visible et qu'aucune analyse n'est déjà en cours.
                page = self.pages.get("scan")
                if page is not None and not getattr(page, "running", False) and self.root.winfo_viewable():
                    self.navigate("scan")
                    page.start_drive(drive.root)
        except _queue.Empty:
            pass
        finally:
            self.root.after(1500, self._drain_removable)

    def _drain_realtime(self) -> None:
        import queue as _queue
        try:
            while True:
                v = self._realtime_q.get_nowait()
                self._realtime_log.append(v)
                if len(self._realtime_log) > 1000:
                    del self._realtime_log[:len(self._realtime_log) - 1000]
                if v.alerting:
                    name = v.event.name or (v.event.image.rsplit("\\", 1)[-1] if v.event.image else str(v.event.pid))
                    msg = (tr("Programme non autorisé (Zéro Confiance) : {n}", n=name) if v.denied
                           else tr("Programme suspect détecté : {n}", n=name))
                    self.notify(msg, "danger", page="realtime", system=True)
                page = self.pages.get("realtime")
                if page is not None and self.current == "realtime":
                    page.push(v)
        except _queue.Empty:
            pass
        finally:
            self.root.after(1000, self._drain_realtime)

    def navigate(self, key: str, tab: str | None = None, **kwargs) -> None:
        """`key` = clé de page. Un sous-élément « Réseau » passe en plus l'onglet à sélectionner."""
        page = self.pages[key]
        page.tkraise()
        self.current = key
        if tab is not None and hasattr(page, "tabs"):
            page.tabs.select(tab)
        # Surbrillance : l'élément dont (page, onglet) correspond, sinon le premier de cette page.
        sel = next((nid for nid, (pk, tb) in self._nav_target.items() if pk == key and tb == tab), None)
        if sel is None:
            sel = next((nid for nid, (pk, _tb) in self._nav_target.items() if pk == key), None)
        for nid, item in self.nav_items.items():
            item.set_selected(nid == sel)
        if sel in self._nav_section:          # déplie la section de l'élément sélectionné
            self._nav_section[sel].open()
        page.on_show(**kwargs)

    # --- Planification des analyses --------------------------------------------------
    def reveal_history(self) -> None:
        """Affiche l'entrée « Historique » dans la barre (après la 1re analyse) et rafraîchit la page."""
        item = self.nav_items.get("scan-history")
        if item is not None and not item.winfo_ismapped():
            before = self.nav_items.get("quarantine")
            item.pack(fill="x", padx=(10, 0), before=before)
        page = self.pages.get("history")
        if page is not None and self.current == "history":
            page.on_show()

    def schedule_changed(self) -> None:
        self._scheduler.reset()

    def _update_schedule_status(self, state: str, detail: str) -> None:
        page = self.pages.get("schedule")
        if page is not None and hasattr(page, "update_status"):
            page.update_status(state, detail)

    def _watch_schedule(self) -> None:
        try:
            self._tick_schedule()
        finally:
            self.root.after(30000, self._watch_schedule)   # réévalue toutes les 30 s

    def _tick_schedule(self) -> None:
        import time
        from datetime import datetime
        from ..scanner import schedule as sm
        from ..system import idle as idle_mod
        sched = sm.Schedule.from_dict(self.state.prefs.get("scan_schedule"))
        if not sched.enabled:
            self._scheduler.reset()
            return self._update_schedule_status(sm.OFF, "")
        if self.pages["scan"].running:        # une analyse tourne déjà : ne pas en relancer
            return
        last = self.state.prefs.get("scan_schedule_last")
        last_dt = datetime.fromtimestamp(last) if last else None
        now = datetime.now()
        need_idle = sched.idle_mode and sm.due(sched, last_dt, now)
        facts = idle_mod.collect() if need_idle else idle_mod.IdleFacts()
        idle_ok = idle_mod.is_idle(facts) if need_idle else False
        state = self._scheduler.evaluate(sched, last_dt, now, idle_ok)
        detail = ""
        if state == sm.SCHEDULED:
            detail = tr("Prochaine analyse : {freq} à {time}.",
                        freq=tr(_FREQ_LABELS.get(sched.frequency, sched.frequency)), time=sched.time)
        elif state == sm.WAITING:
            detail = tr("Activité en cours ({r}) : le décompte reprendra au repos.",
                        r=idle_mod.activity_reason(facts) or tr("activité détectée"))
        elif state == sm.COUNTING:
            detail = tr("Inactif : lancement dans environ {m} min.",
                        m=max(0, int(self._scheduler.idle_remaining(sched, now) / 60)))
        self._update_schedule_status(state, detail)
        if state == sm.RUN:
            self.state.set_pref("scan_schedule_last", time.time())   # échéance consommée
            self._scheduler.reset()
            self.notify(tr("Analyse planifiée lancée."), "info", page="scan")
            self.pages["scan"].start_scheduled(sched)

    # --- Fenêtre / arrière-plan ------------------------------------------------------
    def show(self, page: str | None = None) -> None:
        self.root.deiconify()
        self.root.state("normal")
        self.root.lift()
        self.root.focus_force()
        if page:
            self.navigate(page)

    def on_close(self) -> None:
        """Bouton × : réduit dans la zone de notification (si disponible et activé), sinon quitte."""
        if self.tray.available and self.state.prefs.get("close_to_tray", True):
            self.root.withdraw()
            if not self.state.prefs.get("tray_hint_shown"):
                self.state.set_pref("tray_hint_shown", True)
                self.tray.notify(tr("L'application continue en arrière-plan (affichages épinglés, surveillance). "
                                 "Clic droit sur l'icône du bouclier → Quitter pour la fermer."))
        else:
            self.quit()

    def quit(self) -> None:
        # Ne rien laisser tourner derrière soi : un Tor orphelin garderait le port 9050 et bloquerait le
        # prochain démarrage ; le proxy et la surveillance s'arrêtent avec l'application.
        net = self.pages.get("network")
        # Le sinkhole DNS s'arrête aussi, mais le DNS système reste pointé sur 127.0.0.1 (la restauration exige
        # l'administrateur) : au prochain lancement, le résolveur local est relancé automatiquement (_sink_autostart).
        for stop in (lambda: net.tor.stop() if net and net.tor.proc else None,
                     lambda: net.proxy.stop() if net and net.proxy else None,
                     lambda: net.guard.stop() if net and net.guard else None,
                     lambda: net.sink.stop() if net and getattr(net, "sink", None) else None,
                     lambda: self.pages["threat"].monitor.stop() if self.pages["threat"].monitor.running else None,
                     lambda: self._realtime_service.stop() if self._realtime_service else None,
                     lambda: self.stop_removable_watch()):
            try:
                stop()
            except Exception:
                pass
        self.tray.stop()
        self.root.destroy()

    def restart(self) -> None:
        """Relance l'application (ex. changement de langue : tous les textes sont reconstruits)."""
        import subprocess
        instance.release()  # la nouvelle instance doit pouvoir prendre le verrou
        if config.FROZEN:
            subprocess.Popen([sys.executable], cwd=str(Path(sys.executable).parent))
        else:
            script = Path(sys.argv[0]).resolve() if sys.argv and sys.argv[0].endswith(".py") else \
                Path(__file__).resolve().parents[2] / "run_gui.py"
            subprocess.Popen([sys.executable, str(script)], cwd=str(script.parent))
        self.quit()

    def _watch_show_requests(self) -> None:
        """Un second lancement (raccourci, démarrage auto…) demande à cette instance de s'afficher."""
        if instance.consume_show_request():
            self.show()
        self.root.after(800, self._watch_show_requests)

    def window_visible(self) -> bool:
        try:
            return self.root.state() not in ("withdrawn", "iconic")
        except tk.TclError:
            return False

    def notify(self, message: str, state: str = "info", page: str | None = None, system: bool = False) -> None:
        """Point d'entrée UNIQUE des messages : historique, dédoublonnage, toast si la fenêtre est visible,
        notification Windows sinon (alertes) ou si `system` est demandé."""
        r = route(state, self.window_visible(), system)
        if not self.notices.push(message, state, page, record=r.record):
            return   # même message il y a moins de 20 s
        if r.toast:
            try:
                Toast(self.root, message, state)
            except tk.TclError:
                pass
        if r.system:
            self.tray.notify(message)
        self._update_bell()

    def toast(self, message: str, state: str = "ok") -> None:
        self.notify(message, state)

    def shared_lists(self):
        """Bases de sites (webcheck) chargées une seule fois et partagées (Sites web + sinkhole DNS).
        À appeler dans un thread de fond (le chargement lit ~150 Mo)."""
        from ..webcheck import SiteLists
        with self._lists_lock:
            if self._site_lists is None:
                self._site_lists = SiteLists()
            return self._site_lists

    def quick_scan(self) -> None:
        self.show()
        self.navigate("scan", start="quick")

    # --- État de protection ------------------------------------------------------------
    def _facts(self) -> Facts:
        net, threat = self.pages["network"], self.pages["threat"]
        ks_state, ks = net.fw.killswitch_state()
        vpn = net.vpn.active.name if net.vpn.active and net.vpn.is_up() else None
        det = getattr(threat.monitor, "detector", None)
        return Facts(killswitch=ks_state, killswitch_mode=str(ks.get("mode", "")),
                     guard=net.guard.state if net.guard else "off", vpn=vpn, tor=bool(net.tor.running),
                     threats=len(det.active) if det else 0, threat_monitor=bool(threat.monitor.running),
                     public_network=bool(self.netinfo and self.netinfo.kind == "public"),
                     unread_danger=sum(1 for n in self.notices.items if not n.read and n.state == "danger"))

    def _watch_status(self) -> None:
        from .widgets import run_in_background
        run_in_background(self.root, lambda: evaluate(self._facts()), self._status_ready)
        self.root.after(3000, self._watch_status)

    def _status_ready(self, st) -> None:
        if isinstance(st, Exception):
            return
        self.status = st
        color = T.STATUS_COLORS.get(st.level, T.OK)
        self.status_title.configure(text=f"{T.icon('shield')}  {st.title}", fg=color)
        self.status_lines.configure(text="\n".join(t for _, t in st.lines[:3]))
        self.tray.set_status(st.level, st.tooltip)

    def _update_bell(self) -> None:
        n = self.notices.unread
        worst = self.notices.worst_unread
        self.bell.configure(text=tr("{n} notification(s) non lue(s)", n=n) if n else "",
                            fg=T.STATUS_COLORS.get(worst or "info", T.MUTED))

    def show_notifications(self) -> None:
        import time
        self.show()
        d = Dialog(self.root, tr("Notifications"), width=640)
        if not self.notices.items:
            label(d.body, tr("Aucune notification pour le moment."), 10, fg=T.MUTED).pack(anchor="w")
        box = tk.Frame(d.body, bg=T.SURFACE)
        box.pack(fill="both", expand=True)
        for n in list(self.notices.items)[:30]:
            row = tk.Frame(box, bg=T.SURFACE)
            row.pack(fill="x", pady=2)
            tk.Label(row, text=T.icon({"warn": "warning", "danger": "error"}.get(n.state, "info")),
                     font=T.icon_font(11), fg=T.STATUS_COLORS.get(n.state, T.ACCENT), bg=T.SURFACE).pack(side="left")
            when = time.strftime("%d/%m %H:%M", time.localtime(n.when))
            text = n.message + (f"  (×{n.count})" if n.count > 1 else "")
            tk.Label(row, text=when, font=T.font(8), fg=T.MUTED, bg=T.SURFACE, width=11).pack(side="left", padx=6)
            tk.Label(row, text=text, font=T.font(9, "bold" if not n.read else "normal"), fg=T.TEXT, bg=T.SURFACE,
                     wraplength=470, justify="left", anchor="w").pack(side="left", fill="x", expand=True)
        self.notices.mark_read()
        self._update_bell()

        def clear():
            self.notices.clear()
            self._update_bell()
            d.destroy()
        from tkinter import ttk
        ttk.Button(d.buttons, text=tr("Fermer"), style="Accent.TButton", command=d.destroy).pack(side="right")
        ttk.Button(d.buttons, text=tr("Tout effacer"), style="Ghost.TButton", command=clear).pack(side="right", padx=8)
        d.show_modal()

    def elevate(self) -> None:
        if not confirm(self.root, tr("Mode administrateur"),
                       tr("L'application va redémarrer avec les droits administrateur (invite Windows UAC). "
                       "Ce mode permet d'analyser les fichiers protégés, de les mettre en quarantaine et "
                       "d'utiliser le kill switch / pare-feu.\n\nLe coffre-fort sera verrouillé.")):
            return
        self.elevate_now()

    def elevate_now(self) -> None:
        instance.release()  # la nouvelle instance (administrateur) doit pouvoir prendre le verrou
        if relaunch_elevated():
            self.quit()
        else:
            instance.acquire()
            self.toast(tr("Élévation annulée"), "warn")

    # --- Type de réseau et VPN automatique ------------------------------------------------
    def refresh_network(self) -> None:
        from ..network import netprofile
        from .widgets import run_in_background
        trusted = set(self.state.prefs.get("trusted_networks", []))
        run_in_background(self.root, lambda: netprofile.current(trusted), self._network_ready)

    def _watch_network(self) -> None:
        self.refresh_network()
        self.root.after(20000, self._watch_network)

    def _network_ready(self, info) -> None:
        import time
        if isinstance(info, Exception):
            return
        prev, self.netinfo = self.netinfo, info
        if prev is not None and (prev.key != info.key or prev.kind != info.kind) and info.kind == "public":
            self.notify(tr("Réseau public détecté : {name}", name=info.name or info.interface), "warn",
                        page="network", system=True)
        if info.kind == "public" and self.state.prefs.get("auto_vpn") and self.state.prefs.get("auto_vpn_profile"):
            last = self._auto_vpn_tried.get(info.key, 0)
            net = self.pages["network"]
            if time.time() - last > 600 and not (net.vpn.active and net.vpn.is_up()):
                self._auto_vpn_tried[info.key] = time.time()
                net.auto_vpn_connect(info)

    def _check_killswitch(self) -> None:
        net = self.pages["network"]
        if net.fw.killswitch_active():
            if confirm(self.root, tr("Kill switch actif"),
                       tr("Le kill switch est toujours actif : le trafic Internet hors VPN/Tor est bloqué. "
                       "Voulez-vous ouvrir la page Réseau pour le gérer ?")):
                self.navigate("network")
                net.tabs.select("fw")


def relaunch_elevated(args: list[str] | None = None) -> bool:
    """Relance l'application via l'invite UAC ; True si l'utilisateur a accepté."""
    if config.FROZEN:
        return relaunch_as_admin(args=args)
    script = Path(sys.argv[0]).resolve() if sys.argv and sys.argv[0].endswith(".py") else \
        Path(__file__).resolve().parents[2] / "run_gui.py"
    return relaunch_as_admin(script, args)


def wants_admin(prefs: dict, admin: bool, argv: list[str]) -> bool:
    """Option « Toujours lancer en administrateur » (désactivée par défaut) : faut-il demander l'élévation ?"""
    return bool(prefs.get("always_admin")) and not admin and NO_ELEVATE not in argv


NO_ELEVATE = "--no-elevate"


APPLY_UPDATE_FLAG = "--apply-update"


def _handle_apply_update(argv: list) -> None:
    """Instance (souvent élevée) chargée UNIQUEMENT de remplacer l'exe par la mise à jour téléchargée, puis de
    relancer. Paramètres validés : la cible doit s'appeler Mon_AV.exe et la source être sous le dossier de données."""
    import time
    from pathlib import Path
    from .. import config
    from ..updater.apply import apply_update, relaunch
    try:
        i = argv.index(APPLY_UPDATE_FLAG)
        staged, target = Path(argv[i + 1]), Path(argv[i + 2])
    except (ValueError, IndexError):
        return
    data = config.data_dir().resolve()
    if (target.name.lower() not in ("secsuite.exe", "secsuite_dev.exe")
            or data not in staged.resolve().parents or not staged.is_file()):
        return                       # paramètres non conformes : on ne touche à rien
    time.sleep(1.5)                  # laisse l'ancienne instance se fermer (libère le verrou / le fichier)
    try:
        apply_update(staged, target)
        relaunch(target)
    except OSError:
        pass


def main() -> None:
    from ..system import elevated
    if APPLY_UPDATE_FLAG in sys.argv:              # remplacement d'exe par la mise à jour (peut être élevé)
        _handle_apply_update(sys.argv)
        return
    if elevated.FLAG in sys.argv:  # tâche ponctuelle en administrateur (invite UAC), sans interface
        sys.exit(elevated.handle(sys.argv))
    if not instance.acquire():  # déjà lancée (souvent réduite près de l'horloge) : on la réaffiche
        instance.ask_running_instance_to_show()
        return
    if wants_admin(AppState.load().prefs, is_admin(), sys.argv):
        instance.release()  # l'instance administrateur doit pouvoir prendre le verrou
        if relaunch_elevated([autostart.MINIMIZED_FLAG] if autostart.started_minimized() else []):
            return
        instance.acquire()  # élévation refusée : on continue en utilisateur standard
    T.enable_hidpi()
    root = tk.Tk()
    SecuritySuiteApp(root, minimized=autostart.started_minimized())
    root.mainloop()


if __name__ == "__main__":
    main()
