"""Page « Tor » (sous-fonctionnalité Réseau isolée) : démarrage/arrêt du démon Tor, choix de tor.exe,
progression de l'amorçage, réutilisation d'un Tor déjà lancé.

Le contrôleur Tor vit sur NetworkPage (`net.tor`), partagé avec le Proxy (chaîne terminée par Tor) et
le kill switch ; `tor_exe` (chemin de l'exécutable) est porté ici et lu par le kill switch via
`net.tor_tab.tor_exe`."""

from __future__ import annotations

import tkinter as tk
from pathlib import Path
from tkinter import filedialog, ttk

from ....network.tor import TOR_DOWNLOAD_URL, find_tor
from ....i18n import tr
from ... import theme as T
from ...widgets import Card, Dialog, alert, label, open_uri, set_toggle, status_pill
from ...risk import risk_confirm


class TorTab(tk.Frame):
    def __init__(self, master, net):
        super().__init__(master, bg=T.BG)
        self.net = net            # NetworkPage : état partagé (net.tor) + net.app
        self.app = net.app
        tor = Card(self, padding=18)
        tor.pack(fill="x")
        head = tk.Frame(tor.body, bg=T.SURFACE)
        head.pack(fill="x")
        label(head, tr("Réseau Tor"), 12, "bold").pack(side="left")
        self.tor_pill = tk.Frame(head, bg=T.SURFACE)
        self.tor_pill.pack(side="left", padx=12)
        self.tor_btn = ttk.Button(head, text=tr("Démarrer"), style="Start.TButton", command=self.toggle_tor)
        self.tor_btn.pack(side="right")
        ttk.Button(head, text=tr("Choisir tor.exe…"), style="Ghost.TButton", command=self.pick_tor).pack(side="right", padx=8)
        ttk.Button(head, text=tr("Télécharger Tor"), style="Ghost.TButton",
                   command=lambda: open_uri(self, TOR_DOWNLOAD_URL)).pack(side="right")
        self.tor_info = label(tor.body, "", 9, fg=T.MUTED, anchor="w", justify="left", wraplength=900)
        self.tor_info.pack(fill="x", pady=(8, 0))
        self.tor_progress = ttk.Progressbar(tor.body, style="Accent.Horizontal.TProgressbar", maximum=100)
        self.tor_progress.pack(fill="x", pady=(8, 0))
        self.tor_exe = find_tor()

    def _pill(self, holder, text, state):
        for w in holder.winfo_children():
            w.destroy()
        status_pill(holder, text, state).pack()

    def pick_tor(self):
        f = filedialog.askopenfilename(parent=self, title="tor.exe", filetypes=[("tor.exe", "tor.exe"), (tr("Exécutable"), "*.exe")])
        if f:
            self.tor_exe = Path(f)
            self.net.refresh()

    def toggle_tor(self):
        tor = self.net.tor
        if not risk_confirm(self, self.app, "tor", "off" if tor.running else "on"):
            return
        import psutil
        from ....network.tor import TorAlreadyRunning
        if tor.running:
            try:
                tor.stop()
            except psutil.Error as exc:
                alert(self, tr("Tor"), tr("Impossible d'arrêter ce Tor (lancé en administrateur ?) : {e}", e=exc), "warn")
        else:
            try:
                tor.start(self.tor_exe)
            except TorAlreadyRunning as exc:
                choice = self._tor_existing_dialog(exc)
                if choice == "reuse":
                    tor.adopt(exc.pid, exc.port)
                    self.app.toast(tr("Tor existant réutilisé (PID {pid})", pid=exc.pid))
                elif choice == "restart":
                    try:
                        tor.start(self.tor_exe, restart_existing=True)
                    except psutil.AccessDenied:
                        alert(self, tr("Tor"), tr("Ce Tor a été lancé avec les droits administrateur : relancez l'application en "
                                                  "administrateur pour le redémarrer, ou choisissez « Réutiliser »."), "warn")
                    except (RuntimeError, OSError, psutil.Error) as e2:
                        alert(self, tr("Tor"), str(e2), "danger")
            except FileNotFoundError as exc:
                alert(self, tr("Tor"), tr('{exc}\n\nTéléchargez le « Tor Expert Bundle » (ou Tor Browser) depuis torproject.org, puis indiquez tor.exe avec « Choisir tor.exe… ».', exc=exc), "warn")
            except (RuntimeError, OSError) as exc:
                alert(self, tr("Tor"), str(exc), "danger")
        self.net.refresh()

    def _tor_existing_dialog(self, exc) -> str | None:
        d = Dialog(self, tr("Tor est déjà lancé"), width=520)
        label(d.body, tr("Un Tor tourne déjà sur ce PC (PID {pid}, port {port}) — souvent laissé par une session précédente "
                         "de l'application. Vous pouvez le réutiliser tel quel, ou le redémarrer pour que l'application le "
                         "contrôle (journal, progression).", pid=exc.pid, port=exc.port),
              10, wraplength=470, justify="left", anchor="w").pack(fill="x")

        def pick(v):
            d.result = v
            d.destroy()
        ttk.Button(d.buttons, text=tr("Réutiliser"), style="Accent.TButton", command=lambda: pick("reuse")).pack(side="right")
        ttk.Button(d.buttons, text=tr("Redémarrer"), style="Ghost.TButton", command=lambda: pick("restart")).pack(side="right", padx=8)
        ttk.Button(d.buttons, text=tr("Annuler"), style="Ghost.TButton", command=d.destroy).pack(side="left")
        return d.show_modal()

    def refresh(self):
        tor = self.net.tor
        exe = tor.exe or self.tor_exe
        if tor.running:
            b = tor.bootstrap
            text = tr("Connecté") if b == 100 else tr('Amorçage {b}%', b=b)
            if tor.external:
                text = tr("Connecté (Tor existant, PID {pid})", pid=tor.external)
            self._pill(self.tor_pill, text, "ok" if b == 100 else "info")
            set_toggle(self.tor_btn, True, tr("Démarrer"), tr("Arrêter"))
            self.tor_progress.configure(value=b)
            self.tor_info.configure(text=tr('{exe}  ·  SOCKS 127.0.0.1:{socks_port}', exe=exe, socks_port=tor.socks_port)
                                         + (f"  ·  {tor.log[-1][-90:]}" if tor.log else ""))
        else:
            self._pill(self.tor_pill, tr("Arrêté") if exe else tr("Non installé"), "off" if exe else "warn")
            set_toggle(self.tor_btn, False, tr("Démarrer"), tr("Arrêter"))
            self.tor_progress.configure(value=0)
            self.tor_info.configure(text=str(exe) if exe else tr("tor.exe introuvable : installez Tor Browser ou le "
                                                              "Tor Expert Bundle, puis « Choisir tor.exe… »."))

    def on_show(self, **_):
        pass
