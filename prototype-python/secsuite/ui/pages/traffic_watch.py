"""Onglet « Surveiller un programme » de l'Analyse du trafic.

On choisit un fichier (.exe ou tout autre : on suit alors le programme qui l'ouvre) ; la suite suit ce
programme et TOUS les processus qu'il lance, et n'affiche que leur trafic : hôtes contactés, domaines,
octets envoyés / reçus, journal des processus. Logique dans secsuite.network.capture.watch (sans Tk).
"""

from __future__ import annotations

import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, ttk

from ...i18n import tr
from ...network.capture import Frame, write_pcapng
from ...network.capture.watch import ProgramWatch, associated_program, launch
from ...pcinfo.inventory import fmt_bytes
from ...system import is_admin
from .. import theme as T
from ..widgets import Card, alert, confirm, label, make_tree, run_in_background, set_toggle, status_pill


class WatchPanel:
    def __init__(self, f: tk.Frame, page):
        self.page, self.file, self._busy, self._last = page, "", False, 0.0
        top = Card(f, padding=16)
        top.pack(fill="x")
        row = tk.Frame(top.body, bg=T.SURFACE)
        row.pack(fill="x")
        label(row, tr("Fichier"), 9, "bold", T.MUTED).pack(side="left")
        self.file_lbl = label(row, tr("Aucun fichier choisi"), 10, fg=T.MUTED, anchor="w")
        self.file_lbl.pack(side="left", fill="x", expand=True, padx=10)
        ttk.Button(row, text=tr("Choisir un fichier…"), style="Accent.TButton", command=self.pick).pack(side="right")
        ttk.Button(row, text=tr("Analyse approfondie"), style="Ghost.TButton",
                   command=self.deep_analysis).pack(side="right", padx=8)
        info = tk.Frame(top.body, bg=T.SURFACE)
        info.pack(fill="x", pady=(8, 0))
        self.av_pill = tk.Frame(info, bg=T.SURFACE)
        self.av_pill.pack(side="left")
        self.info_lbl = label(info, "", 9, fg=T.MUTED, anchor="w", justify="left", wraplength=900)
        self.info_lbl.pack(side="left", fill="x", expand=True, padx=(8, 0))

        modes = tk.Frame(top.body, bg=T.SURFACE)
        modes.pack(fill="x", pady=(10, 0))
        self.mode = tk.StringVar(value="wait")
        ttk.Radiobutton(modes, text=tr("Je le lance moi-même (attendre son démarrage)"), value="wait",
                        variable=self.mode).pack(side="left", padx=(0, 18))
        ttk.Radiobutton(modes, text=tr("Le lancer maintenant"), value="launch", variable=self.mode).pack(side="left")
        label(top.body, tr("« Le lancer maintenant » exécute RÉELLEMENT le fichier sur ce PC (ce n'est pas un bac à sable) : "
                           "il est d'abord analysé par l'antivirus. En mode administrateur, il est lancé sans vos droits "
                           "administrateur. Toutes les instances du programme et leurs processus enfants sont suivies."),
              9, fg=T.WARN, wraplength=1000, justify="left", anchor="w").pack(fill="x", pady=(6, 0))

        btns = tk.Frame(top.body, bg=T.SURFACE)
        btns.pack(fill="x", pady=(10, 0))
        self.toggle_btn = ttk.Button(btns, text=tr("Démarrer la surveillance"), style="Start.TButton", command=self.toggle)
        self.toggle_btn.pack(side="left")
        ttk.Button(btns, text=tr("Voir ses paquets"), style="Ghost.TButton", command=self.show_packets).pack(side="left", padx=8)
        ttk.Button(btns, text=tr("Exporter le rapport…"), style="Ghost.TButton", command=self.export).pack(side="right")
        ttk.Button(btns, text=tr("Enregistrer ses paquets…"), style="Ghost.TButton",
                   command=self.save_packets).pack(side="right", padx=8)

        stats = tk.Frame(f, bg=T.BG)
        stats.pack(fill="x", pady=(10, 10))
        self.stat = {}
        for key, title, color in (("up", tr("↑ Envoyé"), T.WARN), ("down", tr("↓ Reçu"), T.OK),
                                  ("pk", tr("Paquets"), T.TEXT), ("hosts", tr("Hôtes contactés"), T.ACCENT),
                                  ("procs", tr("Processus suivis"), T.TEXT), ("alerts", tr("Alertes"), T.DANGER)):
            c = Card(stats, padding=12)
            c.pack(side="left", fill="x", expand=True, padx=(0, 8))
            label(c.body, title, 9, fg=T.MUTED).pack(anchor="w")
            self.stat[key] = label(c.body, "—", 14, "bold", fg=color)
            self.stat[key].pack(anchor="w")

        pw = ttk.PanedWindow(f, orient="vertical")
        pw.pack(fill="both", expand=True)
        hosts = Card(pw, padding=0)
        self.hosts = make_tree(hosts.body, [("proto", tr("PROTOCOLE"), 110, False), ("addr", tr("ADRESSE DISTANTE"), 220, False),
                                            ("port", tr("PORT"), 70, False), ("names", tr("DOMAINES"), 320, True),
                                            ("up", tr("↑ ENVOYÉ"), 100, False), ("down", tr("↓ REÇU"), 100, False),
                                            ("pk", tr("PAQUETS"), 80, False), ("proc", tr("PROCESSUS"), 140, False)])
        pw.add(hosts, weight=3)
        bottom = tk.Frame(pw, bg=T.BG)
        procs = Card(bottom, padding=0)
        procs.pack(side="left", fill="both", expand=True, padx=(0, 8))
        self.procs = make_tree(procs.body, [("name", tr("PROCESSUS"), 160, False), ("pid", "PID", 70, False),
                                            ("why", tr("RAISON"), 140, False), ("state", tr("ÉTAT"), 110, True)], height=5)
        log = Card(bottom, padding=0)
        log.pack(side="left", fill="both", expand=True)
        self.log = tk.Text(log.body, height=6, bg=T.SURFACE, fg=T.MUTED, relief="flat", font=("Consolas", 9),
                           wrap="word", padx=10, pady=6)
        self.log.pack(fill="both", expand=True)
        self.log.tag_configure("alert", foreground=T.DANGER)
        self.log.configure(state="disabled")
        pw.add(bottom, weight=2)

    # ------------------------------------------------------------------ fichier
    def pick(self):
        if self.page.watch:
            return alert(self.page, tr("Surveiller un programme"), tr("Arrêtez d'abord la surveillance en cours."), "warn")
        path = filedialog.askopenfilename(parent=self.page, title=tr("Fichier à surveiller"),
                                          filetypes=[(tr("Programmes"), "*.exe"), (tr("Tous les fichiers"), "*.*")])
        if path:
            self.set_file(path)

    def deep_analysis(self):
        from ..deep_report import DeepReportWindow, pick_and_analyze
        if self.file:
            DeepReportWindow(self.page, self.page.app, Path(self.file))
        else:
            pick_and_analyze(self.page, self.page.app)

    def set_file(self, path: str):
        self.file = str(Path(path))
        self.file_lbl.configure(text=self.file, fg=T.TEXT)
        exe = associated_program(self.file)
        prog = (tr("Programme associé : {exe}", exe=exe) if exe and exe.lower() != self.file.lower()
                else "" if exe else tr("Aucun programme associé à ce type de fichier."))
        self._pill(tr("Analyse…"), "info")
        self.info_lbl.configure(text=prog)
        self.verdict = None

        def done(res):
            if isinstance(res, Exception):
                self._pill(tr("Analyse impossible"), "warn")
                self.info_lbl.configure(text=(prog + "  ·  " if prog else "") + str(res))
                return
            self.verdict = res
            state = {"malicious": "danger", "suspicious": "warn", "clean": "ok", "whitelisted": "ok"}.get(
                res.verdict.value, "info")
            text = {"malicious": tr("Malveillant"), "suspicious": tr("Suspect"), "clean": tr("Aucune menace"),
                    "whitelisted": tr("Liste blanche")}.get(res.verdict.value, res.verdict.value)
            self._pill(text, state)
            self.info_lbl.configure(text="  ·  ".join(x for x in (prog, f"SHA-256 {res.sha256[:16]}…" if getattr(res, "sha256", "")
                                                                  else "", res.source) if x))
        from ...cli import build_scanner
        run_in_background(self.page, lambda: build_scanner().scan_file(self.file), done)

    def _pill(self, text, state):
        for w in self.av_pill.winfo_children():
            w.destroy()
        status_pill(self.av_pill, text, state).pack()

    # ------------------------------------------------------------------ surveillance
    def toggle(self):
        page = self.page
        if page.watch:
            page.watch.stop()
            page.session.portmap.refresh = 1.5
            self._final = page.watch
            page.watch = None
            set_toggle(self.toggle_btn, False, tr("Démarrer la surveillance"), tr("Arrêter la surveillance"))
            page.app.toast(tr("Surveillance arrêtée (la capture continue)"))
            return
        if not self.file:
            return alert(page, tr("Surveiller un programme"), tr("Choisissez d'abord un fichier."), "warn")
        launching = self.mode.get() == "launch"
        if launching:
            v = getattr(self, "verdict", None)
            verdict = v.verdict.value if v else "unknown"
            q = tr("Exécuter « {name} » sur ce PC et surveiller tout son trafic ?", name=Path(self.file).name)
            if verdict in ("malicious", "suspicious"):
                q = tr("ATTENTION : l'antivirus juge ce fichier {v}. L'exécuter peut infecter ce PC. Continuer quand même ?",
                       v=tr("Malveillant") if verdict == "malicious" else tr("Suspect"))
            elif verdict not in ("clean", "whitelisted"):
                q += "\n\n" + tr("L'analyse antivirus n'est pas terminée ou a échoué.")
            if not confirm(page, tr("Lancer et surveiller"), q, danger=verdict not in ("clean", "whitelisted")):
                return
        if not page.session.running:  # la surveillance s'appuie sur la capture : on la démarre sur toutes les interfaces
            page.iface_box.current(0)
            page.toggle()
            if not page.session.running:
                return
        page.session.portmap.refresh = 0.5  # attribution aux processus plus fine pendant la surveillance
        pid = None
        if launching:
            try:
                pid = launch(self.file, is_admin())
            except OSError as exc:
                return alert(page, tr("Lancer et surveiller"), str(exc), "danger")
        w = ProgramWatch(self.file, launched_pid=pid)
        w.start()
        page.watch = w
        self._final = None
        set_toggle(self.toggle_btn, True, tr("Démarrer la surveillance"), tr("Arrêter la surveillance"))
        page.app.toast(tr("Surveillance de {name} démarrée", name=Path(self.file).name), "info")
        page._schedule()

    def tick(self):
        """Appelé par la boucle de la page (~300 ms) : rapport recalculé au plus une fois par seconde."""
        w = self.page.watch
        if not w or self._busy or time.monotonic() - self._last < 1.0:
            return
        self._busy, self._last = True, time.monotonic()
        session = self.page.session

        def work():
            w.update(session.snapshot())
            eps = sorted(w.endpoints.values(), key=lambda e: e.bytes_up + e.bytes_down, reverse=True)[:500]
            rows = [(e.proto, e.ip, e.port if e.port is not None else "", ", ".join(sorted(n for n in e.names if n)),
                     e.bytes_up, e.bytes_down, e.packets, ", ".join(sorted(x for x in e.processes if x))) for e in eps]
            with w.lock:
                procs = [(p.name, p.pid, p.reason, p.ended) for p in w.procs.values()]
            return rows, procs, list(w.events), (w.bytes_up, w.bytes_down, w.packets, len(w.endpoints), len(w.alerts))

        run_in_background(self.page, work, self._show)

    def _show(self, res):
        self._busy = False
        if isinstance(res, Exception):
            return
        rows, procs, events, (up, down, pk, hosts, alerts) = res
        self.stat["alerts"].configure(text=str(alerts), fg=T.DANGER if alerts else T.MUTED)
        self.stat["up"].configure(text=fmt_bytes(up))
        self.stat["down"].configure(text=fmt_bytes(down))
        self.stat["pk"].configure(text=str(pk))
        self.stat["hosts"].configure(text=str(hosts))
        self.stat["procs"].configure(text=str(sum(1 for p in procs if p[3] is None)) + f" / {len(procs)}")
        self.hosts.delete(*self.hosts.get_children())
        for proto, ip, port, names, bu, bd, n, proc in rows:
            self.hosts.insert("", "end", values=(proto, ip, port, names or "—", fmt_bytes(bu), fmt_bytes(bd), n, proc))
        self.procs.delete(*self.procs.get_children())
        for name, pid, why, ended in procs:
            self.procs.insert("", "end", values=(name, pid, why, tr("Terminé") if ended else tr("En cours")),
                              tags=("muted",) if ended else ("ok",))
        self.log.configure(state="normal")
        self.log.delete("1.0", "end")
        for i, (t, e) in enumerate(events):
            self.log.insert("end", ("\n" if i else "") + time.strftime("%H:%M:%S", time.localtime(t)) + "  " + e,
                            ("alert",) if e.startswith("⚠") else ())
        self.log.see("end")
        self.log.configure(state="disabled")

    # ------------------------------------------------------------------ résultats
    def _current(self):
        return self.page.watch or getattr(self, "_final", None)

    def show_packets(self):
        if not self.page.watch:
            return alert(self.page, tr("Surveiller un programme"),
                         tr("Le filtre « watched » n'est disponible que pendant la surveillance."), "warn")
        self.page.filter_var.set("watched")
        self.page.tabs.select("packets")
        self.page.apply_filter()

    def export(self):
        w = self._current()
        if not w:
            return alert(self.page, tr("Exporter le rapport…"), tr("Aucune surveillance à exporter."), "warn")
        w.update(self.page.session.snapshot())
        path = filedialog.asksaveasfilename(parent=self.page, defaultextension=".txt",
                                            initialfile=f"rapport-{Path(w.file).stem}-{time.strftime('%Y%m%d-%H%M%S')}.txt",
                                            filetypes=[(tr("Texte"), "*.txt")])
        if path:
            Path(path).write_text("\n".join(w.summary_lines()), encoding="utf-8")
            self.page.app.toast(tr("Rapport enregistré"))

    def save_packets(self):
        w = self._current()
        if not w:
            return alert(self.page, tr("Enregistrer ses paquets…"), tr("Aucune surveillance à exporter."), "warn")
        packets = [p for p in self.page.session.snapshot() if w.matches(p)]
        if not packets:
            return alert(self.page, tr("Enregistrer ses paquets…"), tr("Aucun paquet à enregistrer."), "warn")
        path = filedialog.asksaveasfilename(parent=self.page, defaultextension=".pcapng",
                                            initialfile=f"{Path(w.file).stem}-{time.strftime('%Y%m%d-%H%M%S')}.pcapng",
                                            filetypes=[(tr("Capture Wireshark"), "*.pcapng")])
        if path:
            n = write_pcapng(path, [Frame(p.ts, p.data, p.linktype, p.orig_len, p.iface) for p in packets])
            self.page.app.toast(tr("{n} paquets enregistrés (ouvrable dans Wireshark)", n=n))
