"""Page Antivirus : analyses rapide / dossier / fichier, progression et résultats."""

from __future__ import annotations

import os
import queue
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, ttk

from ... import config
from ...quarantine import Quarantine, QuarantineError, delete_file
from ...pcinfo.inventory import fmt_bytes
from ...scanner import (Exclusions, ScanCache, Scanner, Verdict, VirusTotalClient, Whitelist, load_yara_rules,
                        rules_fingerprint)
from ...scanner import batch
from ...system import is_admin
from ...i18n import tr
from .. import theme as T
from ..state import RULES_DIR
from ..risk import risk_confirm
from ..widgets import Card, Dialog, alert, confirm, label, page_header


def load_exclusions() -> Exclusions:
    """Exclusions de l'utilisateur + dossiers de l'application (la quarantaine contient des fichiers chiffrés)."""
    return Exclusions.load(config.exclusions_path(), builtin={str(config.quarantine_dir())})


def fmt_duration(seconds: float) -> str:
    seconds = int(seconds)
    if seconds < 60:
        return f"{seconds} s"
    if seconds < 3600:
        return f"{seconds // 60} min {seconds % 60:02d} s"
    return f"{seconds // 3600} h {seconds % 3600 // 60:02d} min"

VERDICT_STYLE = {
    Verdict.MALICIOUS: (tr("Menace"), T.DANGER),
    Verdict.SUSPICIOUS: (tr("Suspect"), T.WARN),
    Verdict.UNKNOWN: (tr("Inconnu"), T.MUTED),
    Verdict.CLEAN: (tr("Sain"), T.OK),
    Verdict.WHITELISTED: (tr("Autorisé"), T.ACCENT),
    Verdict.LOCKED: (tr("Verrouillé"), T.MUTED),
    Verdict.ERROR: (tr("Erreur"), T.WARN),
}


class ScanPage(tk.Frame):
    def __init__(self, master, app):
        super().__init__(master, bg=T.BG)
        self.app = app
        self.events: queue.Queue = queue.Queue()
        self.stop_flag = threading.Event()
        self.running = False
        self.results = {}
        self._scan_disks: list[str] = []      # disques du scan courant (pour le rapport d'historique)
        self._scheduled = None                # Schedule si l'analyse courante est planifiée, sinon None

        page_header(self, tr("Analyse antivirus"), tr("Analyse à la demande : whitelist, signatures, YARA et VirusTotal.")).pack(fill="x", pady=(0, 18))

        # --- Choix de l'analyse ---------------------------------------------
        opts = tk.Frame(self, bg=T.BG)
        opts.pack(fill="x")
        for c in range(4):
            opts.columnconfigure(c, weight=1, uniform="o")
        self.launch_buttons = []
        for i, (ico, title, desc, cmd) in enumerate([
            ("shield", tr("Analyse rapide"), tr("Téléchargements, Bureau et fichiers temporaires (exécutables, scripts, archives)."), self.start_quick),
            ("folder", tr("Analyse d'un dossier"), tr("Analyse complète de tous les fichiers d'un dossier choisi."), self.start_folder),
            ("file", tr("Analyse d'un fichier"), tr("Vérification d'un fichier précis, avec VirusTotal si configuré."), self.start_file),
            ("view", tr("Analyse approfondie"), tr("Archive, programme ou script : détecte les techniques de malware "
                                                   "ET liste ce que le fichier touche — clés de registre, fichiers, "
                                                   "réseau — sans rien exécuter."), self.start_deep),
        ]):
            card = Card(opts, padding=18)
            card.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else 9, 0 if i == 3 else 9))
            tk.Label(card.body, text=T.icon(ico), font=T.icon_font(20), fg=T.ACCENT, bg=T.SURFACE).pack(anchor="w")
            label(card.body, title, 12, "bold").pack(anchor="w", pady=(10, 4))
            label(card.body, desc, 9, fg=T.MUTED, wraplength=250, justify="left", anchor="w").pack(anchor="w", fill="x")
            b = ttk.Button(card.body, text=tr("Lancer"), style="Accent.TButton", command=cmd)
            b.pack(anchor="w", pady=(14, 0))
            self.launch_buttons.append(b)

        self.use_vt = tk.BooleanVar(value=False)
        self.ignore_cache = tk.BooleanVar(value=False)
        vt_row = tk.Frame(self, bg=T.BG)
        vt_row.pack(fill="x", pady=(12, 0))
        self.vt_check = ttk.Checkbutton(vt_row, text=tr("Interroger VirusTotal pour les analyses de dossier "
                                                     "(lent : 4 fichiers/min avec une clé gratuite)"),
                                        variable=self.use_vt, style="Bg.TCheckbutton")
        self.vt_check.pack(side="left")
        ttk.Button(vt_row, text=tr("Exclusions…"), style="Ghost.TButton", command=self.edit_exclusions).pack(side="right")
        ttk.Checkbutton(vt_row, text=tr("Tout relire (ignorer le cache)"), variable=self.ignore_cache,
                        style="Bg.TCheckbutton").pack(side="right", padx=12)

        usb_row = tk.Frame(self, bg=T.BG)
        usb_row.pack(fill="x", pady=(8, 0))
        self.removable_watch = tk.BooleanVar(value=self.app.state.prefs.get("removable_autoscan", True))
        ttk.Checkbutton(usb_row, text=tr("Surveiller les périphériques USB et les analyser à l'insertion"),
                        variable=self.removable_watch, command=self._toggle_removable,
                        style="Bg.TCheckbutton").pack(side="left")

        # --- Progression ---------------------------------------------------
        prog = Card(self, padding=18)
        prog.pack(fill="x", pady=(14, 0))
        top = tk.Frame(prog.body, bg=T.SURFACE)
        top.pack(fill="x")
        self.prog_title = label(top, tr("Prêt"), 11, "bold")
        self.prog_title.pack(side="left")
        self.stop_btn = ttk.Button(top, text=tr("Arrêter"), style="Stop.TButton", command=self.stop_flag.set)
        self.counters = label(top, "", 9, fg=T.MUTED)
        self.counters.pack(side="right", padx=12)
        self.bar = ttk.Progressbar(prog.body, style="Accent.Horizontal.TProgressbar", mode="determinate")
        self.bar.pack(fill="x", pady=(10, 6))
        self.current = label(prog.body, tr("Choisissez un type d'analyse."), 9, fg=T.MUTED, anchor="w")
        self.current.pack(fill="x")

        # --- Résultats -----------------------------------------------------
        res = Card(self, padding=0)
        res.pack(fill="both", expand=True, pady=(14, 0))
        bar = tk.Frame(res.body, bg=T.SURFACE)
        bar.pack(fill="x", padx=16, pady=(12, 8))
        label(bar, tr("Résultats"), 11, "bold").pack(side="left")
        self.only_issues = tk.BooleanVar(value=True)
        ttk.Checkbutton(bar, text=tr("Masquer les fichiers sains et verrouillés"), variable=self.only_issues,
                        command=self._refilter).pack(side="left", padx=16)
        ttk.Button(bar, text=tr("Effacement sécurisé…"), style="Danger.TButton", command=self.shred_selected).pack(side="right")
        ttk.Button(bar, text=tr("Supprimer"), style="Ghost.TButton", command=self.delete_selected).pack(side="right", padx=8)
        ttk.Button(bar, text=tr("Whitelist"), style="Ghost.TButton", command=self.whitelist_selected).pack(side="right")
        ttk.Button(bar, text=tr("Sandbox…"), style="Ghost.TButton", command=self.sandbox_selected).pack(side="right", padx=8)
        ttk.Button(bar, text=tr("Emplacement"), style="Ghost.TButton", command=self.open_location).pack(side="right", padx=8)

        wrap = tk.Frame(res.body, bg=T.SURFACE)
        wrap.pack(fill="both", expand=True, padx=1, pady=(0, 1))
        self.tree = ttk.Treeview(wrap, columns=("verdict", "file", "source", "detail"), show="headings", selectmode="extended")
        for col, text, w, stretch in (("verdict", tr("ÉTAT"), 100, False), ("file", tr("FICHIER"), 380, True),
                                      ("source", tr("MOTEUR"), 140, False), ("detail", tr("DÉTAIL"), 300, True)):
            self.tree.heading(col, text=text, anchor="w")
            self.tree.column(col, width=w, stretch=stretch, anchor="w")
        for v, (_, color) in VERDICT_STYLE.items():
            self.tree.tag_configure(v.value, foreground=color)
        sb = ttk.Scrollbar(wrap, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

    # --- Lancement -----------------------------------------------------------
    def on_show(self, start: str | None = None, **_):
        self.vt_check.state(["!disabled"] if self.app.state.vt_configured() else ["disabled"])
        if start == "quick" and not self.running:
            self.start_quick()

    def start_quick(self):
        self._scheduled = None
        self._start("rapide", batch.quick_roots(), batch.quick_filter, use_vt=self.use_vt.get())

    def start_folder(self):
        d = filedialog.askdirectory(parent=self, title=tr("Dossier à analyser"))
        if d:
            self._scheduled = None
            self._start("dossier", [Path(d)], None, use_vt=self.use_vt.get())

    def start_file(self):
        f = filedialog.askopenfilename(parent=self, title=tr("Fichier à analyser"))
        if f:   # un fichier choisi explicitement est analysé même s'il est exclu
            self._scheduled = None
            self._start("fichier", [Path(f)], None, use_vt=True, honor_exclusions=False)

    def start_deep(self):
        from ..deep_report import pick_and_analyze
        pick_and_analyze(self, self.app)

    def _toggle_removable(self):
        want = bool(self.removable_watch.get())
        if not risk_confirm(self, self.app, "removable_autoscan", "on" if want else "off"):
            self.removable_watch.set(not want)   # annulé : on remet l'état précédent
            return
        self.app.set_removable_watch(want)

    def start_drive(self, drive_root: str):
        """Analyse d'un disque amovible (déclenchée à l'insertion d'une clé USB)."""
        self._scheduled = None
        self._start("périphérique", [Path(drive_root)], None, use_vt=False)

    def start_scheduled(self, sched):
        """Analyse complète lancée par le planificateur : disques choisis (ou tous les disques fixes)."""
        from ...system import drives as drives_mod
        roots = [Path(d) for d in (sched.disks or [])] or [Path(r) for r in drives_mod.fixed_drives()]
        self._scheduled = sched
        self._start("complète", roots, None, use_vt=False)

    def _start(self, kind: str, roots: list[Path], accept, use_vt: bool, honor_exclusions: bool = True):
        if self.running:
            return
        from ...system import drives as drives_mod
        self._scan_disks = sorted({drives_mod.display(Path(r).anchor) for r in roots if Path(r).anchor})
        self.running = True
        self.stop_flag.clear()
        self.results.clear()
        self.tree.delete(*self.tree.get_children())
        for b in self.launch_buttons:
            b.state(["disabled"])
        self.stop_btn.pack(side="right")
        self.prog_title.configure(text={"rapide": tr("Analyse rapide en cours…"),
                                        "dossier": tr("Analyse du dossier en cours…"),
                                        "fichier": tr("Analyse du fichier en cours…"),
                                        "périphérique": tr("Analyse du périphérique en cours…"),
                                        "complète": tr("Analyse complète en cours…")}.get(kind, kind), fg=T.TEXT)
        self.current.configure(text=tr("Recherche des fichiers…"))
        self.counters.configure(text="")
        self.bar.configure(mode="indeterminate")
        self.bar.start(12)
        self.progress = batch.Progress()
        self._last_file = None
        threading.Thread(target=self._worker, args=(kind, roots, accept, use_vt, honor_exclusions,
                                                     bool(self.ignore_cache.get())), daemon=True).start()
        self.after(60, self._poll)

    def _worker(self, kind, roots, accept, use_vt, honor_exclusions, ignore_cache):
        cache = None
        try:
            cache = ScanCache.load(config.scan_cache_path())
            if ignore_cache:
                cache.clear()
            scanner = Scanner(
                whitelist=Whitelist.load(config.whitelist_path()),
                yara_rules=load_yara_rules(RULES_DIR),
                vt_client=VirusTotalClient.from_env() if use_vt else None,
                cache=cache, yara_fp=rules_fingerprint(RULES_DIR),
            )
            excl = load_exclusions() if honor_exclusions else None
            files = []
            for item in batch.iter_files(roots, excl, accept, stop=self.stop_flag.is_set):
                files.append(item)
                if len(files) % 250 == 0:
                    self.events.put(("found", len(files)))
            self.events.put(("total", (len(files), sum(size for _, size in files))))
            batch.scan_many(scanner, files, lambda res, size: self.events.put(("result", (res, size))),
                            stop=self.stop_flag.is_set)
        except Exception as exc:
            self.events.put(("error", exc))
        finally:
            try:
                if cache is not None:
                    cache.save()
            except OSError:
                pass
        self.events.put(("done", kind))

    def _poll(self):
        got_result = False
        try:
            while True:
                ev, data = self.events.get_nowait()
                if ev == "found":
                    self.current.configure(text=tr("Recherche des fichiers… {n} trouvé(s)", n=data))
                elif ev == "total":
                    self.progress.files_total, self.progress.bytes_total = data
                    self.progress.started = self.progress.clock()   # le débit se mesure à partir de l'analyse
                    self.bar.stop()
                    self.bar.configure(mode="determinate", maximum=1000, value=0)
                elif ev == "result":
                    res, size = data
                    self.progress.add(res, size)
                    self._last_file = res.path
                    self._add_result(res)
                    got_result = True
                elif ev == "error":
                    alert(self, tr("Erreur d'analyse"), str(data), "danger")
                elif ev == "done":
                    self._update_progress()
                    self._finish(data)
                    return
        except queue.Empty:
            pass
        if got_result:   # une seule mise à jour de l'affichage par cycle, même si 200 fichiers sont arrivés
            self._update_progress()
        self.after(60, self._poll)

    def _update_progress(self):
        pr = self.progress
        self.bar.configure(value=int(pr.fraction * 1000))
        parts = [tr("{v}/{v2} analysés", v=pr.files_done, v2=pr.files_total),
                 tr("{v} menace(s)", v=pr.threats), tr("{v} non déterminé(s)", v=pr.unknown),
                 tr("{v} verrouillé(s)", v=pr.locked)]
        if pr.cached:
            parts.append(tr("{v} inchangé(s), repris du cache", v=pr.cached))
        self.counters.configure(text="   ·   ".join(parts))
        line = f"{fmt_bytes(pr.bytes_done)} / {fmt_bytes(pr.bytes_total)}"
        rate = pr.rate()
        if rate:
            line += f"  ·  {fmt_bytes(rate)}/s"
        eta = pr.eta()
        if eta is not None and self.running:
            line += "  ·  " + tr("reste environ {t}", t=fmt_duration(eta))
        if self._last_file is not None and self.running:
            line += f"  ·  {self._last_file}"
        self.current.configure(text=line)

    # --- Exclusions ------------------------------------------------------------
    def edit_exclusions(self):
        excl = load_exclusions()
        d = Dialog(self, tr("Exclusions d'analyse"), width=620)
        label(d.body, tr("Les dossiers exclus ne sont pas parcourus (avec leurs sous-dossiers) ; les motifs "
                         "s'appliquent au nom du fichier (*.vhdx) ou au chemin (*\\node_modules\\*). Un fichier "
                         "choisi avec « Analyse d'un fichier » est toujours analysé. La quarantaine est exclue "
                         "d'office."), 9, fg=T.MUTED, wraplength=560, justify="left").pack(anchor="w", pady=(0, 8))
        lb = tk.Listbox(d.body, height=10, bg=T.SURFACE_2, fg=T.TEXT, relief="flat", selectmode="extended",
                        highlightthickness=0, font=T.font(9))
        lb.pack(fill="both", expand=True)

        def fill():
            lb.delete(0, "end")
            for f in sorted(excl.folders):
                lb.insert("end", f)
            for pat in sorted(excl.patterns):
                lb.insert("end", pat)

        def add_folder():
            f = filedialog.askdirectory(parent=d, title=tr("Dossier à exclure"))
            if f:
                excl.add_folder(f)
                fill()

        def add_pattern():
            text = entry.get().strip()
            try:
                excl.add_pattern(text)
            except ValueError:
                return alert(d, tr("Exclusions d'analyse"), tr("Motif trop large : il exclurait tous les fichiers."),
                             "warn")
            entry.delete(0, "end")
            fill()

        def remove():
            for i in reversed(lb.curselection()):
                excl.remove(lb.get(i))
            fill()

        def save():
            excl.save()
            self.app.toast(tr("Exclusions enregistrées"))
            d.destroy()
        row = tk.Frame(d.body, bg=T.SURFACE)
        row.pack(fill="x", pady=(8, 0))
        entry = ttk.Entry(row)
        entry.pack(side="left", fill="x", expand=True)
        ttk.Button(row, text=tr("Ajouter le motif"), style="Ghost.TButton", command=add_pattern).pack(side="left", padx=6)
        ttk.Button(row, text=tr("Ajouter un dossier…"), style="Ghost.TButton", command=add_folder).pack(side="left")
        ttk.Button(d.buttons, text=tr("Enregistrer"), style="Accent.TButton", command=save).pack(side="right")
        ttk.Button(d.buttons, text=tr("Annuler"), style="Ghost.TButton", command=d.destroy).pack(side="right", padx=8)
        ttk.Button(d.buttons, text=tr("Retirer"), style="Ghost.TButton", command=remove).pack(side="left")
        fill()
        d.show_modal()

    def _add_result(self, res):
        iid = str(len(self.results))
        self.results[iid] = res
        self._insert(iid, res)

    def _visible(self, res) -> bool:
        return not (self.only_issues.get() and res.verdict in (Verdict.CLEAN, Verdict.WHITELISTED, Verdict.LOCKED))

    def _insert(self, iid, res):
        if not self._visible(res):
            return
        text, _ = VERDICT_STYLE[res.verdict]
        # les menaces en haut de la liste
        index = 0 if res.verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS) else "end"
        self.tree.insert("", index, iid=iid, values=(f"●  {text}", str(res.path), res.source, " ".join(res.details)),
                         tags=(res.verdict.value,))

    def _refilter(self):
        self.tree.delete(*self.tree.get_children())
        for iid, res in self.results.items():
            self._insert(iid, res)

    def _finish(self, kind):
        self.running = False
        self.bar.stop()
        self.stop_btn.pack_forget()
        for b in self.launch_buttons:
            b.state(["!disabled"])
        pr = self.progress
        stopped = self.stop_flag.is_set()
        took = fmt_duration(pr.clock() - pr.started)
        self.prog_title.configure(text=tr("Analyse interrompue") if stopped else tr("Analyse terminée"),
                                  fg=T.DANGER if pr.threats else T.TEXT)
        self.current.configure(text=(tr("Aucune menace détectée.") if not pr.threats else
                                     tr('{v} menace(s) détectée(s) : vérifiez les éléments en rouge.', v=pr.threats))
                               + "  ·  " + tr("{n} fichier(s), {size} en {t}", n=pr.files_done,
                                               size=fmt_bytes(pr.bytes_done), t=took))
        if not stopped:
            self.app.state.record_scan(kind, pr.files_done, pr.threats)
        self.app.toast(tr('Analyse terminée : {v} menace(s)', v=pr.threats), "danger" if pr.threats else "ok")
        self._save_report(kind, pr, took_seconds=pr.clock() - pr.started)

    def _threat_results(self):
        return [r for r in self.results.values() if r.verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS)]

    def _threat_type(self, res) -> str:
        src = res.source or ""
        if src.startswith("yara:"):
            return src.split(":", 1)[1]
        if "blocklist" in src:
            return tr("Signature connue")
        return tr("Malveillant") if res.verdict == Verdict.MALICIOUS else tr("Suspect")

    def _save_report(self, kind, pr, took_seconds):
        """Construit, applique (si planifié) et enregistre le rapport d'analyse, puis révèle l'Historique."""
        from ...scanner import history
        sched = self._scheduled
        quarantine = Quarantine(config.quarantine_dir()) if sched else None
        entries = []
        for res in self._threat_results():
            action = "detected"
            if sched:                      # analyse planifiée : mise en quarantaine automatique des menaces
                try:
                    quarantine.add(res.path, " ".join(res.details) or self._threat_type(res), source=kind)
                    action = "quarantined"
                except (QuarantineError, OSError):
                    action = "error"
            entries.append(history.ThreatEntry(path=str(res.path), action=action,
                                               threat_type=self._threat_type(res), info="; ".join(res.details)))
        import time as _time
        report = history.ScanReport(started=_time.time() - took_seconds, disks=list(self._scan_disks), kind=kind,
                                    files_scanned=pr.files_done, duration=took_seconds, threats=entries,
                                    rebooted=bool(sched and sched.reboot_after))
        try:
            history.save(report, config.reports_dir())
        except OSError:
            pass
        self.app.reveal_history()
        if sched and sched.reboot_after:
            self._schedule_reboot()

    def _schedule_reboot(self):
        """Redémarrage différé (60 s) après une analyse planifiée, annulable par l'utilisateur."""
        import subprocess
        try:
            subprocess.run(["shutdown", "/r", "/t", "60", "/c",
                            tr("Redémarrage après l'analyse planifiée de Security Suite AIO.")],
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), timeout=15)
            self.app.notify(tr("Redémarrage dans 60 s (analyse planifiée). Pour l'annuler : « shutdown /a »."),
                            "warn", page="scan", system=True)
        except (OSError, subprocess.SubprocessError):
            pass

    # --- Actions sur les résultats ------------------------------------------
    def _selected(self):
        return [self.results[i] for i in self.tree.selection()]

    def whitelist_selected(self):
        sel = [r for r in self._selected() if r.sha256]
        if not sel:
            return
        wl = Whitelist.load(config.whitelist_path())
        for r in sel:
            wl.add_hash(r.sha256)
        wl.save()
        self.app.toast(tr('{n} fichier(s) ajouté(s) à la whitelist', n=len(sel)))

    def sandbox_selected(self):
        from ..sandbox_dialog import SandboxDialog
        sel = [(i, self.results[i]) for i in self.tree.selection()]
        if len(sel) != 1:
            return alert(self, tr("Analyser en sandbox"), tr("Sélectionnez un seul fichier dans les résultats."), "warn")
        iid, res = sel[0]

        def quarantine():
            try:
                Quarantine(config.quarantine_dir()).add(res.path, " ".join(res.details) or tr("analyse en sandbox"),
                                                        "sandbox")
                self._remove_rows([iid])
                self.app.toast(tr('{n} fichier(s) mis en quarantaine', n=1))
            except QuarantineError as exc:
                alert(self, tr("Quarantaine incomplète"), str(exc) + self._admin_hint(), "warn")
        SandboxDialog(self, self.app, res.path, on_quarantine=quarantine)

    def shred_selected(self):
        """Effacement sécurisé des fichiers sélectionnés (ou choisis dans la fenêtre si rien n'est sélectionné)."""
        from ..shred_dialog import SecureShredDialog
        paths = [str(r.path) for r in self._selected()]
        SecureShredDialog(self, self.app, paths or None)

    def open_location(self):
        sel = self._selected()
        if sel and os.name == "nt":
            import subprocess
            subprocess.Popen(["explorer", "/select,", str(sel[0].path)])

    def _remove_rows(self, iids):
        for iid in iids:
            self.results.pop(iid, None)
            if self.tree.exists(iid):
                self.tree.delete(iid)

    def delete_selected(self):
        sel = [(i, self.results[i]) for i in self.tree.selection()]
        if not sel or not confirm(self, tr("Supprimer définitivement"),
                                  tr('Supprimer {n} fichier(s) ? Cette action est irréversible (préférez la quarantaine en cas de doute).', n=len(sel)), danger=True):
            return
        done, errors = [], []
        for iid, r in sel:
            try:
                delete_file(r.path)
                done.append(iid)
            except QuarantineError as exc:
                errors.append(f"{r.path.name} : {exc}")
        self._remove_rows(done)
        if errors:
            alert(self, tr("Suppression incomplète"), "\n".join(errors[:8]) + self._admin_hint(), "warn")
        if done:
            self.app.toast(tr('{n} fichier(s) supprimé(s)', n=len(done)), "danger")

    @staticmethod
    def _admin_hint() -> str:
        return "" if is_admin() else tr("\n\nAstuce : relancez l'application en administrateur (menu latéral).")
