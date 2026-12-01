"""Fenêtre « Effacement sécurisé » : choix des fichiers/dossiers et de la méthode, avertissement selon le
support, confirmation explicite (irréversible), progression. Logique dans secsuite.shredder (sans Tk)."""

from __future__ import annotations

import os
import queue
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, ttk

from .. import config
from ..i18n import tr
from ..shredder import METHODS, protected_reason, shred_path
from ..shredder.methods import DEFAULT
from ..shredder.shred import media_warning
from . import theme as T
from .widgets import Dialog, alert, label, run_in_background


class SecureShredDialog(tk.Toplevel):
    def __init__(self, master, app, paths: list[str] | None = None):
        super().__init__(master)
        self.app = app
        self.title(tr("Effacement sécurisé"))
        self.configure(bg=T.SURFACE)
        self.geometry("760x620")
        self.minsize(640, 520)
        self.paths: list[str] = []
        self.events: queue.Queue = queue.Queue()
        self.stop = threading.Event()
        self.running = False
        self.protocol("WM_DELETE_WINDOW", self.close)

        body = tk.Frame(self, bg=T.SURFACE)
        body.pack(fill="both", expand=True, padx=22, pady=18)
        label(body, tr("Effacement sécurisé"), 14, "bold").pack(anchor="w")
        label(body, tr("Les fichiers sont réécrits puis supprimés : récupération impossible. Sans annulation "
                       "possible."), 9, fg=T.MUTED, wraplength=700, justify="left", anchor="w").pack(fill="x", pady=(2, 10))

        bar = tk.Frame(body, bg=T.SURFACE)
        bar.pack(fill="x")
        ttk.Button(bar, text=tr("Ajouter des fichiers…"), style="Ghost.TButton", command=self.add_files).pack(side="left")
        ttk.Button(bar, text=tr("Ajouter un dossier…"), style="Ghost.TButton", command=self.add_folder).pack(side="left", padx=8)
        ttk.Button(bar, text=tr("Retirer"), style="Ghost.TButton", command=self.remove_selected).pack(side="left")
        self.listbox = tk.Listbox(body, height=7, bg=T.SURFACE_2, fg=T.TEXT, relief="flat", selectmode="extended",
                                  highlightthickness=0, font=T.font(9))
        self.listbox.pack(fill="both", expand=True, pady=(8, 10))

        opts = tk.Frame(body, bg=T.SURFACE)
        opts.pack(fill="x")
        label(opts, tr("Méthode"), 9, fg=T.MUTED).pack(side="left")
        self.method = ttk.Combobox(opts, state="readonly", width=30,
                                   values=[tr(METHODS[k].label) for k in METHODS])
        self.method.current(list(METHODS).index(DEFAULT))
        self.method.pack(side="left", padx=(8, 16))
        self.method.bind("<<ComboboxSelected>>", lambda e: self._method_desc())
        self.verify = tk.BooleanVar(value=True)
        ttk.Checkbutton(opts, text=tr("Vérifier les passes à motif fixe"), variable=self.verify).pack(side="left")
        self.method_desc = label(body, "", 9, fg=T.MUTED, wraplength=700, justify="left", anchor="w")
        self.method_desc.pack(fill="x", pady=(6, 0))
        self.media = label(body, "", 9, fg=T.WARN, wraplength=700, justify="left", anchor="w")
        self.media.pack(fill="x", pady=(6, 0))

        self.confirm = tk.BooleanVar(value=False)
        ttk.Checkbutton(body, text=tr("Je comprends que cet effacement est définitif et irréversible."),
                        variable=self.confirm, command=self._sync).pack(anchor="w", pady=(10, 0))
        self.bar = ttk.Progressbar(body, style="Accent.Horizontal.TProgressbar", mode="determinate", maximum=100)
        self.bar.pack(fill="x", pady=(10, 4))
        self.current = label(body, "", 9, fg=T.MUTED, anchor="w")
        self.current.pack(fill="x")

        btns = tk.Frame(body, bg=T.SURFACE)
        btns.pack(fill="x", pady=(10, 0))
        self.close_btn = ttk.Button(btns, text=tr("Fermer"), style="Ghost.TButton", command=self.close)
        self.close_btn.pack(side="right")
        self.run_btn = ttk.Button(btns, text=tr("Effacer définitivement"), style="Danger.TButton", command=self.start)
        self.run_btn.pack(side="right", padx=8)

        self._add_paths(paths or [])
        self._method_desc()
        self._sync()
        self.transient(master.winfo_toplevel())
        self.after(150, self._poll)

    # ------------------------------------------------------------------ liste
    def _add_paths(self, paths):
        data = config.data_dir()
        added = []
        refused = []
        for raw in paths:
            p = str(Path(raw))
            if p in self.paths:
                continue
            reason = protected_reason(p, data) if (Path(p).is_file() or Path(p).is_dir()) else tr("introuvable")
            if reason:
                refused.append(f"{Path(p).name} — {reason}")
            else:
                self.paths.append(p)
                added.append(p)
        self.listbox.delete(0, "end")
        for p in self.paths:
            self.listbox.insert("end", p)
        if refused:
            alert(self, tr("Effacement sécurisé"), tr("Ignoré(s) (protégé(s) ou introuvable(s)) :") + "\n"
                  + "\n".join(refused[:8]), "warn")
        if added and not self.media.cget("text"):
            run_in_background(self, lambda p=added[0]: media_warning(p), lambda r: self.media.configure(
                text=r if not isinstance(r, Exception) else ""))
        self._sync()

    def add_files(self):
        fs = filedialog.askopenfilenames(parent=self, title=tr("Fichiers à effacer"))
        if fs:
            self._add_paths(list(fs))

    def add_folder(self):
        d = filedialog.askdirectory(parent=self, title=tr("Dossier à effacer (avec tout son contenu)"))
        if d:
            self._add_paths([d])

    def remove_selected(self):
        for i in reversed(self.listbox.curselection()):
            del self.paths[i]
            self.listbox.delete(i)
        self._sync()

    def _method_key(self) -> str:
        return list(METHODS)[self.method.current()]

    def _method_desc(self):
        self.method_desc.configure(text=tr(METHODS[self._method_key()].description))

    def _sync(self):
        ready = bool(self.paths) and self.confirm.get() and not self.running
        self.run_btn.state(["!disabled"] if ready else ["disabled"])

    # ------------------------------------------------------------------ effacement
    def start(self):
        if self.running or not self.paths or not self.confirm.get():
            return
        self.running = True
        self.stop.clear()
        self.run_btn.state(["disabled"])
        self.close_btn.configure(text=tr("Arrêter"), command=self.stop.set)
        method = self._method_key()
        verify = bool(self.verify.get())
        paths = list(self.paths)
        data = config.data_dir()

        def work():
            return shred_path(paths, method, verify, on_file=lambda f: self.events.put(("file", str(f))),
                              on_progress=lambda pct: self.events.put(("pct", pct)),
                              stop=self.stop.is_set, data_dir=data)
        run_in_background(self, work, self._done)

    def _poll(self):
        try:
            while True:
                kind, data = self.events.get_nowait()
                if kind == "file":
                    self.current.configure(text=data)
                elif kind == "pct":
                    self.bar.configure(value=data)
        except queue.Empty:
            pass
        try:
            self.after(150, self._poll)
        except tk.TclError:
            pass

    def _done(self, res):
        self.running = False
        self.close_btn.configure(text=tr("Fermer"), command=self.close)
        self.bar.configure(value=100)
        if isinstance(res, Exception):
            self.current.configure(text="")
            return alert(self, tr("Effacement sécurisé"), str(res), "danger")
        from ..pcinfo.inventory import fmt_bytes
        self.paths = [p for p in self.paths if Path(p).exists()]
        self.listbox.delete(0, "end")
        for p in self.paths:
            self.listbox.insert("end", p)
        self.current.configure(text=tr("{n} fichier(s) effacé(s), {size}.", n=len(res.done), size=fmt_bytes(res.total_bytes))
                               + (tr("  ·  {e} erreur(s)", e=len(res.errors)) if res.errors else ""))
        state = "warn" if res.errors else "ok"
        msg = tr("{n} fichier(s) effacé(s) définitivement.", n=len(res.done))
        if res.errors:
            msg += "\n\n" + tr("Non effacé(s) :") + "\n" + "\n".join(f"{Path(p).name} : {e}" for p, e in res.errors[:8])
        self.app.notify(tr("Effacement sécurisé : {n} fichier(s)", n=len(res.done)), state, page="scan")
        alert(self, tr("Effacement sécurisé"), msg, state)
        self.confirm.set(False)
        self._sync()

    def close(self):
        if self.running:
            self.stop.set()
        self.destroy()
