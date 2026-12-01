"""Page Terminal : une console simple CMD / PowerShell intégrée.

Ce n'est pas un vrai terminal interactif (pas de ConPTY) : chaque commande est lancée séparément et sa
sortie (stdout + stderr) s'affiche. `cd` / `cls` sont gérés localement pour conserver le dossier courant.
Les commandes tournent avec les privilèges de l'application (utilisateur par défaut ; administrateur si
l'option « Toujours lancer en administrateur » est active) — comme si vous ouvriez cmd/PowerShell vous-même."""

from __future__ import annotations

import os
import re
import subprocess
import tkinter as tk
from pathlib import Path
from tkinter import ttk

from ...i18n import tr
from .. import theme as T
from ..widgets import Card, label, page_header, run_in_background

_NO_WINDOW = 0x08000000 if os.name == "nt" else 0
_DRIVE_RE = re.compile(r"^[A-Za-z]:$")


class TerminalPage(tk.Frame):
    def __init__(self, master, app):
        super().__init__(master, bg=T.BG)
        self.app = app
        self.cwd = Path(os.environ.get("USERPROFILE") or os.path.expanduser("~"))
        self.shell = tk.StringVar(value="cmd")
        self._busy = False
        self._history: list[str] = []
        self._hist_pos = 0
        page_header(self, tr("Terminal"),
                    tr("Invite de commandes (CMD) et PowerShell intégrées.")).pack(fill="x", pady=(0, 14))
        card = Card(self, padding=0)
        card.pack(fill="both", expand=True)
        head = tk.Frame(card.body, bg=T.SURFACE)
        head.pack(fill="x", padx=18, pady=(16, 8))
        for val, txt in (("cmd", "CMD"), ("powershell", "PowerShell")):
            ttk.Radiobutton(head, text=txt, value=val, variable=self.shell).pack(side="left", padx=(0, 14))
        label(head, tr("Les commandes s'exécutent sur votre système réel, avec les droits de l'application."),
              9, fg=T.MUTED).pack(side="left", padx=10)
        ttk.Button(head, text=tr("Effacer"), style="Ghost.TButton", command=self._clear).pack(side="right")

        box = tk.Frame(card.body, bg=T.SURFACE)
        box.pack(fill="both", expand=True, padx=18, pady=(0, 8))
        self.out = tk.Text(box, bg="#0b0f17", fg="#d6e2f0", insertbackground="#d6e2f0", relief="flat",
                           font=("Consolas", 10), wrap="word", padx=10, pady=8, state="disabled")
        sb = ttk.Scrollbar(box, orient="vertical", command=self.out.yview)
        self.out.configure(yscrollcommand=sb.set)
        self.out.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        self.out.tag_configure("prompt", foreground="#6ea8ff")
        self.out.tag_configure("err", foreground="#ff6b6b")

        row = tk.Frame(card.body, bg=T.SURFACE)
        row.pack(fill="x", padx=18, pady=(0, 14))
        self.prompt_lbl = label(row, "", 10, "bold", fg=T.ACCENT)
        self.prompt_lbl.pack(side="left")
        self.entry = ttk.Entry(row, font=("Consolas", 10))
        self.entry.pack(side="left", fill="x", expand=True, padx=(8, 8))
        self.entry.bind("<Return>", lambda e: self._run())
        self.entry.bind("<Up>", lambda e: self._recall(-1))
        self.entry.bind("<Down>", lambda e: self._recall(1))
        self.run_btn = ttk.Button(row, text=tr("Exécuter"), style="Accent.TButton", command=self._run)
        self.run_btn.pack(side="left")
        self._update_prompt()

    def _update_prompt(self):
        self.prompt_lbl.configure(text=f"{self.cwd}>")

    def _append(self, text: str, tag: str | None = None):
        self.out.configure(state="normal")
        self.out.insert("end", text, (tag,) if tag else ())
        self.out.see("end")
        self.out.configure(state="disabled")

    def _clear(self):
        self.out.configure(state="normal")
        self.out.delete("1.0", "end")
        self.out.configure(state="disabled")

    def _recall(self, delta: int):
        if not self._history:
            return
        self._hist_pos = max(0, min(len(self._history), self._hist_pos + delta))
        self.entry.delete(0, "end")
        if self._hist_pos < len(self._history):
            self.entry.insert(0, self._history[self._hist_pos])

    def _run(self):
        if self._busy:
            return
        cmd = self.entry.get().strip()
        self.entry.delete(0, "end")
        if not cmd:
            return
        self._history.append(cmd)
        self._hist_pos = len(self._history)
        self._append(f"{self.cwd}> ", "prompt")
        self._append(cmd + "\n")
        low = cmd.lower()
        if low in ("cls", "clear"):
            return self._clear()
        if low == "exit":
            return
        if low == "cd" or low.startswith("cd ") or _DRIVE_RE.match(cmd):
            return self._change_dir(cmd)
        self._busy = True
        self.run_btn.state(["disabled"])
        shell, args = self.shell.get(), None
        if shell == "powershell":
            args = ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", cmd]
        else:
            args = ["cmd", "/d", "/c", cmd]
        cwd = str(self.cwd)

        def work():
            try:
                r = subprocess.run(args, capture_output=True, text=True, cwd=cwd, timeout=120,
                                   creationflags=_NO_WINDOW, encoding="utf-8", errors="replace")
                return r.returncode, (r.stdout or ""), (r.stderr or "")
            except subprocess.TimeoutExpired:
                return None, "", tr("Commande interrompue : délai dépassé (120 s).")
            except OSError as exc:
                return None, "", str(exc)

        def done(res):
            self._busy = False
            self.run_btn.state(["!disabled"])
            if isinstance(res, Exception):
                self._append(str(res) + "\n", "err")
            else:
                code, out, err = res
                if out:
                    self._append(out if out.endswith("\n") else out + "\n")
                if err:
                    self._append(err if err.endswith("\n") else err + "\n", "err")
            self.entry.focus_set()
        run_in_background(self, work, done)

    def _change_dir(self, cmd: str):
        if _DRIVE_RE.match(cmd):                       # « D: » : changement de lecteur
            target = cmd + "\\"
        else:
            arg = cmd[2:].strip().strip('"')
            if arg.lower().startswith("/d "):          # « cd /d X:\… »
                arg = arg[3:].strip().strip('"')
            if not arg:
                return self._append(str(self.cwd) + "\n")
            target = arg
        new = Path(target) if (os.path.isabs(target) or _DRIVE_RE.match(target.rstrip("\\"))) else (self.cwd / target)
        try:
            new = new.resolve()
        except OSError:
            pass
        if new.is_dir():
            self.cwd = new
            self._update_prompt()
        else:
            self._append(tr("Le dossier « {p} » est introuvable.", p=target) + "\n", "err")

    def on_show(self, **_):
        self.entry.focus_set()
