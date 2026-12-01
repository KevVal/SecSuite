"""Menu contextuel « processus » façon System Informer (ex-Process Hacker 2), partagé par les pages
« Mon PC → Processus » et « Analyse du trafic ».

Les actions viennent de secsuite.pcinfo.procactions (sans Tk). Accès refusé → proposition de
réessayer via l'invite UAC (tâche « process » de secsuite.system.elevated), l'interface restant
non administrateur.
"""

from __future__ import annotations

import os
import subprocess
import tkinter as tk
from dataclasses import dataclass
from pathlib import Path
from tkinter import filedialog, ttk
from typing import Callable

import psutil

from ..i18n import tr
from ..pcinfo import procactions as A
from ..pcinfo.inventory import fmt_bytes
from ..system import is_admin
from ..system.elevated import ElevationCancelled
from .elevate import run_serialized
from . import theme as T
from .widgets import Dialog, Tabs, alert, confirm, label, make_tree, open_uri, run_in_background


@dataclass
class ProcTarget:
    pid: int
    name: str = ""
    exe: str = ""
    create_time: float | None = None

    @classmethod
    def of(cls, pid: int, name: str = "", exe: str = "") -> "ProcTarget":
        ct = None
        try:
            p = psutil.Process(pid)
            ct = p.create_time()
            name = name or p.name()
            if not exe:
                try:
                    exe = p.exe()
                except psutil.Error:
                    pass
        except psutil.Error:
            pass
        return cls(pid, name, exe, ct)


def _menu(parent) -> tk.Menu:
    return tk.Menu(parent, tearoff=0, bg=T.SURFACE_2, fg=T.TEXT, activebackground=T.ACCENT_BG, activeforeground="white",
                   selectcolor=T.ACCENT, relief="flat", disabledforeground=T.MUTED)


class ProcessMenu:
    """menu = ProcessMenu(widget, app, extra=[(libellé, fonction(cible))]) ; menu.popup(event, ProcTarget)."""

    def __init__(self, widget: tk.Misc, app, extra: list[tuple[str, Callable[[ProcTarget], None]]] | None = None,
                 on_change: Callable[[], None] | None = None):
        self.w, self.app, self.extra, self.on_change = widget, app, extra or [], on_change
        self._prio = tk.StringVar(widget)
        self._io = tk.StringVar(widget)

    # ------------------------------------------------------------------- exécution
    def _run(self, t: ProcTarget, title: str, local: Callable[[], object], params: dict,
             ok: Callable[[object], str] | None = None) -> None:
        def finish(res):
            if isinstance(res, ElevationCancelled):
                self.app.toast(tr("Élévation annulée"), "warn")
            elif isinstance(res, (A.ProtectedProcess, A.ProcessGone)):
                alert(self.w, title, str(res), "warn")
            elif isinstance(res, A.ProcessAccessDenied) and not is_admin():
                if confirm(self.w, title, str(res) + "\n\n" + tr("Réessayer avec les droits administrateur (invite UAC) ?")):
                    run_in_background(self.w, lambda: run_serialized("process", {**params, "pid": t.pid,
                                                                           "create_time": t.create_time}), finish)
                return
            elif isinstance(res, Exception):
                alert(self.w, title, str(res), "danger")
            else:
                if ok:
                    self.app.toast(ok(res))
                if self.on_change:
                    self.on_change()
        run_in_background(self.w, local, finish)

    def _confirmed(self, t: ProcTarget, title: str, question: str) -> bool:
        if A.is_critical(t.name, t.pid):
            alert(self.w, title, tr("« {name} » est un processus critique de Windows : cette action provoquerait un "
                                    "écran bleu. Action refusée.", name=t.name), "warn")
            return False
        return confirm(self.w, title, question, danger=True)

    # ------------------------------------------------------------------- menu
    def popup(self, event, t: ProcTarget) -> None:
        m = _menu(self.w)
        m.add_command(label=tr("Propriétés…"), command=lambda: ProcessProperties(self.w, self, t))
        m.add_separator()
        m.add_command(label=tr("Terminer"), command=lambda: self.terminate(t))
        m.add_command(label=tr("Terminer l'arborescence"), command=lambda: self.terminate(t, tree=True))
        m.add_command(label=tr("Suspendre"), command=lambda: self.simple(t, "suspend"))
        m.add_command(label=tr("Reprendre"), command=lambda: self.simple(t, "resume"))
        m.add_command(label=tr("Redémarrer"), command=lambda: self.restart(t))
        m.add_separator()

        prio = _menu(m)
        try:
            self._prio.set(A.get_priority(t.pid) or "")
        except (A.ProcessAccessDenied, A.ProcessGone):
            self._prio.set("")
        for key in A.PRIORITIES:
            prio.add_radiobutton(label=tr(A.PRIORITY_LABELS[key]), value=key, variable=self._prio,
                                 command=lambda k=key: self.priority(t, k))
        m.add_cascade(label=tr("Priorité"), menu=prio)
        io = _menu(m)
        try:
            self._io.set(A.get_io_priority(t.pid) or "")
        except (A.ProcessAccessDenied, A.ProcessGone, AttributeError):
            self._io.set("")
        for key in A.IO_PRIORITIES:
            io.add_radiobutton(label=tr(A.IO_LABELS[key]), value=key, variable=self._io,
                               command=lambda k=key: self.io_priority(t, k))
        m.add_cascade(label=tr("Priorité E/S"), menu=io)
        m.add_command(label=tr("Affinité…"), command=lambda: self.affinity(t))
        eco = _menu(m)
        eco.add_command(label=tr("Activer"), command=lambda: self.efficiency(t, True))
        eco.add_command(label=tr("Désactiver"), command=lambda: self.efficiency(t, False))
        m.add_cascade(label=tr("Mode efficacité"), menu=eco)
        m.add_command(label=tr("Réduire la mémoire de travail"), command=lambda: self.simple(t, "empty_working_set"))
        m.add_command(label=tr("Créer un fichier de vidage…"), command=lambda: self.dump(t))
        m.add_separator()

        wins = A.windows_of(t.pid)
        win = _menu(m)
        for key, text in (("front", tr("Mettre au premier plan")), ("minimize", tr("Réduire")),
                          ("maximize", tr("Agrandir")), ("close", tr("Fermer"))):
            win.add_command(label=text, command=lambda k=key: A.window_action(wins[0].hwnd, k))
        m.add_cascade(label=tr("Fenêtre") + (f"  ({wins[0].title[:40]})" if wins else ""), menu=win,
                      state="normal" if wins else "disabled")
        net = _menu(m)
        net.add_command(label=tr("Fermer les connexions TCP"), command=lambda: self.close_tcp(t))
        net.add_command(label=tr("Bloquer l'accès Internet (pare-feu)"), command=lambda: self.block(t),
                        state="normal" if t.exe else "disabled")
        m.add_cascade(label=tr("Réseau"), menu=net)
        m.add_separator()
        has_exe = "normal" if t.exe and os.path.exists(t.exe) else "disabled"
        m.add_command(label=tr("Ouvrir l'emplacement du fichier"), command=lambda: self.locate(t), state=has_exe)
        m.add_command(label=tr("Propriétés du fichier"), command=lambda: self.file_properties(t), state=has_exe)
        m.add_command(label=tr("Analyser avec l'antivirus"), command=lambda: self.scan(t), state=has_exe)
        m.add_command(label=tr("Rechercher en ligne"), command=lambda: open_uri(self.w, A.search_url(t.name)))
        cp = _menu(m)
        for text, getter in ((tr("Nom"), lambda: t.name), (tr("PID"), lambda: str(t.pid)), (tr("Chemin"), lambda: t.exe),
                             (tr("Ligne de commande"), lambda: A.details(t.pid, with_modules=False).cmdline)):
            cp.add_command(label=text, command=lambda g=getter: self.copy(g))
        m.add_cascade(label=tr("Copier"), menu=cp)
        if self.extra:
            m.add_separator()
            for text, fn in self.extra:
                m.add_command(label=text, command=lambda f=fn: f(t))
        m.tk_popup(event.x_root, event.y_root)

    # ------------------------------------------------------------------- actions
    def terminate(self, t: ProcTarget, tree: bool = False):
        title = tr("Terminer l'arborescence") if tree else tr("Terminer le processus")
        q = (tr("Terminer « {name} » (PID {pid}) et tous les processus qu'il a lancés ?", name=t.name, pid=t.pid) if tree
             else tr("Terminer « {name} » (PID {pid}) ? Les données non enregistrées de ce programme seront perdues.",
                     name=t.name, pid=t.pid))
        if not self._confirmed(t, title, q):
            return
        fn = A.terminate_tree if tree else A.terminate
        self._run(t, title, lambda: fn(t.pid, create_time=t.create_time), {"action": "terminate_tree" if tree else "terminate"},
                  lambda r: tr("{name} terminé", name=t.name))

    def restart(self, t: ProcTarget):
        if not self._confirmed(t, tr("Redémarrer"), tr("Terminer puis relancer « {name} » avec la même ligne de commande ?",
                                                     name=t.name)):
            return
        self._run(t, tr("Redémarrer"), lambda: A.restart(t.pid, create_time=t.create_time), {"action": "restart"},
                  lambda r: tr("{name} redémarré", name=t.name))

    def simple(self, t: ProcTarget, action: str):
        if action == "suspend" and A.is_critical(t.name, t.pid):
            return self._confirmed(t, tr("Suspendre"), "")
        fn = {"suspend": A.suspend, "resume": A.resume, "empty_working_set": A.empty_working_set}[action]
        msgs = {"suspend": lambda r: tr("{name} suspendu", name=t.name),
                "resume": lambda r: tr("{name} repris", name=t.name),
                "empty_working_set": lambda r: tr("{size} libérés", size=fmt_bytes(r or 0))}
        self._run(t, t.name, lambda: fn(t.pid, create_time=t.create_time), {"action": action}, msgs[action])

    def priority(self, t: ProcTarget, key: str):
        if key == "realtime" and not confirm(self.w, tr("Priorité"), tr("La priorité « Temps réel » peut bloquer la souris, "
                                                                        "le clavier et le système. Continuer ?"), danger=True):
            return
        self._run(t, tr("Priorité"), lambda: A.set_priority(t.pid, key, create_time=t.create_time),
                  {"action": "priority", "value": key}, lambda r: tr("Priorité : {v}", v=tr(A.PRIORITY_LABELS[key])))

    def io_priority(self, t: ProcTarget, key: str):
        self._run(t, tr("Priorité E/S"), lambda: A.set_io_priority(t.pid, key, create_time=t.create_time),
                  {"action": "io_priority", "value": key}, lambda r: tr("Priorité E/S : {v}", v=tr(A.IO_LABELS[key])))

    def efficiency(self, t: ProcTarget, on: bool):
        self._run(t, tr("Mode efficacité"), lambda: A.set_efficiency_mode(t.pid, on, create_time=t.create_time),
                  {"action": "efficiency", "value": on},
                  lambda r: tr("Mode efficacité activé") if on else tr("Mode efficacité désactivé"))

    def affinity(self, t: ProcTarget):
        try:
            current = set(A.get_affinity(t.pid))
        except (A.ProcessAccessDenied, A.ProcessGone) as exc:
            current = set(range(psutil.cpu_count() or 1))
            if isinstance(exc, A.ProcessGone):
                return alert(self.w, tr("Affinité"), str(exc), "warn")
        n = psutil.cpu_count() or 1
        d = Dialog(self.w, tr("Affinité de {name}", name=t.name))
        label(d.body, tr("Processeurs logiques autorisés pour ce processus :"), 9, fg=T.MUTED).pack(anchor="w")
        grid = tk.Frame(d.body, bg=T.SURFACE)
        grid.pack(fill="x", pady=8)
        vars_ = []
        for i in range(n):
            v = tk.BooleanVar(value=i in current)
            ttk.Checkbutton(grid, text=f"CPU {i}", variable=v).grid(row=i // 4, column=i % 4, sticky="w", padx=6, pady=2)
            vars_.append(v)

        def ok():
            d.result = [i for i, v in enumerate(vars_) if v.get()]
            d.destroy()
        ttk.Button(d.buttons, text=tr("Appliquer"), style="Accent.TButton", command=ok).pack(side="right")
        ttk.Button(d.buttons, text=tr("Tous"), style="Ghost.TButton",
                   command=lambda: [v.set(True) for v in vars_]).pack(side="right", padx=8)
        cpus = d.show_modal()
        if cpus:
            self._run(t, tr("Affinité"), lambda: A.set_affinity(t.pid, cpus, create_time=t.create_time),
                      {"action": "affinity", "value": cpus}, lambda r: tr("Affinité modifiée"))

    def dump(self, t: ProcTarget):
        path = filedialog.asksaveasfilename(parent=self.w, defaultextension=".dmp",
                                            initialfile=f"{Path(t.name).stem}_{t.pid}.dmp",
                                            filetypes=[(tr("Fichier de vidage"), "*.dmp")])
        if path:
            self.app.toast(tr("Vidage mémoire en cours…"), "info")
            self._run(t, tr("Créer un fichier de vidage…"), lambda: A.create_dump(t.pid, path, create_time=t.create_time),
                      {"action": "dump", "path": path}, lambda r: tr("Vidage créé ({size})", size=fmt_bytes(r or 0)))

    def close_tcp(self, t: ProcTarget):
        if not confirm(self.w, tr("Fermer les connexions TCP"),
                       tr("Couper toutes les connexions TCP établies de « {name} » ?", name=t.name), danger=True):
            return
        self._run(t, tr("Fermer les connexions TCP"), lambda: A.close_tcp_connections(t.pid, create_time=t.create_time),
                  {"action": "close_tcp"},
                  lambda r: tr("{n} connexion(s) fermée(s)", n=(r[0] if isinstance(r, (list, tuple)) else r)))

    def block(self, t: ProcTarget):
        if not confirm(self.w, tr("Pare-feu"), tr("Bloquer tout accès Internet (entrant et sortant) pour « {exe} » ?",
                                                  exe=t.exe)):
            return
        net = getattr(self.app, "pages", {}).get("network")
        if net is not None:
            net.block_path(t.exe)

    def locate(self, t: ProcTarget):
        if os.name == "nt":
            subprocess.Popen(["explorer", "/select,", t.exe])

    def file_properties(self, t: ProcTarget):
        if os.name == "nt":
            import ctypes
            from ctypes import wintypes

            class SHELLEXECUTEINFOW(ctypes.Structure):
                _fields_ = [("cbSize", wintypes.DWORD), ("fMask", ctypes.c_ulong), ("hwnd", wintypes.HWND),
                            ("lpVerb", wintypes.LPCWSTR), ("lpFile", wintypes.LPCWSTR),
                            ("lpParameters", wintypes.LPCWSTR), ("lpDirectory", wintypes.LPCWSTR),
                            ("nShow", ctypes.c_int), ("hInstApp", wintypes.HINSTANCE), ("lpIDList", ctypes.c_void_p),
                            ("lpClass", wintypes.LPCWSTR), ("hkeyClass", wintypes.HKEY), ("dwHotKey", wintypes.DWORD),
                            ("hIconOrMonitor", wintypes.HANDLE), ("hProcess", wintypes.HANDLE)]
            info = SHELLEXECUTEINFOW()
            info.cbSize = ctypes.sizeof(info)
            info.fMask = 0x0000000C  # SEE_MASK_INVOKEIDLIST
            info.lpVerb, info.lpFile, info.nShow = "properties", t.exe, 1
            ctypes.windll.shell32.ShellExecuteExW(ctypes.byref(info))

    def scan(self, t: ProcTarget):
        from ..cli import build_scanner

        def done(res):
            if isinstance(res, Exception):
                return alert(self.w, tr("Analyse"), str(res), "danger")
            state = {"malicious": "danger", "suspicious": "warn", "clean": "ok"}.get(res.verdict.value, "info")
            alert(self.w, tr("Analyse de {name}", name=t.name),
                  tr("Verdict : {v}\nMoteur : {src}", v=res.verdict.value, src=res.source) + "\n" + "\n".join(res.details),
                  state)
        self.app.toast(tr("Analyse de {name}", name=t.name), "info")
        run_in_background(self.w, lambda: build_scanner().scan_file(t.exe), done)

    def copy(self, getter: Callable[[], str]):
        try:
            text = getter() or ""
        except Exception as exc:
            text = str(exc)
        self.w.clipboard_clear()
        self.w.clipboard_append(text)
        self.app.toast(tr("Copié"))


class ProcessProperties(tk.Toplevel):
    """Fenêtre « Propriétés » : général, statistiques, réseau, modules, services, fenêtres."""

    def __init__(self, master, menu: ProcessMenu, t: ProcTarget):
        super().__init__(master)
        self.menu, self.t = menu, t
        self.title(tr("Propriétés de {name} ({pid})", name=t.name, pid=t.pid))
        self.configure(bg=T.BG)
        self.geometry("900x640")
        self.transient(master.winfo_toplevel())
        head = tk.Frame(self, bg=T.BG)
        head.pack(fill="x", padx=18, pady=(16, 8))
        label(head, f"{t.name}  ·  PID {t.pid}", 14, "bold", bg=T.BG).pack(side="left")
        ttk.Button(head, text=tr("Actualiser"), style="Ghost.TButton", command=self.load).pack(side="right")
        ttk.Button(head, text=tr("Terminer"), style="Stop.TButton",
                   command=lambda: menu.terminate(t)).pack(side="right", padx=8)
        self.tabs = Tabs(self)
        self.tabs.pack(fill="both", expand=True, padx=18, pady=(0, 16))
        self.gen = make_tree(self.tabs.add("gen", tr("Général")), [("k", tr("PROPRIÉTÉ"), 200, False),
                                                                   ("v", tr("VALEUR"), 600, True)])
        self.net = make_tree(self.tabs.add("net", tr("Réseau")), [
            ("p", tr("PROTOCOLE"), 90, False), ("l", tr("ADRESSE LOCALE"), 240, False),
            ("r", tr("ADRESSE DISTANTE"), 260, False), ("s", tr("ÉTAT"), 140, True)])
        self.mods = make_tree(self.tabs.add("mods", tr("Modules")), [("m", tr("MODULE"), 760, True)])
        self.svcs = make_tree(self.tabs.add("svcs", tr("Services")), [("n", tr("NOM"), 220, False),
                                                                      ("d", tr("NOM COMPLET"), 540, True)])
        self.wins = make_tree(self.tabs.add("wins", tr("Fenêtres")), [("h", "HWND", 120, False),
                                                                      ("t", tr("TITRE"), 640, True)])
        for tree in (self.gen, self.net, self.mods, self.svcs, self.wins):
            tree.bind("<Control-c>", lambda e, tr_=tree: self._copy(tr_))
        self.load()

    def _copy(self, tree):
        rows = ["\t".join(str(v) for v in tree.item(i, "values")) for i in tree.selection()]
        self.clipboard_clear()
        self.clipboard_append("\n".join(rows))

    def load(self):
        def done(d):
            if not self.winfo_exists():
                return
            if isinstance(d, Exception):
                return alert(self, tr("Propriétés"), str(d), "warn")
            self.gen.delete(*self.gen.get_children())
            rows = [
                (tr("Nom"), d.name), ("PID", d.pid), (tr("Chemin"), d.exe or "—"),
                (tr("Ligne de commande"), d.cmdline or "—"), (tr("Dossier de travail"), d.cwd or "—"),
                (tr("Utilisateur"), d.user or "—"), (tr("Parent"), d.parent or "—"),
                (tr("Démarré le"), A.fmt_started(d.started)), (tr("État"), d.status or "—"),
                (tr("Priorité"), tr(A.PRIORITY_LABELS[d.priority]) if d.priority else "—"),
                (tr("Priorité E/S"), tr(A.IO_LABELS[d.io_priority]) if d.io_priority else "—"),
                (tr("Affinité"), ", ".join(str(c) for c in d.affinity) or "—"),
                (tr("Threads"), d.threads), (tr("Handles"), d.handles),
                (tr("Mémoire de travail"), fmt_bytes(d.working_set)), (tr("Mémoire privée"), fmt_bytes(d.private)),
                (tr("Temps CPU utilisateur"), f"{d.cpu_user:.2f} s"), (tr("Temps CPU noyau"), f"{d.cpu_kernel:.2f} s"),
            ]
            for k, v in rows:
                self.gen.insert("", "end", values=(k, v))
            for tree, items in ((self.net, [(c.proto, c.local, c.remote, c.status) for c in d.connections]),
                                (self.mods, [(m,) for m in d.modules]),
                                (self.svcs, d.services),
                                (self.wins, [(w.hwnd, w.title) for w in d.windows])):
                tree.delete(*tree.get_children())
                for row in items:
                    tree.insert("", "end", values=row)
        run_in_background(self, lambda: A.details(self.t.pid), done)
