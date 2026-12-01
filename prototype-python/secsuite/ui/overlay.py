"""Fenêtres « épinglées à l'écran » : petit tableau de bord matériel toujours au premier plan.

Options (secsuite.pcinfo.components.OverlayConfig) : contenu, format (liste / ligne / graphiques),
emplacement (coins, centre ou libre à la souris), opacité, taille du texte, fond (sombre, noir,
transparent), fréquence de rafraîchissement, verrouillage et « clics traversants » (Windows).
Clic droit sur l'overlay : options, verrouiller, ouvrir Mon PC, retirer.
"""

from __future__ import annotations

import os
import tkinter as tk
from tkinter import ttk
from typing import Callable

from ..pcinfo.components import (BACKGROUNDS, FORMATS, POSITIONS, REFRESH, TITLES, Metric, OverlayConfig,
                                 fmt_value, place)
from . import theme as T
from .widgets import Dialog, ScrollFrame, Sparkline, label
from ..i18n import tr

TRANSPARENT_KEY = "#010203"   # couleur rendue invisible en fond « transparent » (Windows)
BG_COLORS = {"dark": "#0f1420", "black": "#000000", "transparent": TRANSPARENT_KEY}


def work_area(widget: tk.Misc) -> tuple[int, int, int, int]:
    """Zone de travail de l'écran principal (hors barre des tâches) : (gauche, haut, droite, bas)."""
    if os.name == "nt":
        try:
            import ctypes
            from ctypes import wintypes
            r = wintypes.RECT()
            if ctypes.windll.user32.SystemParametersInfoW(0x0030, 0, ctypes.byref(r), 0):  # SPI_GETWORKAREA
                return r.left, r.top, r.right, r.bottom
        except (OSError, AttributeError):
            pass
    return 0, 0, widget.winfo_screenwidth(), widget.winfo_screenheight()


def virtual_area(widget: tk.Misc) -> tuple[int, int, int, int]:
    """Rectangle englobant tous les écrans (position « libre » : l'overlay peut aller sur un 2e écran)."""
    if os.name == "nt":
        try:
            import ctypes
            m = ctypes.windll.user32.GetSystemMetrics
            x, y, w, h = m(76), m(77), m(78), m(79)  # SM_XVIRTUALSCREEN … SM_CYVIRTUALSCREEN
            if w and h:
                return x, y, x + w, y + h
        except (OSError, AttributeError):
            pass
    return work_area(widget)


def _value_color(m: Metric | None) -> str:
    if m is None or m.value is None:
        return T.MUTED
    if m.unit == "°C":
        return T.DANGER if m.value >= 90 else T.WARN if m.value >= 80 else T.TEXT
    if m.unit == "%" and m.id.endswith(".load"):
        return T.DANGER if m.value >= 95 else T.WARN if m.value >= 85 else T.TEXT
    return T.TEXT


class OverlayWindow(tk.Toplevel):
    def __init__(self, master, cfg: OverlayConfig, *, on_change: Callable, on_close: Callable,
                 on_options: Callable, on_open_app: Callable, on_toggle_group: Callable | None = None):
        super().__init__(master)
        self.cfg = cfg
        self.on_change, self.on_close, self.on_options, self.on_open_app = on_change, on_close, on_options, on_open_app
        self.on_toggle_group = on_toggle_group
        self.group = None  # OverlayGroup quand les affichages sont regroupés en un seul bloc
        self.overrideredirect(True)
        self.attributes("-topmost", True)
        self._drag = None
        self._rows: dict[str, tuple] = {}
        self._last: dict[str, Metric] = {}
        self._hist: dict[str, list] = {}   # historique des graphiques, conservé quand on change d'option
        self.menu = None   # menu contextuel (_PopupMenu), créé au clic droit
        self.apply(cfg)

    # --- Construction ----------------------------------------------------------------------------
    def apply(self, cfg: OverlayConfig) -> None:
        """(Re)construit l'overlay selon la configuration (appelé aussi pour l'aperçu en direct)."""
        self.cfg = cfg
        bg = BG_COLORS[cfg.background]
        for w in self.winfo_children():
            w.destroy()
        self.menu = None
        self.configure(bg=bg)
        if os.name == "nt":
            self.attributes("-transparentcolor", TRANSPARENT_KEY if cfg.background == "transparent" else "")
        self.attributes("-alpha", cfg.opacity)
        border = 0 if cfg.background == "transparent" else 1
        frame = tk.Frame(self, bg=bg, highlightthickness=border, highlightbackground=T.BORDER)
        frame.pack(fill="both", expand=True)
        body = tk.Frame(frame, bg=bg)
        body.pack(fill="both", expand=True, padx=10, pady=7)
        fs = cfg.font_size
        self._rows = {}
        if cfg.show_title and cfg.title:
            head = tk.Frame(body, bg=bg)
            head.pack(anchor="w", pady=(0, 3))
            label(head, tr(cfg.title).upper(), max(7, fs - 2), "bold", T.ACCENT, bg=bg).pack(side="left")
            if cfg.show_subtitle and cfg.subtitle:
                label(head, cfg.subtitle, max(7, fs - 2), fg=T.TEXT, bg=bg).pack(side="left", padx=(6, 0))
        if not cfg.metrics:
            label(body, tr("Aucune donnée choisie (clic droit → Options)"), fs, fg=T.MUTED, bg=bg).pack(anchor="w")
        if cfg.format == "line":
            row = tk.Frame(body, bg=bg)
            row.pack(anchor="w")
        for i, mid in enumerate(cfg.metrics):
            if cfg.format == "line":
                if i:
                    label(row, "·", fs, fg=T.BORDER, bg=bg).pack(side="left", padx=6)
                name = label(row, "", fs, fg=T.MUTED, bg=bg)
                name.pack(side="left")
                val = label(row, "—", fs, "bold", bg=bg)
                val.pack(side="left", padx=(4, 0))
                self._rows[mid] = (name, val, None)
            else:
                cell = tk.Frame(body, bg=bg)
                cell.pack(fill="x", pady=1 if cfg.format == "list" else 3)
                name = label(cell, "", fs, fg=T.MUTED, bg=bg, anchor="w")
                name.pack(side="left")
                val = label(cell, "—", fs, "bold", bg=bg, anchor="e")
                val.pack(side="right", padx=(fs * 2, 0))
                spark = None
                if cfg.format == "graphs":
                    spark = Sparkline(body, color=T.ACCENT, height=fs * 3, maximum=None, bg=bg)
                    spark.configure(width=fs * 18)
                    spark.values = list(self._hist.get(mid, []))
                    spark.pack(fill="x", pady=(0, 2))
                self._rows[mid] = (name, val, spark)
        self._bind_all(self)
        if self._last:
            self.update_values(self._last, push=False)
        self.after_idle(self._reposition)
        self.after(50, self._apply_click_through)

    def _bind_all(self, w: tk.Misc) -> None:
        w.bind("<ButtonPress-1>", self._drag_start)
        w.bind("<B1-Motion>", self._drag_move)
        w.bind("<ButtonRelease-1>", self._drag_end)
        w.bind("<Button-3>", self._popup)
        w.bind("<Double-Button-1>", lambda e: self.on_open_app())
        for child in w.winfo_children():
            self._bind_all(child)

    # --- Données ---------------------------------------------------------------------------------
    def update_values(self, by_id: dict[str, Metric], push: bool = True) -> None:
        self._last = by_id
        if push:
            for mid in self.cfg.metrics:
                m = by_id.get(mid)
                if m is not None:
                    self._hist[mid] = (self._hist.get(mid, []) + [m.value or 0.0])[-60:]
        for mid, (name, val, spark) in self._rows.items():
            m = by_id.get(mid)
            name.configure(text=m.label if m else (mid.split("|")[1] if "|" in mid else mid))
            val.configure(text=fmt_value(m.value, m.unit) if m else "n/d", fg=_value_color(m))
            if spark is not None and m is not None:
                spark.maximum = m.maximum
                spark.values = list(self._hist.get(mid, []))
                spark.redraw()
        self.after_idle(self._reposition)

    # --- Emplacement -----------------------------------------------------------------------------
    def _reposition(self) -> None:
        if self._drag or not self.winfo_exists():
            return
        if self.group is not None:  # le bloc place tous ses membres
            self.group.layout()
            return
        self.update_idletasks()
        area = virtual_area(self) if self.cfg.position == "free" else work_area(self)
        x, y = place(self.cfg.position, (self.winfo_reqwidth(), self.winfo_reqheight()), area,
                     free_xy=(self.cfg.x, self.cfg.y))
        self.geometry(f"+{x}+{y}")

    def _drag_start(self, e):
        self._close_menu()
        if not self.cfg.locked:
            self._drag = (e.x_root - self.winfo_x(), e.y_root - self.winfo_y(), e.x_root, e.y_root, False)

    def _drag_move(self, e):
        if self._drag:
            dx, dy, x0, y0, moved = self._drag
            if moved or abs(e.x_root - x0) + abs(e.y_root - y0) > 4:  # un simple clic ne déplace rien
                self._drag = (dx, dy, x0, y0, True)
                if self.group is not None:
                    self.group.drag(self, e.x_root - dx, e.y_root - dy)
                else:
                    self.geometry(f"+{e.x_root - dx}+{e.y_root - dy}")

    def _drag_end(self, e):
        if self._drag:
            moved = self._drag[4]
            self._drag = None
            if moved and self.group is not None:
                self.group.drag_end()
            elif moved:
                self.cfg.position, self.cfg.x, self.cfg.y = "free", self.winfo_x(), self.winfo_y()
                self.on_change(self.cfg)

    # --- Menu contextuel -------------------------------------------------------------------------
    def _popup(self, e):
        self._close_menu()
        oid = self.cfg.id
        items = [
            (tr("Options…"), lambda: self.on_options(oid), False),
            (tr("Déverrouiller la position") if self.cfg.locked else tr("Verrouiller la position"), self._toggle_lock,
             False),
            (tr("Ouvrir Mon PC"), self.on_open_app, False),
        ]
        if self.on_toggle_group:
            text = tr("Séparer les affichages") if self.group is not None else tr("Regrouper les affichages")
            items.append((text, self.on_toggle_group, False))
        items += [None, (tr("Retirer de l'écran"), lambda: self.on_close(oid), True)]
        self.menu = _PopupMenu(self, e.x_root, e.y_root, items)

    def _close_menu(self):
        if self.menu is not None:
            try:
                self.menu.destroy()
            except tk.TclError:
                pass
            self.menu = None

    def _toggle_lock(self):
        self.cfg.locked = not self.cfg.locked
        self.on_change(self.cfg)

    # --- Clics traversants (Windows) -------------------------------------------------------------
    def _apply_click_through(self) -> None:
        if os.name != "nt" or not self.winfo_exists():
            return
        try:
            import ctypes
            hwnd = int(self.wm_frame(), 16)
            u = ctypes.windll.user32
            GWL_EXSTYLE, WS_EX_LAYERED, WS_EX_TRANSPARENT = -20, 0x00080000, 0x00000020
            style = u.GetWindowLongW(hwnd, GWL_EXSTYLE) | WS_EX_LAYERED
            style = style | WS_EX_TRANSPARENT if self.cfg.click_through else style & ~WS_EX_TRANSPARENT
            u.SetWindowLongW(hwnd, GWL_EXSTYLE, style)
        except (OSError, ValueError, AttributeError, tk.TclError):
            pass


class OverlayGroup:
    """Bloc regroupé : les overlays sont empilés dans l'ordre, à la même largeur, sans espace.

    L'emplacement du bloc est celui du premier overlay ; déplacer n'importe quel membre déplace le bloc."""

    def __init__(self, members: Callable[[], list], on_moved: Callable):
        self.members, self.on_moved = members, on_moved
        self.offsets: dict[str, int] = {}
        self._busy = False

    def layout(self) -> None:
        if self._busy:
            return
        self._busy = True
        try:
            ms = [w for w in self.members() if w.winfo_exists()]
            if not ms:
                return
            for w in ms:
                w.update_idletasks()  # winfo_req* = taille naturelle, indépendante de la géométrie imposée
            width = max(w.winfo_reqwidth() for w in ms)
            heights = [w.winfo_reqheight() for w in ms]
            anchor = ms[0].cfg
            area = virtual_area(ms[0]) if anchor.position == "free" else work_area(ms[0])
            x, y = place(anchor.position, (width, sum(heights)), area, free_xy=(anchor.x, anchor.y))
            off = 0
            for w, h in zip(ms, heights):
                w.geometry(f"{width}x{h}+{x}+{y + off}")
                self.offsets[w.cfg.id] = off
                off += h
        finally:
            self._busy = False

    def drag(self, win, x: int, y: int) -> None:
        ms = self.members()
        if not ms:
            return
        anchor = ms[0].cfg
        anchor.position, anchor.x, anchor.y = "free", x, y - self.offsets.get(win.cfg.id, 0)
        self.layout()

    def drag_end(self) -> None:
        self.on_moved()

    @staticmethod
    def release(win) -> None:
        """Retire un overlay du bloc : il retrouve sa taille naturelle et son propre emplacement."""
        win.group = None
        if win.winfo_exists():
            win.geometry("")
            win._reposition()


class _PopupMenu(tk.Toplevel):
    """Menu contextuel de l'overlay. Le tk.Menu natif demande deux clics sur une fenêtre sans bordure
    jamais activée (le 1er clic sert à activer) : ici chaque entrée réagit dès le premier clic."""

    def __init__(self, owner: OverlayWindow, x: int, y: int, items):
        super().__init__(owner)
        self.overrideredirect(True)
        self.attributes("-topmost", True)
        self.configure(bg=T.BORDER)
        box = tk.Frame(self, bg=T.SURFACE_2)
        box.pack(padx=1, pady=1)
        for item in items:
            if item is None:
                tk.Frame(box, bg=T.BORDER, height=1).pack(fill="x", pady=3)
                continue
            text, command, danger = item
            lbl = tk.Label(box, text=text, bg=T.SURFACE_2, fg=T.DANGER if danger else T.TEXT, font=T.font(10),
                           anchor="w", padx=14, pady=6, cursor="hand2")
            lbl.pack(fill="x")
            lbl.bind("<Enter>", lambda e, w=lbl: w.configure(bg=T.ACCENT_BG, fg="white"))
            lbl.bind("<Leave>", lambda e, w=lbl, d=danger: w.configure(bg=T.SURFACE_2, fg=T.DANGER if d else T.TEXT))
            lbl.bind("<ButtonRelease-1>", lambda e, c=command: self._run(c))
        self.bind("<Escape>", lambda e: self.destroy())
        self.bind("<FocusOut>", lambda e: self.after(150, self._close_if_unfocused))
        self.update_idletasks()
        left, top, right, bottom = virtual_area(self)
        w, h = self.winfo_reqwidth(), self.winfo_reqheight()
        self.geometry(f"+{min(x, right - w)}+{min(y, bottom - h)}")
        self.focus_force()
        self._watch()

    def _run(self, command):
        self.destroy()
        command()

    def _close_if_unfocused(self):
        try:
            if self.winfo_exists() and self.focus_get() is None:
                self.destroy()
        except (tk.TclError, KeyError):
            pass

    def _watch(self):
        """Ferme le menu si la souris s'en éloigne (clic ailleurs sur le bureau, autre application)."""
        try:
            if not self.winfo_exists():
                return
            px, py = self.winfo_pointerxy()
            x, y, w, h = self.winfo_rootx(), self.winfo_rooty(), self.winfo_width(), self.winfo_height()
            if not (x - 60 <= px <= x + w + 60 and y - 60 <= py <= y + h + 60):
                self.destroy()
                return
            self.after(250, self._watch)
        except tk.TclError:
            pass


class OverlayDialog(Dialog):
    """Options d'un overlay, avec aperçu en direct (preview) ; Annuler rétablit l'état initial."""

    def __init__(self, master, cfg: OverlayConfig, available: list[Metric], preview: Callable | None = None,
                 editing: bool = False):
        super().__init__(master, tr("Affichage épinglé") if editing else tr("Épingler à l'écran"), width=560)
        self.original = OverlayConfig.from_dict(cfg.to_dict())
        self.preview = preview
        c = cfg
        top = tk.Frame(self.body, bg=T.SURFACE)
        top.pack(fill="x")
        label(top, tr("Titre"), 9, "bold", T.MUTED).pack(anchor="w", pady=(0, 3))
        self.title_e = ttk.Entry(top)
        self.title_e.insert(0, c.title)
        self.title_e.pack(fill="x")
        self.show_title = tk.BooleanVar(value=c.show_title)
        ttk.Checkbutton(top, text=tr("Afficher le titre"), variable=self.show_title, command=self._changed).pack(anchor="w", pady=(4, 0))
        self.show_sub = tk.BooleanVar(value=c.show_subtitle)
        if c.subtitle:
            ttk.Checkbutton(top, text=tr("Afficher le modèle ({model})", model=c.subtitle), variable=self.show_sub,
                            command=self._changed).pack(anchor="w", pady=(2, 0))
        self.title_e.bind("<KeyRelease>", lambda e: self._changed())

        # --- Contenu ---
        label(self.body, tr("Ce qui doit être affiché"), 9, "bold", T.MUTED).pack(anchor="w", pady=(12, 3))
        # Recherche (« CPU », « fréq », « charge »…) et filtre sur le composant d'origine de l'affichage
        filt = tk.Frame(self.body, bg=T.SURFACE)
        filt.pack(fill="x", pady=(0, 6))
        self.search_e = ttk.Entry(filt)
        self.search_e.pack(side="left", fill="x", expand=True)
        self.search_e.bind("<KeyRelease>", lambda e: self._render_metrics())
        self.all_comps = tk.BooleanVar(value=c.component not in TITLES)
        if c.component in TITLES:
            ttk.Checkbutton(filt, text=tr("Tous les composants"), variable=self.all_comps,
                            command=self._render_metrics).pack(side="left", padx=(10, 0))
        self.search_hint = label(self.body, "", 8, fg=T.MUTED)
        self.search_hint.pack(anchor="w")
        box = ScrollFrame(self.body, bg=T.SURFACE_2)
        box.canvas.configure(height=210)
        box.pack(fill="x")
        self.metric_box = box
        self.available = available
        self.component = c.component
        self.vars: dict[str, tk.BooleanVar] = {m.id: tk.BooleanVar(value=m.id in set(c.metrics)) for m in available}
        self._order = list(c.metrics)  # garde l'ordre choisi, ajoute les nouveaux à la fin
        self._render_metrics()

        # --- Apparence ---
        grid = tk.Frame(self.body, bg=T.SURFACE)
        grid.pack(fill="x", pady=(12, 0))
        grid.columnconfigure(1, weight=1)
        grid.columnconfigure(3, weight=1)

        def combo(row, col, text, mapping, current):
            label(grid, text, 9, "bold", T.MUTED).grid(row=row, column=col, sticky="w", padx=(0 if col == 0 else 14, 8), pady=4)
            cb = ttk.Combobox(grid, state="readonly", values=[tr(v) for v in mapping.values()], width=24)
            cb.set(tr(mapping[current]))
            cb.grid(row=row, column=col + 1, sticky="ew", pady=4)
            cb.bind("<<ComboboxSelected>>", lambda e: self._changed())
            return cb
        self.format_cb = combo(0, 0, tr("Format"), FORMATS, c.format)
        self.pos_cb = combo(0, 2, tr("Emplacement"), POSITIONS, c.position)
        self.bg_cb = combo(1, 0, tr("Fond"), BACKGROUNDS, c.background)
        refresh_map = {r: tr("Toutes les {s} s", s=f"{r:g}") for r in REFRESH}
        self.refresh_cb = combo(1, 2, tr("Rafraîchissement"), refresh_map, c.refresh)
        self._refresh_map = refresh_map

        label(grid, tr("Opacité"), 9, "bold", T.MUTED).grid(row=2, column=0, sticky="w", pady=4)
        op = tk.Frame(grid, bg=T.SURFACE)
        op.grid(row=2, column=1, sticky="ew")
        self.opacity = ttk.Scale(op, from_=20, to=100, orient="horizontal", command=lambda v: self._opacity_moved())
        self.opacity.set(round(c.opacity * 100))
        self.opacity.pack(side="left", fill="x", expand=True)
        self.op_lbl = label(op, f"{round(c.opacity * 100)} %", 9, fg=T.TEXT, width=5)
        self.op_lbl.pack(side="left", padx=(6, 0))

        label(grid, tr("Taille du texte"), 9, "bold", T.MUTED).grid(row=2, column=2, sticky="w", padx=(14, 8), pady=4)
        self.font_sb = tk.Spinbox(grid, from_=7, to=28, width=5, command=self._changed, bg=T.SURFACE_2, fg=T.TEXT,
                                  buttonbackground=T.SURFACE_2, insertbackground=T.TEXT, relief="flat",
                                  highlightthickness=1, highlightbackground=T.BORDER, highlightcolor=T.ACCENT,
                                  font=T.font(10), justify="center")
        self.font_sb.delete(0, "end")
        self.font_sb.insert(0, str(c.font_size))
        self.font_sb.grid(row=2, column=3, sticky="w", pady=4)
        self.font_sb.bind("<KeyRelease>", lambda e: self._changed())

        opts = tk.Frame(self.body, bg=T.SURFACE)
        opts.pack(fill="x", pady=(10, 0))
        self.locked = tk.BooleanVar(value=c.locked)
        self.click = tk.BooleanVar(value=c.click_through)
        ttk.Checkbutton(opts, text=tr("Verrouiller la position (pas de déplacement à la souris)"), variable=self.locked,
                        command=self._changed).pack(anchor="w")
        ttk.Checkbutton(opts, text=tr("Laisser passer les clics (l'overlay n'intercepte plus la souris)"),
                        variable=self.click, command=self._changed).pack(anchor="w", pady=(4, 0))
        label(opts, tr("Avec cette option, gérez l'overlay depuis Mon PC → Vue d'ensemble → Épinglés."), 8,
              fg=T.MUTED).pack(anchor="w", padx=(22, 0))

        ttk.Button(self.buttons, text=tr("Enregistrer") if editing else tr("Épingler"), style="Accent.TButton",
                   command=self._ok).pack(side="right")
        ttk.Button(self.buttons, text=tr("Annuler"), style="Ghost.TButton", command=self._cancel).pack(side="right", padx=8)
        self.protocol("WM_DELETE_WINDOW", self._cancel)
        self.bind("<Escape>", lambda e: self._cancel())
        self.cfg = c

    @staticmethod
    def _norm(text: str) -> str:
        import unicodedata
        return unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode().lower()

    def _render_metrics(self):
        """Liste des données affichables, filtrée par composant et par la recherche (tous les mots doivent
        apparaître, sans tenir compte des accents ni des majuscules). Les cases cochées hors filtre sont gardées."""
        inner = self.metric_box.inner
        for w in inner.winfo_children():
            w.destroy()
        words = self._norm(self.search_e.get()).split()
        only = None if self.all_comps.get() else self.component
        by_comp: dict[str, list[Metric]] = {}
        for m in self.available:
            if only and m.component != only:
                continue
            group = tr(m.id[2:].split("|")[0]) if m.id.startswith("s:") else ""
            hay = self._norm(" ".join((m.label, group, tr(TITLES.get(m.component, "")), m.unit)))
            if all(w in hay for w in words):
                by_comp.setdefault(m.component, []).append(m)
        shown = 0
        for comp, title in TITLES.items():
            items = by_comp.get(comp, [])
            if not items:
                continue
            label(inner, tr(title), 9, "bold", T.ACCENT, bg=T.SURFACE_2).pack(anchor="w", padx=8, pady=(8, 2))
            quick = [m for m in items if not m.id.startswith("s:")]
            raw = [m for m in items if m.id.startswith("s:")]
            for m in quick + raw:
                group = tr(m.id[2:].split("|")[0]) if m.id.startswith("s:") else ""
                now = fmt_value(m.value, m.unit) if m.value is not None else tr("non disponible")
                text = f"{m.label}" + (f"   ({group})" if group else "") + f"   —  {now}"
                tk.Checkbutton(inner, text=text, variable=self.vars[m.id], command=self._changed, bg=T.SURFACE_2,
                               fg=T.TEXT, selectcolor=T.SURFACE, activebackground=T.SURFACE_2, activeforeground=T.TEXT,
                               font=T.font(9), anchor="w", bd=0, highlightthickness=0).pack(fill="x", padx=14)
                shown += 1
        if not shown:
            label(inner, tr("Aucune donnée ne correspond."), 9, fg=T.MUTED, bg=T.SURFACE_2).pack(anchor="w", padx=8, pady=8)
        picked = sum(v.get() for v in self.vars.values())
        self.search_hint.configure(text=tr("Recherche : CPU, fréq., charge, temp.…") + "   ·   "
                                   + tr("{n} affichée(s), {k} cochée(s)", n=shown, k=picked))
        self.metric_box.scroll_top()

    def _inv(self, mapping, text, default):
        return next((k for k, v in mapping.items() if tr(v) == text), default)

    def current(self) -> OverlayConfig:
        c = OverlayConfig.from_dict(self.cfg.to_dict())
        c.title = self.title_e.get().strip()
        c.show_title = self.show_title.get()
        c.show_subtitle = self.show_sub.get()
        selected = {mid for mid, v in self.vars.items() if v.get()}
        c.metrics = [m for m in self._order if m in selected] + [m for m in self.vars if m in selected and m not in self._order]
        self._order = c.metrics
        c.format = self._inv(FORMATS, self.format_cb.get(), c.format)
        pos = self._inv(POSITIONS, self.pos_cb.get(), c.position)
        c.position = pos
        c.background = self._inv(BACKGROUNDS, self.bg_cb.get(), c.background)
        c.refresh = self._inv(self._refresh_map, self.refresh_cb.get(), c.refresh)
        c.opacity = round(float(self.opacity.get())) / 100
        try:
            c.font_size = int(self.font_sb.get())
        except ValueError:
            pass
        c.locked, c.click_through = self.locked.get(), self.click.get()
        return OverlayConfig.from_dict(c.to_dict())

    def _opacity_moved(self):
        if hasattr(self, "op_lbl"):
            self.op_lbl.configure(text=f"{round(float(self.opacity.get()))} %")
            self._changed()

    def _changed(self):
        if self.preview and hasattr(self, "click"):
            self.cfg = self.current()
            self.preview(self.cfg)

    def _ok(self):
        self.result = self.current()
        self.destroy()

    def _cancel(self):
        if self.preview:
            self.preview(self.original)
        self.result = None
        self.destroy()
