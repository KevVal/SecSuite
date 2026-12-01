"""Guide illustré des composants : schéma d'un PC ouvert (survol = nom, clic = fiche détaillée).

Le schéma est dessiné sur un Canvas (aucune image externe). Les fiches viennent de
secsuite.guides.hardware ; la rubrique « Dans votre PC » utilise l'inventaire matériel local.
"""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk

from ..guides.hardware import HARDWARE, xmp_status
from ..i18n import tr
from ..pcinfo import components as C
from ..pcinfo import inventory
from . import theme as T
from .widgets import Card, ScrollFrame, label, run_in_background, status_pill

W, H = 860, 540  # coordonnées de conception du schéma

# (composant, forme, coordonnées, remplissage, contour, texte) — dessinés dans l'ordre (le dernier est au-dessus)
SHAPES = [
    ("case", "rect", (20, 20, 840, 520), "#1a2030", "#3a4560", None),
    ("motherboard", "rect", (60, 50, 540, 425), "#15334c", "#2d5d82", None),
    ("cpu", "rect", (190, 95, 300, 205), "#a7b1bd", "#d0d6dd", None),
    ("cpu", "rect", (208, 113, 282, 187), "#3b4252", "#5a6273", "CPU"),
    ("ram", "rect", (335, 75, 349, 235), "#1f6f47", "#2fbf71", None),
    ("ram", "rect", (357, 75, 371, 235), "#1f6f47", "#2fbf71", None),
    ("ram", "rect", (379, 75, 393, 235), "#1f6f47", "#2fbf71", None),
    ("ram", "rect", (401, 75, 415, 235), "#1f6f47", "#2fbf71", "RAM"),
    ("storage", "rect", (150, 228, 310, 250), "#33558f", "#5b7cfa", "M.2 SSD"),
    ("gpu", "oval", (250, 280, 305, 335), "#11151d", "#5a6273", None),
    ("gpu", "rect", (420, 295, 580, 320), "#262b36", "#262b36", "GPU"),
    ("psu", "rect", (60, 440, 340, 505), "#262b36", "#5a6273", None),
    ("psu", "oval", (85, 447, 135, 497), "#11151d", "#5a6273", None),
    ("psu", "rect", (180, 460, 320, 485), "#262b36", "#262b36", "PSU"),
    ("storage", "rect", (600, 430, 760, 465), "#4a5468", "#7a859b", "HDD"),
    ("storage", "rect", (600, 472, 760, 505), "#4a5468", "#7a859b", "SSD SATA"),
    ("cooling", "rect", (765, 60, 830, 140), "#11151d", "#3fc1d9", None),
    ("cooling", "oval", (772, 68, 823, 132), "#1a2030", "#3fc1d9", None),
    ("cooling", "rect", (765, 150, 830, 230), "#11151d", "#3fc1d9", None),
    ("cooling", "oval", (772, 158, 823, 222), "#1a2030", "#3fc1d9", None),
    ("cooling", "rect", (765, 240, 830, 320), "#11151d", "#3fc1d9", None),
    ("cooling", "oval", (772, 248, 823, 312), "#1a2030", "#3fc1d9", None),
    ("cooling", "rect", (548, 55, 598, 130), "#11151d", "#3fc1d9", None),
    ("cooling", "oval", (553, 67, 593, 117), "#1a2030", "#3fc1d9", None),
]


class HardwareGuide(tk.Frame):
    def __init__(self, master, app):
        super().__init__(master, bg=T.BG)
        self.app = app
        self.inv = None
        self._hover = None
        self._orig: dict[int, tuple] = {}
        self.overview = tk.Frame(self, bg=T.BG)
        self.detail = tk.Frame(self, bg=T.BG)
        self.overview.pack(fill="both", expand=True)
        label(self.overview, tr("Survolez un composant pour voir son nom, cliquez pour tout savoir."), 10,
              fg=T.MUTED, bg=T.BG).pack(anchor="w", pady=(0, 8))
        card = Card(self.overview, padding=0)
        card.pack(fill="both", expand=True)
        self.canvas = tk.Canvas(card.body, bg=T.SURFACE, highlightthickness=0, width=W, height=H)
        self.canvas.pack(fill="both", expand=True)
        self.canvas.bind("<Configure>", lambda e: self._draw())
        self._draw()

    # --- Schéma ---------------------------------------------------------------------------------
    def _draw(self):
        c = self.canvas
        c.delete("all")
        self._orig.clear()
        cw, ch = max(c.winfo_width(), 200), max(c.winfo_height(), 150)
        s = min(cw / W, ch / H)
        ox, oy = (cw - W * s) / 2, (ch - H * s) / 2
        self._scale = (s, ox, oy)
        for comp, kind, (x0, y0, x1, y1), fill, outline, text in SHAPES:
            coords = (ox + x0 * s, oy + y0 * s, ox + x1 * s, oy + y1 * s)
            make = c.create_rectangle if kind == "rect" else c.create_oval
            item = make(*coords, fill=fill, outline=outline, width=2, tags=("part", f"c:{comp}"))
            self._orig[item] = (outline, 2)
            if text:
                c.create_text((coords[0] + coords[2]) / 2, (coords[1] + coords[3]) / 2, text=text,
                              fill=T.TEXT, font=T.font(max(7, int(10 * s)), "bold"), tags=("part", f"c:{comp}"))
        for comp in HARDWARE:
            tag = f"c:{comp}"
            c.tag_bind(tag, "<Enter>", lambda e, k=comp: self._enter(k, e))
            c.tag_bind(tag, "<Motion>", lambda e, k=comp: self._move_tip(e))
            c.tag_bind(tag, "<Leave>", lambda e, k=comp: self._leave(k))
            c.tag_bind(tag, "<Button-1>", lambda e, k=comp: self.show(k))
        c.configure(cursor="hand2")

    def _enter(self, comp, e):
        if self._hover and self._hover != comp:
            self._leave(self._hover)
        self._hover = comp
        for item in self.canvas.find_withtag(f"c:{comp}"):
            if item in self._orig:
                self.canvas.itemconfigure(item, outline=T.ACCENT, width=3)
        self._move_tip(e)

    def _leave(self, comp):
        for item in self.canvas.find_withtag(f"c:{comp}"):
            if item in self._orig:
                outline, width = self._orig[item]
                self.canvas.itemconfigure(item, outline=outline, width=width)
        self.canvas.delete("tip")
        if self._hover == comp:
            self._hover = None

    def _move_tip(self, e):
        if not self._hover:
            return
        c = self.canvas
        c.delete("tip")
        text = tr(HARDWARE[self._hover]["name"])
        t = c.create_text(e.x + 16, e.y + 18, text=text, anchor="nw", fill="white", font=T.font(10, "bold"), tags="tip")
        x0, y0, x1, y1 = c.bbox(t)
        if x1 > c.winfo_width() - 6:  # garder l'infobulle dans le cadre
            c.move(t, -(x1 - x0) - 32, 0)
            x0, y0, x1, y1 = c.bbox(t)
        bg = c.create_rectangle(x0 - 8, y0 - 5, x1 + 8, y1 + 5, fill=T.ACCENT, outline="", tags="tip")
        c.tag_lower(bg, t)

    # --- Fiche détaillée -------------------------------------------------------------------------
    def show(self, comp: str):
        self._leave(comp)
        info = HARDWARE[comp]
        for w in self.detail.winfo_children():
            w.destroy()
        self.overview.pack_forget()
        self.detail.pack(fill="both", expand=True)
        bar = tk.Frame(self.detail, bg=T.BG)
        bar.pack(fill="x", pady=(0, 10))
        ttk.Button(bar, text=tr("←  Tous les composants"), style="Ghost.TButton", command=self.back).pack(side="left")
        label(bar, tr(info["name"]), 15, "bold", bg=T.BG).pack(side="left", padx=14)
        sf = ScrollFrame(self.detail, bg=T.BG)
        sf.pack(fill="both", expand=True)
        body = sf.inner
        label(body, tr(info["summary"]), 11, fg=T.MUTED, bg=T.BG, wraplength=900, justify="left").pack(anchor="w", pady=(0, 12))
        if info["detect"]:
            self._your_pc(body, comp, info)
        for title, items in info["sections"]:
            card = Card(body, padding=16)
            card.pack(fill="x", pady=(0, 12))
            label(card.body, tr(title), 12, "bold").pack(anchor="w", pady=(0, 6))
            for it in items:
                row = tk.Frame(card.body, bg=T.SURFACE)
                row.pack(fill="x", pady=2)
                label(row, "•", 10, "bold", T.ACCENT).pack(side="left", anchor="n", padx=(0, 8))
                label(row, tr(it), 10, wraplength=860, justify="left", anchor="w").pack(side="left", fill="x")
        if info["table"]:
            title, headers, rows = info["table"]
            card = Card(body, padding=16)
            card.pack(fill="x", pady=(0, 12))
            label(card.body, tr(title), 12, "bold").pack(anchor="w", pady=(0, 8))
            grid = tk.Frame(card.body, bg=T.SURFACE)
            grid.pack(fill="x")
            for j, h in enumerate(headers):
                label(grid, tr(h).upper(), 9, "bold", T.MUTED).grid(row=0, column=j, sticky="w", padx=(0, 28), pady=(0, 6))
            for i, r in enumerate(rows, 1):
                for j, cell in enumerate(r):
                    label(grid, tr(cell), 10, "bold" if j == 0 else "normal").grid(row=i, column=j, sticky="w",
                                                                                    padx=(0, 28), pady=3)
        sf.scroll_top()

    def back(self):
        self.detail.pack_forget()
        self.overview.pack(fill="both", expand=True)

    def _your_pc(self, body, comp, info):
        card = Card(body, padding=16)
        card.pack(fill="x", pady=(0, 12))
        label(card.body, tr("Dans votre PC"), 12, "bold", T.ACCENT).pack(anchor="w", pady=(0, 6))
        holder = tk.Frame(card.body, bg=T.SURFACE)
        holder.pack(fill="x")

        def fill(inv):
            if not holder.winfo_exists():
                return
            self.inv = inv if isinstance(inv, dict) else {}
            for w in holder.winfo_children():
                w.destroy()
            lines = []  # (texte affiché, texte copié)
            if comp == "storage":
                portable = inventory.is_portable(self.inv)
                lines = [(f"{C.short_name(d.get('Model', ''))}   —   {inventory.disk_summary(d, p, portable)}",
                          C.short_name(d.get("Model", "")))
                         for d, p in inventory.match_physical(self.inv) if d.get("Model")]
            elif comp == "cooling":
                lines = []
            else:
                model = C.component_model(info["detect"], self.inv)
                lines = [(model, model)] if model else []
            for text, to_copy in lines:
                row = tk.Frame(holder, bg=T.SURFACE)
                row.pack(anchor="w", fill="x", pady=1)
                label(row, text, 11, "bold", anchor="w").pack(side="left")
                self._copy_icon(row, to_copy).pack(side="left", padx=(10, 0))
            if comp == "ram":
                self._xmp(holder)
            if comp == "cooling":
                label(holder, tr("Températures en direct : page Mon PC → carte Températures."), 10, fg=T.MUTED,
                      anchor="w").pack(anchor="w")
            elif not lines and comp != "ram":
                label(holder, tr("Aucune information détectée pour ce composant."), 10, fg=T.MUTED).pack(anchor="w")

        pc = self.app.pages.get("pc")
        if pc is not None and getattr(pc, "hw_data", None):
            fill(pc.hw_data)
        else:
            label(holder, tr("Collecte des informations matérielles…"), 10, fg=T.MUTED).pack(anchor="w")
            run_in_background(holder, inventory.collect, fill)

    def _copy_icon(self, master, value: str) -> tk.Label:
        """Petite icône « copier » : un clic place `value` dans le presse-papiers."""
        ico = tk.Label(master, text=T.icon("copy") or "⧉", font=T.icon_font(11) if T.icon("copy") else T.font(11),
                       fg=T.MUTED, bg=master["bg"], cursor="hand2")

        def copy(_e=None):
            self.clipboard_clear()
            self.clipboard_append(value)
            self.app.toast(tr("« {v} » copié", v=value))
        ico.bind("<Button-1>", copy)
        ico.bind("<Enter>", lambda e: ico.configure(fg=T.ACCENT))
        ico.bind("<Leave>", lambda e: ico.configure(fg=T.MUTED))
        return ico

    def _xmp(self, holder):
        state, msg, params = xmp_status(self.inv)
        row = tk.Frame(holder, bg=T.SURFACE)
        row.pack(fill="x", pady=(8, 0))
        label(row, tr("Profil mémoire (XMP / EXPO)"), 10, "bold").pack(side="left")
        pill = {"on": ("ok", tr("Activé")), "off": ("warn", tr("Désactivé")), "standard": ("info", tr("Standard")),
                "soldered": ("off", tr("Non applicable")), "unknown": ("off", tr("Inconnu"))}[state]
        status_pill(row, pill[1], pill[0]).pack(side="left", padx=10)
        label(holder, tr(msg, **params), 10, fg=T.MUTED, wraplength=860, justify="left", anchor="w").pack(anchor="w", pady=(4, 0))
