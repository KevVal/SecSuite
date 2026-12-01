"""Page Guides : bibliothèque de guides pratiques avec recherche, catégories et liens directs."""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk

from ...guides import CATEGORIES, search
from ...i18n import tr
from .. import theme as T
from ..hardware_view import HardwareGuide
from ..widgets import Card, ScrollFrame, Tabs, label, open_uri, page_header

BLOCK_STYLE = {"tip": ("info", T.ACCENT, tr("Astuce")), "warn": ("warning", T.WARN, tr("Attention"))}


class GuidesPage(tk.Frame):
    def __init__(self, master, app):
        super().__init__(master, bg=T.BG)
        self.app = app
        self.category: str | None = None
        page_header(self, tr("Guides"),
                    tr("Sécurité Internet pas à pas et fonctionnement des composants de votre PC.")).pack(fill="x", pady=(0, 14))
        self.gtabs = Tabs(self)
        self.gtabs.pack(fill="both", expand=True)
        inet = self.gtabs.add("internet", tr("Sécurité Internet"))
        HardwareGuide(self.gtabs.add("hardware", tr("Composants du PC")), app).pack(fill="both", expand=True)

        top = tk.Frame(inet, bg=T.BG)
        top.pack(fill="x", pady=(0, 12))
        tk.Label(top, text=T.icon("scan"), font=T.icon_font(12), fg=T.MUTED, bg=T.BG).pack(side="left", padx=(0, 8))
        self.q = ttk.Entry(top, width=40)
        self.q.pack(side="left")
        self.q.bind("<KeyRelease>", lambda e: self.refresh())
        self.chips = tk.Frame(inet, bg=T.BG)
        self.chips.pack(fill="x", pady=(0, 12))
        self.chip_labels = {}
        for cat in [None] + CATEGORIES:
            c = tk.Label(self.chips, text=cat or tr("Tous"), font=T.font(9, "bold"), padx=9, pady=5, cursor="hand2")
            c.pack(side="left", padx=(0, 5))
            c.bind("<Button-1>", lambda e, k=cat: self.set_category(k))
            self.chip_labels[cat] = c

        body = tk.Frame(inet, bg=T.BG)
        body.pack(fill="both", expand=True)
        left = Card(body, padding=0)
        left.pack(side="left", fill="y")
        left.configure(width=360)
        left.pack_propagate(False)
        scroller = ScrollFrame(left.body)
        scroller.pack(fill="both", expand=True, pady=6)
        self.scroller = scroller
        self.listbox = scroller.inner

        right = Card(body, padding=0)
        right.pack(side="left", fill="both", expand=True, padx=(14, 0))
        self.reader = tk.Text(right.body, bg=T.SURFACE, fg=T.TEXT, relief="flat", wrap="word", padx=26, pady=22,
                              font=T.font(10), cursor="arrow", spacing1=2, spacing3=4, highlightthickness=0)
        sb = ttk.Scrollbar(right.body, orient="vertical", command=self.reader.yview)
        self.reader.configure(yscrollcommand=sb.set)
        self.reader.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        r = self.reader
        r.tag_configure("title", font=T.font(17, "bold"), spacing3=6)
        r.tag_configure("meta", foreground=T.MUTED, font=T.font(9), spacing3=14)
        r.tag_configure("h2", font=T.font(12, "bold"), foreground=T.TEXT, spacing1=16, spacing3=6)
        r.tag_configure("num", foreground=T.ACCENT, font=T.font(10, "bold"))
        r.tag_configure("step", lmargin1=8, lmargin2=34, spacing3=6)
        r.tag_configure("text", foreground=T.TEXT, spacing3=8)
        for kind, (_, color, _) in BLOCK_STYLE.items():
            r.tag_configure(kind, foreground=color, lmargin1=8, lmargin2=8, spacing1=10, spacing3=10,
                            background=T.SURFACE_2, font=T.font(10))
        self.selected = None
        self.refresh()

    def on_show(self, **_):
        pass

    def set_category(self, cat):
        self.category = cat
        self.refresh()

    def refresh(self):
        for cat, c in self.chip_labels.items():
            active = cat == self.category
            c.configure(bg=T.ACCENT_BG if active else T.SURFACE_2, fg="white" if active else T.MUTED)
        for w in self.listbox.winfo_children():
            w.destroy()
        guides = search(self.q.get(), self.category)
        for g in guides:
            item = tk.Frame(self.listbox, bg=T.SURFACE, cursor="hand2")
            item.pack(fill="x", padx=6, pady=1)
            t = label(item, g["title"], 10, "bold", wraplength=290, justify="left", anchor="w")
            t.pack(fill="x", padx=12, pady=(8, 0))
            m = label(item, tr('{v} · {v2} min', v=g['category'], v2=g['minutes']), 8, fg=T.MUTED, anchor="w")
            m.pack(fill="x", padx=12, pady=(0, 8))
            widgets = (item, t, m)
            for w in widgets:
                w.bind("<Button-1>", lambda e, gg=g: self.show(gg))
                w.bind("<Enter>", lambda e, ws=widgets: [x.configure(bg=T.SURFACE_2) for x in ws])
                w.bind("<Leave>", lambda e, ws=widgets, gg=g: [x.configure(bg=T.SURFACE_2 if self.selected == gg["id"] else T.SURFACE) for x in ws])
        if not guides:
            label(self.listbox, tr("Aucun guide ne correspond."), 10, fg=T.MUTED).pack(pady=20)
        elif self.selected not in {g["id"] for g in guides}:
            self.show(guides[0])

    def show(self, g):
        self.selected = g["id"]
        r = self.reader
        r.configure(state="normal")
        r.delete("1.0", "end")
        r.insert("end", g["title"] + "\n", "title")
        r.insert("end", tr('{v}  ·  lecture {v2} min  ·  {v3}\n', v=g['category'], v2=g['minutes'], v3=g['summary']), "meta")
        for block in g["blocks"]:
            kind = block[0]
            if kind == "steps":
                r.insert("end", block[1] + "\n", "h2")
                for i, step in enumerate(block[2], 1):
                    r.insert("end", f"  {i}.  ", ("num", "step"))
                    r.insert("end", step + "\n", "step")
            elif kind == "text":
                r.insert("end", block[1] + "\n", "text")
            else:
                _, _, title = BLOCK_STYLE[kind]
                r.insert("end", f"  {title} — {block[1]}  \n", kind)
        if g["links"]:
            r.insert("end", tr("Accès direct\n"), "h2")
            for text, uri in g["links"]:
                b = ttk.Button(r, text=f"{text}  ↗" if not uri.startswith(("edge:", "chrome:", "about:")) else tr('{text}  (copier)', text=text),
                               style="Ghost.TButton", command=lambda u=uri: self._open(u))
                r.window_create("end", window=b, padx=4, pady=4)
            r.insert("end", "\n")
        r.configure(state="disabled")
        r.yview_moveto(0)
        self.refresh_selection()

    def refresh_selection(self):
        for item in self.listbox.winfo_children():
            pass  # la couleur de survol suffit ; la sélection est rendue par le lecteur

    def _open(self, uri):
        if open_uri(self, uri) == "copied":
            self.app.toast(tr("Adresse copiée : collez-la dans la barre d'adresse du navigateur"))
