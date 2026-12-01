"""Page Sites web : vérificateur (clearweb / .onion) et gestion des bases de confiance / d'arnaques."""

from __future__ import annotations

import time
import tkinter as tk
from tkinter import filedialog, ttk

from ...webcheck import SiteLists, check, fetch_onion_location
from ...webcheck.checker import LEVELS
from ...i18n import tr
from .. import theme as T
from ..widgets import Card, Tabs, confirm, label, make_tree, page_header, run_in_background, status_pill

LEVEL_STATE = {"trusted": "ok", "known": "ok", "safe": "info", "suspicious": "warn", "scam": "danger"}
LISTS = [("trusted_domains", tr("Sites fiables (clearweb)")), ("scam_domains", tr("Sites d'arnaque (clearweb)")),
         ("trusted_onions", tr("Adresses .onion fiables")), ("scam_onions", tr("Adresses .onion d'arnaque"))]


class WebPage(tk.Frame):
    def __init__(self, master, app):
        super().__init__(master, bg=T.BG)
        self.app = app
        self.lists: SiteLists | None = None
        page_header(self, tr("Sites web"), tr("Vérifiez un lien avant de cliquer : bases publiques de phishing, "
                                       "vos listes personnelles et analyse des signaux d'arnaque.")).pack(fill="x", pady=(0, 14))
        tabs = Tabs(self, on_change=lambda k: self._refresh_lists() if k == "lists" else None)
        tabs.pack(fill="both", expand=True)
        self._build_check(tabs.add("check", tr("Vérifier un site")))
        self._build_lists(tabs.add("lists", tr("Bases de sites")))

    # --- Vérification ---------------------------------------------------------
    def _build_check(self, f):
        card = Card(f, padding=20)
        card.pack(fill="x")
        label(card.body, tr("Adresse du site (https://…, domaine ou adresse .onion)"), 9, "bold", T.MUTED).pack(anchor="w", pady=(0, 4))
        row = tk.Frame(card.body, bg=T.SURFACE)
        row.pack(fill="x")
        self.url = ttk.Entry(row)
        self.url.pack(side="left", fill="x", expand=True)
        self.url.bind("<Return>", lambda e: self.run_check())
        ttk.Button(row, text=tr("Vérifier"), style="Accent.TButton", command=self.run_check).pack(side="left", padx=(8, 0))
        self.feed_info = label(card.body, "", 9, fg=T.MUTED)
        self.feed_info.pack(anchor="w", pady=(10, 0))

        self.result = Card(f, padding=20)
        self.result.pack(fill="both", expand=True, pady=(14, 0))
        label(self.result.body, tr("Le résultat de l'analyse s'affichera ici."), 10, fg=T.MUTED).pack(anchor="w")

    def _ensure_lists(self):
        if self.lists is None:
            self.lists = self.app.shared_lists()

    def on_show(self, **_):
        if self.lists is None:  # ~1 million de domaines : chargement en arrière-plan (2 à 3 s), partagé avec le sinkhole
            self.feed_info.configure(text=tr("Chargement des bases de sites…"))

            def done(res):
                if not isinstance(res, Exception):
                    self.lists = self.lists or res
                    self.on_show()
            run_in_background(self, self.app.shared_lists, done)
            return
        meta = self.lists.meta()
        if meta and time.time() - max((m.get("updated", 0) for m in meta.values()), default=0) > 3 * 86400 \
                and not getattr(self, "_auto_updating", False):
            self._auto_updating = True   # bases de plus de 3 jours : mise à jour silencieuse
            self.update_feeds()
        if meta:
            last = max((m.get("updated", 0) for m in meta.values()), default=0)
            c = {k: f"{len(v):,}".replace(",", " ") for k, v in self.lists.cat_hosts.items()}
            self.feed_info.configure(text=tr("Bases publiques : {p} domaines de phishing · {m} de logiciels malveillants · "
                                             "{s} d'arnaques · {k} sites reconnus · mise à jour {v}",
                                             p=c["phishing"], m=c["malware"], s=c["scam"],
                                             k=f"{len(self.lists.popular):,}".replace(",", " "),
                                             v=time.strftime('%d/%m/%Y %H:%M', time.localtime(last))))
        else:
            self.feed_info.configure(text=tr("Base publique non téléchargée : onglet « Bases de sites » → Mettre à jour."))

    def run_check(self):
        addr = self.url.get().strip()
        if not addr:
            return
        self._ensure_lists()
        try:
            v = check(addr, self.lists)
        except ValueError as exc:
            v = None
            err = str(exc)
        b = self.result.body
        for w in b.winfo_children():
            w.destroy()
        if v is None:
            label(b, err, 11, "bold", T.DANGER).pack(anchor="w")
            return
        state = LEVEL_STATE[v.level]
        head = tk.Frame(b, bg=T.SURFACE)
        head.pack(fill="x")
        glyph = {"ok": "check", "info": "info", "warn": "warning", "danger": "error"}[state]
        tk.Label(head, text=T.icon(glyph), font=T.icon_font(26), fg=T.STATUS_COLORS[state], bg=T.SURFACE).pack(side="left", padx=(0, 14))
        txt = tk.Frame(head, bg=T.SURFACE)
        txt.pack(side="left", fill="x", expand=True)
        label(txt, v.label, 16, "bold", T.STATUS_COLORS[state]).pack(anchor="w")
        label(txt, f"{v.address.host}" + (tr('  ·  domaine : {registered}', registered=v.address.registered) if not v.address.is_onion else tr("  ·  service Tor (.onion)"))
              + tr('  ·  score de risque {score}/100', score=v.score), 9, fg=T.MUTED).pack(anchor="w")
        bar = tk.Canvas(b, height=6, bg=T.SURFACE_2, highlightthickness=0)
        bar.pack(fill="x", pady=(14, 10))
        bar.update_idletasks()
        bar.create_rectangle(0, 0, bar.winfo_width() * max(v.score, 3) / 100, 6, fill=T.STATUS_COLORS[state], width=0)
        for s in v.signals:
            r = tk.Frame(b, bg=T.SURFACE)
            r.pack(fill="x", pady=3)
            tk.Label(r, text="●", fg=T.STATUS_COLORS.get(s.severity, T.MUTED), bg=T.SURFACE, font=T.font(10)).pack(side="left", anchor="n")
            label(r, s.text, 10, wraplength=760, justify="left", anchor="w").pack(side="left", padx=8, fill="x")
        actions = tk.Frame(b, bg=T.SURFACE)
        actions.pack(fill="x", pady=(14, 0))
        onion = v.address.is_onion
        key = v.address.host if onion else v.address.registered
        ttk.Button(actions, text=tr("Marquer comme fiable"), style="Ghost.TButton",
                   command=lambda: self._mark("trusted_onions" if onion else "trusted_domains", key)).pack(side="left")
        ttk.Button(actions, text=tr("Signaler comme arnaque"), style="Danger.TButton",
                   command=lambda: self._mark("scam_onions" if onion else "scam_domains", key)).pack(side="left", padx=8)
        if not onion:
            ttk.Button(actions, text=tr("Chercher l'adresse .onion officielle"), style="Ghost.TButton",
                       command=lambda: self.discover_onion(v.address.host)).pack(side="left")

    def _mark(self, list_name, value):
        self.lists.add(list_name, value)
        self.app.toast(tr('Ajouté : {v}', v=value[:40]))
        self.run_check()

    def discover_onion(self, host):
        def done(res):
            if isinstance(res, Exception):
                self.app.toast(tr('Impossible de joindre {host}', host=host), "warn")
            elif not res:
                self.app.toast(tr("Ce site ne publie pas d'adresse .onion (en-tête Onion-Location absent)."), "info")
            else:
                self.lists.add("trusted_onions", res, tr('officielle de {host}', host=host))
                self.app.toast(tr("Adresse .onion officielle ajoutée à la base de confiance"))
                self.url.delete(0, "end")
                self.url.insert(0, res)
                self.run_check()
        run_in_background(self, lambda: fetch_onion_location(host), done)

    # --- Bases ---------------------------------------------------------------
    def _build_lists(self, f):
        top = Card(f, padding=18)
        top.pack(fill="x")
        row = tk.Frame(top.body, bg=T.SURFACE)
        row.pack(fill="x")
        txt = tk.Frame(row, bg=T.SURFACE)
        txt.pack(side="left")
        label(txt, tr("Bases publiques"), 12, "bold").pack(anchor="w")
        label(txt, tr("Phishing : OpenPhish, Phishing.Database, Phishing Army · Logiciels malveillants : HaGeZi Threat "
                      "Intelligence · Arnaques : HaGeZi Fake · Sites reconnus : Tranco (top 100 000). Téléchargées et "
                      "consultées localement : aucune adresse vérifiée n'est envoyée."),
              9, fg=T.MUTED, wraplength=760, justify="left").pack(anchor="w")
        self.update_btn = ttk.Button(row, text=tr("Mettre à jour"), style="Accent.TButton", command=self.update_feeds)
        self.update_btn.pack(side="right")

        card = Card(f, padding=0)
        card.pack(fill="both", expand=True, pady=(14, 0))
        bar = tk.Frame(card.body, bg=T.SURFACE)
        bar.pack(fill="x", padx=16, pady=12)
        self.list_var = tk.StringVar(value=LISTS[0][0])
        self.list_menu = ttk.Combobox(bar, state="readonly", width=30, values=[t for _, t in LISTS])
        self.list_menu.current(0)
        self.list_menu.bind("<<ComboboxSelected>>", lambda e: self._refresh_lists())
        self.list_menu.pack(side="left")
        self.new_entry = ttk.Entry(bar, width=40)
        self.new_entry.pack(side="left", padx=8)
        ttk.Button(bar, text=tr("+ Ajouter"), style="Ghost.TButton", command=self.add_entry).pack(side="left")
        ttk.Button(bar, text=tr("Retirer"), style="Danger.TButton", command=self.remove_entry).pack(side="right")
        ttk.Button(bar, text=tr("Importer un fichier…"), style="Ghost.TButton", command=self.import_list).pack(side="right", padx=8)
        self.tree = make_tree(card.body, [("value", tr("ENTRÉE"), 600, True)])
        label(f, tr("Astuce dark web : pour un site connu, utilisez « Chercher l'adresse .onion officielle » dans l'onglet "
                 "Vérifier ; les clones qui l'imitent seront ensuite signalés automatiquement."), 9, fg=T.MUTED, bg=T.BG,
              wraplength=900, justify="left").pack(anchor="w", pady=(10, 0))

    def _current_list(self) -> str:
        return LISTS[self.list_menu.current()][0]

    def _refresh_lists(self):
        self._ensure_lists()
        self.tree.delete(*self.tree.get_children())
        for v in sorted(self.lists.user[self._current_list()]):
            self.tree.insert("", "end", iid=v, values=(v,))

    def add_entry(self):
        v = self.new_entry.get().strip()
        if v:
            self.lists.add(self._current_list(), v)
            self.new_entry.delete(0, "end")
            self._refresh_lists()

    def remove_entry(self):
        sel = self.tree.selection()
        if sel and confirm(self, tr("Retirer"), tr('Retirer {n} entrée(s) ?', n=len(sel))):
            for v in sel:
                self.lists.remove(self._current_list(), v)
            self._refresh_lists()

    def import_list(self):
        f = filedialog.askopenfilename(parent=self, title=tr("Liste (une adresse par ligne)"), filetypes=[(tr("Texte"), "*.txt"), (tr("Tous"), "*.*")])
        if f:
            n = self.lists.import_file(self._current_list(), f)
            self._refresh_lists()
            self.app.toast(tr('{n} entrée(s) importée(s)', n=n))

    def update_feeds(self):
        self._ensure_lists()
        self.update_btn.state(["disabled"])
        self.update_btn.configure(text=tr("Téléchargement…"))

        def done(res):
            self.update_btn.state(["!disabled"])
            self.update_btn.configure(text=tr("Mettre à jour"))
            if isinstance(res, Exception):
                self.app.toast(tr('Échec : {res}', res=res), "danger")
                return
            errors = [k for k, m in res.items() if m.get("error")]
            self.app.toast(tr("Bases mises à jour") if not errors else tr('Erreur : {v}', v=', '.join(errors)), "warn" if errors else "ok")
            self.on_show()
        run_in_background(self, self.lists.update_feeds, done)
