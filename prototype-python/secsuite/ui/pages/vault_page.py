"""Page Coffre-fort : déverrouillage, favoris, identifiants, cartes, notes, import, verrouillage auto."""

from __future__ import annotations

import tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, ttk

from ... import config
from ...darkweb.identity import card_network
from ...vault import Vault, VaultFormatError, WrongPasswordError
from ...vault import favicons, importers
from ...vault.strength import estimate
from .. import brands, logos
from ...i18n import tr
from .. import theme as T
from ..widgets import Card, Tabs, alert, confirm, label, make_tree, run_in_background
from ..widgets import page_header
from .vault_dialogs import CardDialog, EntryDialog, GeneratorDialog
from .vault_extra import ImportPreviewDialog, MasterPromptDialog, NoteDialog

AUTO_LOCK_MS = 5 * 60 * 1000
CLIPBOARD_CLEAR_MS = 30 * 1000
KIND_LABELS = {"entries": tr("Identifiant"), "cards": tr("Carte bancaire"), "notes": tr("Note")}
LOCKED_TEXT = tr("🔒 Protégé par le mot de passe du coffre-fort")
IMPORT_TYPES = [(tr("Exports de gestionnaires (CSV, JSON)"), "*.csv *.json *.txt"), (tr("Tous les fichiers"), "*.*")]


def _first_line(text: str, n: int = 90) -> str:
    line = (text or "").strip().split("\n")[0]
    return importers.mask_card_numbers(line[:n] + ("…" if len(line) > n else ""))[0]


class VaultPage(tk.Frame):
    def __init__(self, master, app):
        super().__init__(master, bg=T.BG)
        self.app = app
        self._lock_job = None
        self._clip_job = None
        self._fetching = False
        self.logo_cache = favicons.LogoCache(config.logos_dir())
        page_header(self, tr("Coffre-fort"), tr("Identifiants, cartes et notes chiffrés localement "
                                         "(Argon2id + AES-256-GCM).")).pack(fill="x", pady=(0, 18))
        self.container = tk.Frame(self, bg=T.BG)
        self.container.pack(fill="both", expand=True)

    @property
    def vault(self) -> Vault | None:
        return self.app.state.vault

    @property
    def logos_enabled(self) -> bool:
        return bool(self.app.state.prefs.get("vault_logos"))

    def on_show(self, **_):
        self.render()

    def render(self):
        for w in self.container.winfo_children():
            w.destroy()
        if self.vault is None:
            self._render_locked()
        else:
            # Refléter une écriture externe (ex. « Clés de secours » ajoutées depuis la page 2FA) sans perdre
            # la session déverrouillée. Sans effet si le fichier est inchangé.
            try:
                self.vault.reload()
            except Exception:  # noqa: BLE001 — un fichier illisible ne doit pas casser l'affichage
                pass
            self._render_unlocked()

    # --- Écran verrouillé ----------------------------------------------------
    def _render_locked(self):
        exists = config.vault_path().exists()
        outer = tk.Frame(self.container, bg=T.BG)
        outer.place(relx=.5, rely=.38, anchor="center")
        card = Card(outer, padding=32)
        card.pack()
        b = card.body
        tk.Label(b, text=T.icon("lock"), font=T.icon_font(34), fg=T.ACCENT, bg=T.SURFACE).pack()
        label(b, tr("Coffre-fort verrouillé") if exists else tr("Créez votre coffre-fort"), 16, "bold").pack(pady=(12, 4))
        label(b, tr("Saisissez votre mot de passe maître.") if exists else
              tr("Choisissez un mot de passe maître long et unique.\nIl ne pourra pas être récupéré en cas d'oubli."),
              10, fg=T.MUTED, justify="center").pack(pady=(0, 12))
        label(b, tr("Mot de passe maître"), 9, "bold", T.MUTED).pack(anchor="w", pady=(0, 3))
        p1 = ttk.Entry(b, show="•", width=36)
        p1.pack(fill="x")
        p2 = None
        if not exists:
            label(b, tr("Confirmation"), 9, "bold", T.MUTED).pack(anchor="w", pady=(10, 3))
            p2 = ttk.Entry(b, show="•", width=36)
            p2.pack(fill="x")
        err = label(b, "", 9, fg=T.DANGER)
        err.pack(pady=(8, 0))
        btn = ttk.Button(b, text=tr("Déverrouiller") if exists else tr("Créer le coffre-fort"), style="Big.Accent.TButton")
        btn.pack(fill="x", pady=(6, 0))

        def done(res):
            btn.state(["!disabled"])
            btn.configure(text=tr("Déverrouiller") if exists else tr("Créer le coffre-fort"))
            if isinstance(res, (WrongPasswordError, VaultFormatError, ValueError, FileExistsError)):
                err.configure(text=str(res))
                p1.delete(0, "end")
            elif isinstance(res, Exception):
                err.configure(text=tr('Erreur : {res}', res=res))
            else:
                self.app.state.vault = res
                self.app.toast(tr("Coffre-fort déverrouillé"))
                self.render()

        def submit(_e=None):
            pwd = p1.get()
            if not pwd:
                return
            if p2 is not None:
                if pwd != p2.get():
                    err.configure(text=tr("Les mots de passe ne correspondent pas."))
                    return
                if estimate(pwd).score < 2:
                    err.configure(text=tr("Mot de passe maître trop faible (12 caractères variés minimum)."))
                    return
            btn.state(["disabled"])
            btn.configure(text=tr("Dérivation de la clé…"))
            work = (lambda: Vault.open(config.vault_path(), pwd)) if exists else (lambda: Vault.create(config.vault_path(), pwd))
            run_in_background(self, work, done)

        btn.configure(command=submit)
        for e in (p1, p2):
            if e is not None:
                e.bind("<Return>", submit)
        p1.focus_set()

    # --- Écran déverrouillé --------------------------------------------------
    def _render_unlocked(self):
        tabs = Tabs(self.container, on_change=lambda k: self._arm_autolock())
        tabs.pack(fill="both", expand=True)
        self.tabs = tabs
        self._build_favorites(tabs.add("favorites", tr("★ Favoris")))
        self._build_logins(tabs.add("entries", tr("Identifiants")))
        self._build_cards(tabs.add("cards", tr("Cartes bancaires")))
        self._build_notes(tabs.add("notes", tr("Notes")))
        self.refresh()
        tabs.select("favorites" if self.vault.favorites() else "entries", notify=False)
        self._arm_autolock()
        for w in (self.tree, self.search, self.card_tree, self.note_tree, self.note_search, self.fav_tree):
            w.bind("<Any-KeyPress>", lambda e: self._arm_autolock(), add="+")
            w.bind("<Button>", lambda e: self._arm_autolock(), add="+")
        self._fetch_logos()

    def refresh(self):
        self._fill()
        self._fill_cards()
        self._fill_notes()
        self._fill_favorites()
        v = self.vault
        for key, text, n in (("favorites", tr("★ Favoris"), len(v.favorites())), ("entries", tr("Identifiants"), len(v.entries)),
                             ("cards", tr("Cartes bancaires"), len(v.cards)), ("notes", tr("Notes"), len(v.notes))):
            self.tabs.tabs[key][0].configure(text=f"{text} ({n})")

    def _toolbar(self, parent, add_text, add_cmd):
        bar = tk.Frame(parent, bg=T.BG)
        bar.pack(fill="x", pady=(0, 12))
        ttk.Button(bar, text=tr("Verrouiller"), style="Ghost.TButton", command=self.lock).pack(side="right")
        ttk.Button(bar, text=tr("Importer…"), style="Ghost.TButton", command=self.import_file).pack(side="right", padx=8)
        ttk.Button(bar, text=tr("Générateur"), style="Ghost.TButton",
                   command=lambda: GeneratorDialog(self, use_button=False).show_modal()).pack(side="right")
        if add_text:
            ttk.Button(bar, text=add_text, style="Accent.TButton", command=add_cmd).pack(side="right", padx=(0, 8))
        return bar

    def _search_box(self, bar, hint, on_change):
        tk.Label(bar, text=T.icon("scan"), font=T.icon_font(12), bg=T.BG, fg=T.MUTED).pack(side="left", padx=(0, 8))
        e = ttk.Entry(bar, width=30)
        e.pack(side="left")
        e.bind("<KeyRelease>", lambda ev: on_change())
        label(bar, hint, 9, bg=T.BG, fg=T.MUTED).pack(side="left", padx=10)
        return e

    # --- Images et favoris (clic sur l'étoile) ---------------------------------
    def _image(self, kind: str, key: str, item, show_star: bool = True):
        # Le logo ne dépend que de l'élément (nom, URL, numéro), jamais de son état favori.
        if kind == "entries":
            domain = favicons.domain_for(key, item.url)
            data = logos.logo_bytes(key, domain, self.logo_cache if self.logos_enabled else None)
            brand = brands.find(item.url, domain, key)
        elif kind == "cards":
            # Émetteur cité dans le libellé (N26, Coinbase, Revolut…) sinon réseau (Visa, Mastercard…)
            data, brand = None, brands.find(key, card_network(item.number))
        else:
            data, brand = None, brands.match_name(key)
        return logos.row_image(key, data, item.favorite if show_star else None, brand=brand)

    def _insert(self, tree, iid, kind, key, item, values, tags=(), show_star=True):
        img = self._image(kind, key, item, show_star)
        prefix = "" if img else ("★ " if item.favorite else "☆ ")
        tree.insert("", "end", iid=iid, text=f"  {prefix}{key}", values=values, tags=tags,
                    **({"image": img} if img else {}))

    def _bind_star(self, tree, resolve):
        """Clic sur l'étoile (partie gauche de l'image de la ligne) → bascule le favori."""
        def on_click(e):
            row = tree.identify_row(e.y)
            if not row or "image" not in tree.identify_element(e.x, e.y):
                return None
            x0 = e.x
            while x0 > 0 and "image" in tree.identify_element(x0 - 1, e.y):
                x0 -= 1
            if e.x - x0 <= logos.STAR_W + 2:
                kind, key = resolve(row)
                self.toggle_favorite(kind, key)
                return "break"
            return None
        tree.bind("<Button-1>", on_click, add="+")

    def toggle_favorite(self, kind: str, key: str | None):
        if not key:
            return
        on = self.vault.toggle_favorite(kind, key)
        self.vault.save()
        self.refresh()
        self.app.toast(tr("« {key} » ajouté aux favoris", key=key) if on else tr("« {key} » retiré des favoris", key=key))

    # --- « Mot de passe du coffre-fort requis » --------------------------------
    def _guard(self, item, name: str, action):
        """Exécute action() ; si l'élément est protégé, redemande d'abord le mot de passe maître."""
        if getattr(item, "reprompt", False):
            if not MasterPromptDialog(self, self.vault, name).show_modal():
                return
            self._arm_autolock()
        action()

    # --- Onglet favoris -------------------------------------------------------------
    def _build_favorites(self, f):
        bar = self._toolbar(f, None, None)
        label(bar, tr("Vos éléments favoris, toutes catégories confondues. Cliquez sur l'étoile d'une ligne "
                   "pour l'ajouter ou la retirer."), 9, bg=T.BG, fg=T.MUTED).pack(side="left")
        card = Card(f, padding=0)
        card.pack(fill="both", expand=True)
        self.fav_tree = make_tree(card.body, [("kind", tr("TYPE"), 150, False), ("detail", tr("DÉTAIL"), 420, True)],
                                  tree_title=tr("NOM"), selectmode="browse")
        self.fav_tree.bind("<Double-1>", lambda e: self._fav_action("open"))
        self._bind_star(self.fav_tree, lambda iid: tuple(iid.split("|", 1)))
        actions = tk.Frame(f, bg=T.BG)
        actions.pack(fill="x", pady=(12, 0))
        ttk.Button(actions, text=tr("Copier le secret"), style="Ghost.TButton",
                   command=lambda: self._fav_action("copy")).pack(side="left")
        ttk.Button(actions, text=tr("Ouvrir"), style="Ghost.TButton",
                   command=lambda: self._fav_action("open")).pack(side="left", padx=8)
        ttk.Button(actions, text=tr("Retirer des favoris"), style="Ghost.TButton",
                   command=lambda: self._fav_action("unfav")).pack(side="left")
        self.fav_empty = label(f, "", 9, fg=T.MUTED, bg=T.BG)
        self.fav_empty.pack(anchor="w", pady=(10, 0))

    def _fill_favorites(self):
        t = self.fav_tree
        t.delete(*t.get_children())
        for kind, key, item in self.vault.favorites():
            if item.reprompt:
                detail = LOCKED_TEXT
            elif kind == "entries":
                detail = item.user
            elif kind == "cards":
                detail = f"{card_network(item.number)} {item.masked}"
            else:
                detail = _first_line(item.content)
            self._insert(t, f"{kind}|{key}", kind, key, item, (KIND_LABELS[kind], detail))
        self.fav_empty.configure(text="" if t.get_children() else
                                 tr("Aucun favori. Cliquez sur l'étoile ☆ d'un identifiant, d'une carte ou d'une note."))

    def _fav_action(self, what: str):
        sel = self.fav_tree.selection()
        if not sel:
            return
        kind, key = sel[0].split("|", 1)
        if what == "unfav":
            self.toggle_favorite(kind, key)
        elif what == "copy":
            {"entries": lambda: self.copy("password", key), "cards": lambda: self.copy_card("number", key),
             "notes": lambda: self.copy_note(key)}[kind]()
        else:
            {"entries": self.edit, "cards": self.edit_card, "notes": self.edit_note}[kind](key)

    # --- Onglet identifiants ----------------------------------------------------
    def _build_logins(self, f):
        bar = self._toolbar(f, tr("+  Ajouter"), self.add)
        self.search = self._search_box(bar, tr("Site, identifiant, adresse ou note"), self._fill)
        card = Card(f, padding=0)
        card.pack(fill="both", expand=True)
        self.tree = make_tree(card.body, [("user", tr("IDENTIFIANT"), 250, True), ("strength", tr("ROBUSTESSE"), 150, False),
                                          ("note", tr("NOTE"), 230, True)], tree_title=tr("SITE WEB"), selectmode="browse")
        self.tree.column("#0", width=300)
        self.tree.bind("<Double-1>", lambda e: self.edit())
        self._bind_star(self.tree, lambda iid: ("entries", iid))

        actions = tk.Frame(f, bg=T.BG)
        actions.pack(fill="x", pady=(12, 0))
        ttk.Button(actions, text=tr("Copier l'identifiant"), style="Ghost.TButton", command=lambda: self.copy("user")).pack(side="left")
        ttk.Button(actions, text=tr("Copier le mot de passe"), style="Ghost.TButton", command=lambda: self.copy("password")).pack(side="left", padx=8)
        ttk.Button(actions, text=tr("Modifier"), style="Ghost.TButton", command=self.edit).pack(side="left")
        ttk.Button(actions, text=tr("★ Favori"), style="Ghost.TButton",
                   command=lambda: self.toggle_favorite("entries", self._sel(self.tree))).pack(side="left", padx=8)
        ttk.Button(actions, text=tr("Supprimer"), style="Danger.TButton", command=self.delete).pack(side="right")
        self.info = label(actions, "", 9, fg=T.MUTED, bg=T.BG)
        self.info.pack(side="left", padx=16)

        opts = tk.Frame(f, bg=T.BG)
        opts.pack(fill="x", pady=(10, 0))
        self.logos_var = tk.BooleanVar(value=self.logos_enabled)
        ttk.Checkbutton(opts, text=tr("Afficher les logos des sites"), variable=self.logos_var, style="Bg.TCheckbutton",
                        command=self._toggle_logos).pack(side="left")
        self.logo_status = label(opts, "", 9, fg=T.MUTED, bg=T.BG)
        self.logo_status.pack(side="left", padx=12)
        ttk.Button(opts, text=tr("Vider le cache des logos"), style="Ghost.TButton", command=self._clear_logos).pack(side="right")

    def _fill(self):
        q = self.search.get().strip().lower()
        self.tree.delete(*self.tree.get_children())
        for site, e in sorted(self.vault.entries.items(), key=lambda kv: kv[0].lower()):
            searchable = [site, e.user, e.url] + ([] if e.reprompt else [e.note])
            if q and not any(q in s.lower() for s in searchable):
                continue
            s = estimate(e.password)
            gauge = "▰" * (s.score + 1) + "▱" * (4 - s.score)
            note = LOCKED_TEXT if e.reprompt else _first_line(e.note)
            self._insert(self.tree, site, "entries", site, e, (e.user, f"{gauge}  {s.label}", note),
                         tags=("danger",) if s.score <= 1 else ())
        protected = sum(e.reprompt for e in self.vault.entries.values())
        self.info.configure(text=tr('{n} identifiant(s)', n=len(self.vault.entries))
                                 + (tr('  ·  {protected} protégé(s)', protected=protected) if protected else "")
                                 + tr("  ·  verrouillage auto après 5 min"))

    # --- Logos ----------------------------------------------------------------------
    def _toggle_logos(self, intro: str = ""):
        if self.logos_var.get() and not self.app.state.prefs.get("vault_logos_ack"):
            ok = confirm(self, tr("Afficher les logos des sites"),
                         intro + tr("Pour obtenir un logo, l'application contacte directement chaque site enregistré "
                         "(ex. amazon.fr) et télécharge son icône publique. Aucun service tiers n'est utilisé et "
                         "seul le nom de domaine est demandé : aucun identifiant ni mot de passe ne quitte le coffre.\n\n"
                         "Le site voit votre adresse IP, comme lors d'une visite normale. Les logos sont gardés "
                         "en cache sur ce PC."))
            if not ok:
                self.logos_var.set(False)
                return
            self.app.state.set_pref("vault_logos_ack", True)
        self.app.state.set_pref("vault_logos", self.logos_var.get())
        logos.clear_cache()
        self._fill()
        self._fill_favorites()
        self._fetch_logos()

    def _offer_logos(self, site: str, url: str):
        """Site sans logo intégré et téléchargement désactivé : proposer UNE fois la recherche automatique."""
        prefs = self.app.state.prefs
        # Déjà activé, déjà proposé, ou accepté puis désactivé volontairement : ne rien redemander
        if self.logos_enabled or prefs.get("vault_logos_offered") or prefs.get("vault_logos_ack"):
            return
        domain = favicons.domain_for(site, url)
        if not domain or brands.match_domain(domain):
            return
        self.app.state.set_pref("vault_logos_offered", True)
        self.logos_var.set(True)
        self._toggle_logos(tr('Aucun logo intégré pour {domain}. Voulez-vous activer la recherche automatique des logos ? (Réglable à tout moment via « Afficher les logos des sites ».)\n\n', domain=domain))

    def _fetch_logos(self):
        if not self.logos_enabled or self._fetching or self.vault is None:
            self.logo_status.configure(text="" if self.logos_enabled else tr("Monogrammes uniquement (aucune connexion)"))
            return
        domains = {favicons.domain_for(s, e.url) for s, e in self.vault.entries.items()}
        domains.discard(None)
        if not any(self.logo_cache.needs_fetch(d) for d in domains):
            self.logo_status.configure(text="")
            return
        if not favicons.PILLOW_OK:
            self.logo_status.configure(text=tr("Installez Pillow pour afficher les logos (pip install pillow)"))
            return
        self._fetching = True
        self.logo_status.configure(text=tr("Récupération des logos…"))

        def done(res):
            self._fetching = False
            if isinstance(res, Exception):
                self.logo_status.configure(text=tr('Logos : {res}', res=res))
            else:
                missing = sorted(d for d in domains if not self.logo_cache.get(d))
                self.logo_status.configure(text="" if not missing else
                                           tr('Logo indisponible pour {v}', v=', '.join(missing[:3]))
                                           + ("…" if len(missing) > 3 else "")
                                           + tr(" (site protégé ou sans icône) : pastille ou initiales affichées"))
            if isinstance(res, int) and res and self.vault is not None:
                logos.clear_cache()
                self._fill()
                self._fill_favorites()
        run_in_background(self, lambda: self.logo_cache.fetch_missing(domains), done)

    def _clear_logos(self):
        n = self.logo_cache.clear()
        logos.clear_cache()
        self._fill()
        self._fill_favorites()
        self.app.toast(tr('Cache des logos vidé ({n} fichier(s))', n=n), "info")

    # --- Onglet cartes bancaires -------------------------------------------------
    def _build_cards(self, f):
        bar = self._toolbar(f, tr("+  Ajouter une carte"), self.add_card)
        label(bar, tr("Numéro, CVV, expiration et titulaire chiffrés. Double-clic pour modifier."),
              9, bg=T.BG, fg=T.MUTED).pack(side="left")
        card = Card(f, padding=0)
        card.pack(fill="both", expand=True)
        self.card_tree = make_tree(card.body, [("holder", tr("TITULAIRE"), 200, True), ("number", tr("NUMÉRO"), 170, False),
                                               ("expiry", tr("EXPIRATION"), 120, False), ("network", tr("RÉSEAU"), 130, False),
                                               ("note", tr("NOTE"), 180, True)], tree_title=tr("CARTE"), selectmode="browse")
        self.card_tree.column("#0", width=260)
        self.card_tree.bind("<Double-1>", lambda e: self.edit_card())
        self._bind_star(self.card_tree, lambda iid: ("cards", iid))
        actions = tk.Frame(f, bg=T.BG)
        actions.pack(fill="x", pady=(12, 0))
        for text, field in ((tr("Copier le numéro"), "number"), (tr("Copier le CVV"), "cvv"),
                            (tr("Copier l'expiration"), "expiry"), (tr("Copier le titulaire"), "holder")):
            ttk.Button(actions, text=text, style="Ghost.TButton",
                       command=lambda fl=field: self.copy_card(fl)).pack(side="left", padx=(0, 8))
        ttk.Button(actions, text=tr("Modifier"), style="Ghost.TButton", command=self.edit_card).pack(side="left")
        ttk.Button(actions, text=tr("★ Favori"), style="Ghost.TButton",
                   command=lambda: self.toggle_favorite("cards", self._sel(self.card_tree))).pack(side="left", padx=8)
        ttk.Button(actions, text=tr("Supprimer"), style="Danger.TButton", command=self.delete_card).pack(side="right")
        self.show_numbers = tk.BooleanVar(value=False)
        ttk.Checkbutton(f, text=tr("Afficher les numéros complets (hors cartes protégées)"), variable=self.show_numbers,
                        style="Bg.TCheckbutton", command=self._fill_cards).pack(anchor="w", pady=(10, 0))

    def _fill_cards(self):
        t = self.card_tree
        t.delete(*t.get_children())
        for lbl, c in sorted(self.vault.cards.items(), key=lambda kv: kv[0].lower()):
            expired = c.is_expired()
            number = c.grouped if self.show_numbers.get() and not c.reprompt else c.masked
            expiry = (c.expiry or tr("à compléter")) + (tr("  (expirée)") if expired else "")
            self._insert(t, lbl, "cards", lbl, c,
                         (c.holder or "—", ("🔒 " if c.reprompt else "") + number, expiry, card_network(c.number),
                          LOCKED_TEXT if c.reprompt else _first_line(c.note)),
                         tags=("danger",) if expired else ())

    def add_card(self):
        res = CardDialog(self, tr("Nouvelle carte bancaire")).show_modal()
        if res:
            lbl = res[0]
            if lbl in self.vault.cards and not confirm(self, tr("Remplacer ?"), tr('« {lbl} » existe déjà. La remplacer ?', lbl=lbl)):
                return
            self.vault.set_card(*res[:6], favorite=res[6], reprompt=res[7])
            self._save(tr('Carte « {lbl} » ajoutée', lbl=lbl))

    def edit_card(self, lbl: str | None = None):
        lbl = lbl or self._sel(self.card_tree)
        if not lbl:
            return
        c = self.vault.cards[lbl]

        def run():
            res = CardDialog(self, tr("Modifier la carte"), lbl, c.holder, c.number, c.expiry, c.cvv, c.note,
                             c.favorite, c.reprompt, focus_holder=True).show_modal()
            if res and self._apply_rename("cards", lbl, res[0]):
                self.vault.set_card(*res[:6], favorite=res[6], reprompt=res[7])
                self._save(tr('Carte « {v} » mise à jour', v=res[0]))
        self._guard(c, lbl, run)

    def delete_card(self):
        lbl = self._sel(self.card_tree)
        if lbl and confirm(self, tr("Supprimer la carte"), tr('Supprimer définitivement « {lbl} » du coffre ?', lbl=lbl), danger=True):
            self.vault.delete_card(lbl)
            self._save(tr('Carte « {lbl} » supprimée', lbl=lbl))

    def copy_card(self, field: str, lbl: str | None = None):
        lbl = lbl or self._sel(self.card_tree)
        if not lbl:
            return
        c = self.vault.cards[lbl]
        names = {"number": tr("Numéro"), "cvv": tr("CVV"), "expiry": tr("Date d'expiration"), "holder": tr("Titulaire")}
        value = getattr(c, field)
        if not value:
            self.app.toast(tr('{v} non renseigné', v=names[field]), "warn")
            return
        if field == "holder":  # le titulaire est déjà affiché en clair
            self._to_clipboard(value, names[field])
        else:
            self._guard(c, lbl, lambda: self._to_clipboard(value, names[field]))

    # --- Onglet notes ---------------------------------------------------------------
    def _build_notes(self, f):
        bar = self._toolbar(f, tr("+  Nouvelle note"), self.add_note)
        self.note_search = self._search_box(bar, tr("Titre ou contenu (hors notes protégées)"), self._fill_notes)
        card = Card(f, padding=0)
        card.pack(fill="both", expand=True)
        self.note_tree = make_tree(card.body, [("preview", tr("APERÇU"), 460, True), ("updated", tr("MODIFIÉE"), 150, False)],
                                   tree_title=tr("NOTE"), selectmode="browse")
        self.note_tree.column("#0", width=300)
        self.note_tree.bind("<Double-1>", lambda e: self.edit_note())
        self._bind_star(self.note_tree, lambda iid: ("notes", iid))
        actions = tk.Frame(f, bg=T.BG)
        actions.pack(fill="x", pady=(12, 0))
        ttk.Button(actions, text=tr("Ouvrir / modifier"), style="Ghost.TButton", command=self.edit_note).pack(side="left")
        ttk.Button(actions, text=tr("Copier le contenu"), style="Ghost.TButton", command=self.copy_note).pack(side="left", padx=8)
        ttk.Button(actions, text=tr("★ Favori"), style="Ghost.TButton",
                   command=lambda: self.toggle_favorite("notes", self._sel(self.note_tree))).pack(side="left")
        ttk.Button(actions, text=tr("Supprimer"), style="Danger.TButton", command=self.delete_note).pack(side="right")
        label(f, tr("Codes Wi-Fi, codes de secours 2FA, numéros de contrat… Chaque note peut exiger le mot de passe "
                 "du coffre-fort pour être ouverte."), 9, fg=T.MUTED, bg=T.BG).pack(anchor="w", pady=(10, 0))

    def _fill_notes(self):
        q = self.note_search.get().strip().lower()
        t = self.note_tree
        t.delete(*t.get_children())
        for title, n in sorted(self.vault.notes.items(), key=lambda kv: kv[0].lower()):
            if q and q not in title.lower() and (n.reprompt or q not in n.content.lower()):
                continue
            try:
                updated = datetime.fromisoformat(n.updated).strftime("%d/%m/%Y %H:%M") if n.updated else "—"
            except ValueError:
                updated = "—"
            self._insert(t, title, "notes", title, n, (LOCKED_TEXT if n.reprompt else _first_line(n.content), updated))

    def add_note(self):
        res = NoteDialog(self, tr("Nouvelle note")).show_modal()
        if res:
            title, content, fav, rep = res
            if title in self.vault.notes and not confirm(self, tr("Remplacer ?"), tr('« {title} » existe déjà. La remplacer ?', title=title)):
                return
            self.vault.set_note(title, content, favorite=fav, reprompt=rep)
            self._save(tr('Note « {title} » enregistrée', title=title))

    def edit_note(self, title: str | None = None):
        title = title or self._sel(self.note_tree)
        if not title:
            return
        n = self.vault.notes[title]

        def run():
            res = NoteDialog(self, tr("Note"), title, n.content, n.favorite, n.reprompt).show_modal()
            if res and self._apply_rename("notes", title, res[0]):
                self.vault.set_note(res[0], res[1], favorite=res[2], reprompt=res[3])
                self._save(tr('Note « {v} » enregistrée', v=res[0]))
        self._guard(n, title, run)

    def copy_note(self, title: str | None = None):
        title = title or self._sel(self.note_tree)
        if title:
            n = self.vault.notes[title]
            self._guard(n, title, lambda: self._to_clipboard(n.content, tr("Note")))

    def delete_note(self):
        title = self._sel(self.note_tree)
        if title and confirm(self, tr("Supprimer la note"), tr('Supprimer définitivement « {title} » ?', title=title), danger=True):
            self.vault.delete_note(title)
            self._save(tr('Note « {title} » supprimée', title=title))

    # --- Actions identifiants ---------------------------------------------------
    @staticmethod
    def _sel(tree) -> str | None:
        sel = tree.selection()
        return sel[0] if sel else None

    def _apply_rename(self, kind: str, old: str, new: str) -> bool:
        if new == old:
            return True
        try:
            self.vault.rename(kind, old, new)
            return True
        except ValueError as exc:
            alert(self, tr("Renommage impossible"), str(exc), "warn")
            return False

    def add(self):
        res = EntryDialog(self, tr("Nouvel identifiant")).show_modal()
        if res:
            site, user, pwd, note, url, fav, rep = res
            if site in self.vault.entries and not confirm(self, tr("Remplacer ?"), tr('« {site} » existe déjà. Le remplacer ?', site=site)):
                return
            self.vault.set(site, user, pwd, note, url=url, favorite=fav, reprompt=rep)
            self._save(tr('« {site} » ajouté', site=site))
            self._offer_logos(site, url)
            self._fetch_logos()

    def edit(self, site: str | None = None):
        site = site or self._sel(self.tree)
        if not site:
            return
        e = self.vault.entries[site]

        def run():
            res = EntryDialog(self, tr("Modifier l'identifiant"), site, e.user, e.password, e.note, e.url,
                              e.favorite, e.reprompt, focus_user=True).show_modal()
            if res and self._apply_rename("entries", site, res[0]):
                new, user, pwd, note, url, fav, rep = res
                self.vault.set(new, user, pwd, note, url=url, favorite=fav, reprompt=rep)
                self._save(tr('« {new} » mis à jour', new=new))
                self._offer_logos(new, url)
                self._fetch_logos()
        self._guard(e, site, run)

    def delete(self):
        site = self._sel(self.tree)
        if site and confirm(self, tr("Supprimer l'identifiant"), tr('Supprimer définitivement « {site} » ?', site=site), danger=True):
            self.vault.delete(site)
            self._save(tr('« {site} » supprimé', site=site))

    def copy(self, field: str, site: str | None = None):
        site = site or self._sel(self.tree)
        if not site:
            return
        e = self.vault.entries[site]
        value = getattr(e, field)
        if field == "password":
            self._guard(e, site, lambda: self._to_clipboard(value, tr("Mot de passe")))
        else:  # l'identifiant est déjà affiché en clair dans la liste
            self._to_clipboard(value, tr("Identifiant"))

    # --- Import ------------------------------------------------------------------------
    def import_file(self):
        path = filedialog.askopenfilename(parent=self, title=tr("Importer un export de gestionnaire de mots de passe"),
                                          filetypes=IMPORT_TYPES)
        if not path:
            return
        self.app.toast(tr("Analyse du fichier…"), "info")

        def done(res):
            if isinstance(res, importers.ImportFormatError):
                alert(self, tr("Fichier non reconnu"), str(res), "warn")
                return
            if isinstance(res, Exception):
                alert(self, tr("Import impossible"), tr('Lecture du fichier impossible : {res}', res=res), "danger")
                return
            choice = ImportPreviewDialog(self, res, Path(path).name).show_modal()
            if not choice or self.vault is None:
                return
            rep = importers.merge_into(self.vault, res)
            self.vault.save()
            msg = (tr('{logins} identifiant(s), {cards} carte(s) et {notes} note(s) importés', logins=rep.logins, cards=rep.cards, notes=rep.notes)
                   + (tr(' · {duplicates} doublon(s) ignoré(s)', duplicates=rep.duplicates) if rep.duplicates else ""))
            if choice["delete_file"]:
                try:
                    Path(path).unlink()
                    msg += tr(" · fichier d'export supprimé")
                except OSError as exc:
                    alert(self, tr("Suppression impossible"), tr("Le fichier d'export n'a pas pu être supprimé : {exc}\nSupprimez-le manuellement.", exc=exc), "warn")
            self.refresh()
            self.app.toast(msg)
            self._fetch_logos()
        run_in_background(self, lambda: importers.load_file(path), done)

    # --- Presse-papiers, enregistrement, verrouillage ------------------------------------
    def _to_clipboard(self, value: str, what: str):
        self.clipboard_clear()
        self.clipboard_append(value)
        if self._clip_job:
            self.after_cancel(self._clip_job)
        self._clip_job = self.after(CLIPBOARD_CLEAR_MS, self._clear_clipboard, value)
        self.app.toast(tr('{what} copié (effacé du presse-papiers dans 30 s)', what=what))

    def _clear_clipboard(self, value):
        try:
            if self.clipboard_get() == value:
                self.clipboard_clear()
        except tk.TclError:
            pass

    def _save(self, msg):
        self.vault.save()
        self.refresh()
        self.app.toast(msg)

    def _arm_autolock(self):
        if self._lock_job:
            self.after_cancel(self._lock_job)
        self._lock_job = self.after(AUTO_LOCK_MS, self.lock)

    def lock(self):
        if self._lock_job:
            self.after_cancel(self._lock_job)
            self._lock_job = None
        if self.app.state.vault is not None:
            self.app.state.vault = None
            self.app.toast(tr("Coffre-fort verrouillé"), "info")
        self.render()
