"""Boîtes de dialogue du coffre-fort : identifiant, générateur de mots de passe et carte bancaire."""

from __future__ import annotations

import math
import tkinter as tk
from tkinter import ttk

from ...darkweb.identity import card_network, format_expiry_input, luhn_valid
from ...vault import generate_password
from ...vault.store import CHARSETS, charset_size, normalize_card
from ...vault.strength import ATTACK_SCENARIOS, crack_seconds, estimate, format_duration, random_entropy
from ...i18n import tr
from .. import theme as T
from ..widgets import Dialog, label

STRENGTH_COLORS = [T.DANGER, T.DANGER, T.WARN, T.OK, T.OK]
CHARSET_LABELS = [("lower", tr("Minuscules (a-z)")), ("upper", tr("Majuscules (A-Z)")),
                  ("digits", tr("Chiffres (0-9)")), ("symbols", tr("Symboles (!@#$…)"))]
REPROMPT_TEXT = tr("Mot de passe du coffre-fort requis")
REPROMPT_HELP = tr("Le mot de passe maître sera redemandé pour afficher, copier ou modifier cet élément.")


def options_row(dialog: Dialog, favorite: bool, reprompt: bool) -> tuple[tk.BooleanVar, tk.BooleanVar]:
    """Cases « Favori » et « Mot de passe du coffre-fort requis » communes à tous les éléments."""
    fav, rep = tk.BooleanVar(value=favorite), tk.BooleanVar(value=reprompt)
    box = tk.Frame(dialog.body, bg=T.SURFACE)
    box.pack(fill="x", pady=(12, 0))
    ttk.Checkbutton(box, text=tr("★  Favori (affiché dans l'onglet Favoris)"), variable=fav).pack(anchor="w")
    ttk.Checkbutton(box, text=REPROMPT_TEXT, variable=rep).pack(anchor="w", pady=(4, 0))
    label(box, REPROMPT_HELP, 8, fg=T.MUTED).pack(anchor="w", padx=(22, 0))
    return fav, rep


class EntryDialog(Dialog):
    def __init__(self, master, title, site="", user="", password="", note="", url="", favorite=False,
                 reprompt=False, focus_user=False):
        super().__init__(master, title, width=480)
        self.site = self.field(tr("Nom (site ou application)"), site)
        self.url = self.field(tr("Adresse du site (optionnel, sert aussi au logo)"), url)
        self.user = self.field(tr("Identifiant / e-mail"), user)
        label(self.body, tr("Mot de passe"), 9, "bold", T.MUTED).pack(anchor="w", pady=(6, 3))
        row = tk.Frame(self.body, bg=T.SURFACE)
        row.pack(fill="x")
        self.pwd = ttk.Entry(row, show="•")
        self.pwd.insert(0, password)
        self.pwd.pack(side="left", fill="x", expand=True)
        ttk.Button(row, text=T.icon("view") or tr("Voir"), style="Ghost.TButton", width=3, command=self._toggle).pack(side="left", padx=(6, 0))
        ttk.Button(row, text=tr("Générer"), style="Ghost.TButton", command=self._generate).pack(side="left", padx=(6, 0))
        self.meter = tk.Canvas(self.body, height=4, bg=T.SURFACE_2, highlightthickness=0)
        self.meter.pack(fill="x", pady=(8, 2))
        self.meter_label = label(self.body, "", 9, fg=T.MUTED)
        self.meter_label.pack(anchor="w")
        self.note = self.field(tr("Note (optionnel)"), note)
        self.favorite, self.reprompt = options_row(self, favorite, reprompt)
        self.error = label(self.body, "", 9, fg=T.DANGER)
        self.error.pack(anchor="w", pady=(6, 0))

        ttk.Button(self.buttons, text=tr("Enregistrer"), style="Accent.TButton", command=self._ok).pack(side="right")
        ttk.Button(self.buttons, text=tr("Annuler"), style="Ghost.TButton", command=self.destroy).pack(side="right", padx=8)
        self.pwd.bind("<KeyRelease>", lambda e: self._update_meter())
        self.bind("<Return>", lambda e: self._ok())
        self.after(50, self._update_meter)
        (self.user if focus_user else self.site).focus_set()

    def _toggle(self):
        self.pwd.configure(show="" if self.pwd.cget("show") else "•")

    def _generate(self):
        pwd = GeneratorDialog(self).show_modal()
        if pwd:
            self.pwd.delete(0, "end")
            self.pwd.insert(0, pwd)
            self.pwd.configure(show="")
            self._update_meter()

    def _update_meter(self):
        s = estimate(self.pwd.get())
        self.meter.update_idletasks()
        w = self.meter.winfo_width()
        self.meter.delete("all")
        if self.pwd.get():
            self.meter.create_rectangle(0, 0, w * (s.score + 1) / 5, 4, fill=STRENGTH_COLORS[s.score], width=0)
            gpu = format_duration(crack_seconds(s.entropy_bits, ATTACK_SCENARIOS[2][1]))
            self.meter_label.configure(text=tr('Robustesse : {label}  ·  ~{entropy_bits:.0f} bits  ·  cassé en ≈ {gpu} par une carte graphique', label=s.label, entropy_bits=s.entropy_bits, gpu=gpu),
                                       fg=STRENGTH_COLORS[s.score])
        else:
            self.meter_label.configure(text="")

    def _ok(self):
        site, user, pwd = self.site.get().strip(), self.user.get().strip(), self.pwd.get()
        if not site or not user or not pwd:
            self.error.configure(text=tr("Le nom, l'identifiant et le mot de passe sont obligatoires."))
            return
        self.result = (site, user, pwd, self.note.get().strip(), self.url.get().strip(),
                       self.favorite.get(), self.reprompt.get())
        self.destroy()


def _score(bits: float) -> int:
    return 0 if bits < 28 else 1 if bits < 40 else 2 if bits < 60 else 3 if bits < 80 else 4


class GeneratorDialog(Dialog):
    """Générateur : choix des jeux de caractères et de la longueur, estimation du temps de cassage."""

    # Derniers réglages, conservés pendant la session
    last = {"lower": True, "upper": True, "digits": True, "symbols": True, "length": 20}

    def __init__(self, master, use_button: bool = True):
        super().__init__(master, tr("Générateur de mots de passe"), width=560)
        self.vars = {k: tk.BooleanVar(value=self.last[k]) for k, _ in CHARSET_LABELS}
        self.length = tk.IntVar(value=self.last["length"])

        # Aperçu
        box = tk.Frame(self.body, bg=T.SURFACE_2)
        box.pack(fill="x")
        self.preview = tk.Entry(box, font=("Consolas", 14), bg=T.SURFACE_2, fg=T.TEXT, relief="flat",
                                readonlybackground=T.SURFACE_2, insertbackground=T.TEXT, bd=0)
        self.preview.pack(side="left", fill="x", expand=True, padx=14, pady=12)
        ttk.Button(box, text=T.icon("refresh") or "↻", style="Ghost.TButton", width=3, command=self.regenerate).pack(side="left")
        ttk.Button(box, text=T.icon("copy") or tr("Copier"), style="Ghost.TButton", width=3, command=self.copy).pack(side="left", padx=(4, 8))
        self.meter = tk.Canvas(self.body, height=5, bg=T.SURFACE_2, highlightthickness=0)
        self.meter.pack(fill="x", pady=(10, 4))
        self.summary = label(self.body, "", 10, "bold")
        self.summary.pack(anchor="w")

        # Longueur
        row = tk.Frame(self.body, bg=T.SURFACE)
        row.pack(fill="x", pady=(14, 4))
        label(row, tr("Longueur"), 9, "bold", T.MUTED).pack(side="left")
        self.len_label = label(row, "", 10, "bold")
        self.len_label.pack(side="right")
        self.scale = ttk.Scale(self.body, from_=4, to=64, orient="horizontal")
        self.scale.set(self.length.get())
        self.scale.pack(fill="x")
        presets = tk.Frame(self.body, bg=T.SURFACE)
        presets.pack(fill="x", pady=(6, 0))
        for n in (8, 12, 16, 20, 32, 64):
            ttk.Button(presets, text=str(n), style="Ghost.TButton", width=4,
                       command=lambda n=n: (self.scale.set(n), self._set_length(n))).pack(side="left", padx=(0, 4))

        # Jeux de caractères
        label(self.body, tr("Caractères"), 9, "bold", T.MUTED).pack(anchor="w", pady=(14, 4))
        grid = tk.Frame(self.body, bg=T.SURFACE)
        grid.pack(fill="x")
        for i, (key, text) in enumerate(CHARSET_LABELS):
            ttk.Checkbutton(grid, text=text, variable=self.vars[key], command=self.regenerate).grid(
                row=i // 2, column=i % 2, sticky="w", padx=(0, 30), pady=2)

        # Temps de cassage
        label(self.body, tr("Temps moyen pour le casser par force brute"), 9, "bold", T.MUTED).pack(anchor="w", pady=(16, 4))
        table = tk.Frame(self.body, bg=T.SURFACE)
        table.pack(fill="x")
        self.crack_labels = []
        for i, (name, rate) in enumerate(ATTACK_SCENARIOS):
            label(table, name, 9, fg=T.MUTED, anchor="w").grid(row=i, column=0, sticky="w", pady=1)
            exponent = str(round(math.log10(rate))).translate(str.maketrans("0123456789", "⁰¹²³⁴⁵⁶⁷⁸⁹"))
            label(table, tr('10{exponent} essais/s', exponent=exponent), 8, fg=T.MUTED).grid(
                row=i, column=1, sticky="w", padx=14)
            v = label(table, "", 9, "bold", anchor="e")
            v.grid(row=i, column=2, sticky="e")
            self.crack_labels.append(v)
        table.columnconfigure(2, weight=1)
        self.error = label(self.body, "", 9, fg=T.DANGER)
        self.error.pack(anchor="w", pady=(8, 0))

        if use_button:
            ttk.Button(self.buttons, text=tr("Utiliser ce mot de passe"), style="Accent.TButton", command=self._use).pack(side="right")
        ttk.Button(self.buttons, text=tr("Fermer"), style="Ghost.TButton", command=self.destroy).pack(side="right", padx=8)
        # Action de la glissière branchée une fois tous les widgets créés
        self.scale.configure(command=lambda v: self._set_length(int(float(v))))
        self.regenerate()

    def _charset_opts(self) -> dict:
        return {k: v.get() for k, v in self.vars.items()}

    def _set_length(self, n: int):
        if n != self.length.get() or not self.preview.get():
            self.length.set(n)
            self.regenerate()

    def regenerate(self):
        opts, n = self._charset_opts(), self.length.get()
        self.len_label.configure(text=tr('{n} caractères', n=n))
        GeneratorDialog.last.update(opts, length=n)
        try:
            pwd = generate_password(n, opts["symbols"], lower=opts["lower"], upper=opts["upper"], digits=opts["digits"])
            self.error.configure(text="")
        except ValueError as exc:
            pwd = ""
            self.error.configure(text=str(exc))
        self.preview.configure(state="normal")
        self.preview.delete(0, "end")
        self.preview.insert(0, pwd)
        self.preview.configure(state="readonly")
        self._update_strength(n, charset_size(**opts) if pwd else 0)

    def _update_strength(self, n: int, pool: int):
        bits = random_entropy(n, pool)
        score = _score(bits)
        color = STRENGTH_COLORS[score]
        self.meter.update_idletasks()
        w = self.meter.winfo_width()
        self.meter.delete("all")
        if bits:
            self.meter.create_rectangle(0, 0, w * min(bits, 128) / 128, 5, fill=color, width=0)
        levels = (tr("Très faible"), tr("Faible"), tr("Moyen"), tr("Bon"), tr("Excellent"))
        self.summary.configure(text=tr("{v}  ·  {bits:.0f} bits d'entropie  ·  alphabet de {pool} caractères", v=levels[score], bits=bits, pool=pool)
                               if bits else "", fg=color)
        for (name, rate), lbl in zip(ATTACK_SCENARIOS, self.crack_labels):
            secs = crack_seconds(bits, rate)
            lbl.configure(text=format_duration(secs) if bits else "—",
                          fg=T.DANGER if secs < 86400 * 30 else T.WARN if secs < 86400 * 365 * 100 else T.OK)

    def copy(self):
        pwd = self.preview.get()
        if pwd:
            self.clipboard_clear()
            self.clipboard_append(pwd)
            self.after(30_000, lambda: self.clipboard_clear() if self.winfo_exists() else None)

    def _use(self):
        if self.preview.get():
            self.result = self.preview.get()
            self.destroy()


class CardDialog(Dialog):
    """Saisie / modification d'une carte bancaire, avec validation immédiate."""

    def __init__(self, master, title, label_="", holder="", number="", expiry="", cvv="", note="",
                 favorite=False, reprompt=False, focus_holder=False):
        super().__init__(master, title, width=480)
        self.label_ = self.field(tr("Nom de la carte (ex. « Visa perso »)"), label_)
        self.holder = self.field(tr("Titulaire (nom et prénom)"), holder)
        self.number = self.field(tr("Numéro de carte"), " ".join(number[i:i + 4] for i in range(0, len(number), 4)))
        self.network = label(self.body, "", 9, fg=T.MUTED)
        self.network.pack(anchor="w", pady=(3, 0))
        row = tk.Frame(self.body, bg=T.SURFACE)
        row.pack(fill="x")
        left, right = tk.Frame(row, bg=T.SURFACE), tk.Frame(row, bg=T.SURFACE)
        left.pack(side="left", fill="x", expand=True, padx=(0, 8))
        right.pack(side="left", fill="x", expand=True)
        label(left, tr("Expiration (MM/AA)"), 9, "bold", T.MUTED).pack(anchor="w", pady=(6, 3))
        self.expiry = ttk.Entry(left)
        self.expiry.insert(0, expiry)
        self.expiry.pack(fill="x")
        label(right, tr("CVV"), 9, "bold", T.MUTED).pack(anchor="w", pady=(6, 3))
        self.cvv = ttk.Entry(right, show="•")
        self.cvv.insert(0, cvv)
        self.cvv.pack(fill="x")
        self.note = self.field(tr("Note (optionnel)"), note)
        self.favorite, self.reprompt = options_row(self, favorite, reprompt)
        self.error = label(self.body, "", 9, fg=T.DANGER, wraplength=420, justify="left")
        self.error.pack(anchor="w", pady=(8, 0))
        label(self.body, tr("Les données de la carte sont chiffrées dans le coffre (AES-256-GCM) et ne sont jamais "
                         "transmises. Ne communiquez jamais votre CVV par téléphone, e-mail ou SMS."),
              8, fg=T.MUTED, wraplength=420, justify="left").pack(anchor="w", pady=(4, 0))
        ttk.Button(self.buttons, text=tr("Enregistrer"), style="Accent.TButton", command=self._ok).pack(side="right")
        ttk.Button(self.buttons, text=tr("Annuler"), style="Ghost.TButton", command=self.destroy).pack(side="right", padx=8)
        self.number.bind("<KeyRelease>", lambda e: self._check_number())
        self.expiry.bind("<KeyRelease>", self._format_expiry)
        self.bind("<Return>", lambda e: self._ok())
        self._check_number()
        (self.holder if focus_holder else self.label_).focus_set()

    def _format_expiry(self, e):
        """Insère le « / » automatiquement : on tape 0427, on obtient 04/27."""
        current = self.expiry.get()
        new = format_expiry_input(current, deleting=e.keysym in ("BackSpace", "Delete"))
        if new != current:
            self.expiry.delete(0, "end")
            self.expiry.insert(0, new)
            self.expiry.icursor("end")

    def _check_number(self):
        digits = "".join(c for c in self.number.get() if c.isdigit())
        if len(digits) < 12:
            self.network.configure(text="", fg=T.MUTED)
        elif luhn_valid(digits):
            self.network.configure(text=tr('{v}  {v2} · numéro valide', v=T.icon('check'), v2=card_network(digits)), fg=T.OK)
        else:
            self.network.configure(text=tr("Numéro invalide (contrôle de Luhn)"), fg=T.DANGER)

    def _ok(self):
        lbl = self.label_.get().strip()
        if not lbl:
            self.error.configure(text=tr("Donnez un nom à la carte."))
            return
        try:
            holder, number, expiry, cvv = normalize_card(self.holder.get(), self.number.get(), self.expiry.get(), self.cvv.get())
        except ValueError as exc:
            self.error.configure(text=str(exc))
            return
        self.result = (lbl, holder, number, expiry, cvv, self.note.get().strip(),
                       self.favorite.get(), self.reprompt.get())
        self.destroy()
