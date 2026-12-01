"""Page Protection de l'identité : vérification de fuites (HIBP) et audit du coffre-fort."""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk

from ...darkweb import HibpError, password_pwned_count
from ...darkweb.identity import KINDS, IdentityError, check as identity_check
from ...vault.strength import estimate, reused
from ...i18n import tr
from .. import theme as T
from ..widgets import Card, label, page_header, run_in_background


PRIVATE_KINDS = {"password", "card", "nir"}
PRIVACY = {
    "password": tr("🔒 Le mot de passe ne quitte pas l'appareil : seuls 5 caractères de son empreinte SHA-1 sont envoyés à Have I Been Pwned (k-Anonymity)."),
    "email": tr("ⓘ L'adresse est envoyée à XposedOrNot (et à Have I Been Pwned si une clé HIBP_API_KEY est configurée) : c'est le seul moyen de la rechercher."),
    "username": tr("🔒 Rien n'est envoyé : aucune base publique fiable n'existe pour les pseudos."),
    "phone": tr("🔒 Rien n'est envoyé : aucune base publique fiable ne permet de vérifier un numéro sans l'exposer."),
    "card": tr("🔒 Le numéro n'est JAMAIS envoyé : contrôle de validité local uniquement, puis conseils en cas de fuite."),
    "nir": tr("🔒 Le numéro n'est JAMAIS envoyé : contrôle de la clé en local uniquement, puis conseils en cas d'usurpation."),
    "address": tr("🔒 Rien n'est envoyé : une adresse postale ne peut pas être vérifiée sans être exposée."),
}


class IdentityPage(tk.Frame):
    def __init__(self, master, app):
        super().__init__(master, bg=T.BG)
        self.app = app
        page_header(self, tr("Protection de l'identité"),
                    tr("Vos mots de passe ne quittent jamais l'appareil : seuls 5 caractères de leur empreinte SHA-1 "
                    "sont envoyés (k-Anonymity).")).pack(fill="x", pady=(0, 18))

        # --- Vérification d'une donnée personnelle ----------------------------
        one = Card(self, padding=20)
        one.pack(fill="x")
        label(one.body, tr("Rechercher une donnée dans les fuites"), 12, "bold").pack(anchor="w")
        chips = tk.Frame(one.body, bg=T.SURFACE)
        chips.pack(fill="x", pady=(10, 10))
        self.kind = "password"
        self.chip = {}
        for k, title in KINDS.items():
            c = tk.Label(chips, text=title, font=T.font(9, "bold"), padx=10, pady=5, cursor="hand2")
            c.pack(side="left", padx=(0, 6))
            c.bind("<Button-1>", lambda e, kk=k: self.set_kind(kk))
            self.chip[k] = c
        row = tk.Frame(one.body, bg=T.SURFACE)
        row.pack(fill="x")
        self.pwd = ttk.Entry(row, show="•")
        self.pwd.pack(side="left", fill="x", expand=True)
        self.pwd.bind("<Return>", lambda e: self.check_one())
        self.check_btn = ttk.Button(row, text=tr("Vérifier"), style="Accent.TButton", command=self.check_one)
        self.check_btn.pack(side="left", padx=(8, 0))
        self.privacy = label(one.body, "", 9, fg=T.MUTED, wraplength=900, justify="left", anchor="w")
        self.privacy.pack(fill="x", pady=(8, 0))
        self.one_result = label(one.body, "", 10, "bold", wraplength=900, justify="left", anchor="w")
        self.one_result.pack(fill="x", pady=(10, 0))
        self.one_details = label(one.body, "", 9, fg=T.MUTED, wraplength=900, justify="left", anchor="w")
        self.one_details.pack(fill="x", pady=(4, 0))
        self.set_kind("password")

        # --- Audit du coffre -----------------------------------------------
        audit = Card(self, padding=0)
        audit.pack(fill="both", expand=True, pady=(16, 0))
        head = tk.Frame(audit.body, bg=T.SURFACE)
        head.pack(fill="x", padx=20, pady=(18, 10))
        txt = tk.Frame(head, bg=T.SURFACE)
        txt.pack(side="left")
        label(txt, tr("Audit du coffre-fort"), 12, "bold").pack(anchor="w")
        self.audit_sub = label(txt, "", 9, fg=T.MUTED)
        self.audit_sub.pack(anchor="w", pady=(2, 0))
        self.audit_btn = ttk.Button(head, text=tr("Lancer l'audit"), style="Accent.TButton", command=self.run_audit)
        self.audit_btn.pack(side="right")

        wrap = tk.Frame(audit.body, bg=T.SURFACE)
        wrap.pack(fill="both", expand=True, padx=1, pady=(0, 1))
        self.tree = ttk.Treeview(wrap, columns=("leak", "strength", "reuse"), show="tree headings")
        self.tree.heading("#0", text=tr("SITE"), anchor="w")
        self.tree.column("#0", width=240)
        for col, text, w in (("leak", tr("FUITES"), 200), ("strength", tr("ROBUSTESSE"), 160), ("reuse", tr("RÉUTILISATION"), 300)):
            self.tree.heading(col, text=text, anchor="w")
            self.tree.column(col, width=w, anchor="w")
        self.tree.tag_configure("bad", foreground=T.DANGER)
        self.tree.tag_configure("warn", foreground=T.WARN)
        self.tree.tag_configure("good", foreground=T.OK)
        sb = ttk.Scrollbar(wrap, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

    def on_show(self, **_):
        v = self.app.state.vault
        if v is None:
            self.audit_sub.configure(text=tr("Déverrouillez le coffre-fort pour auditer vos mots de passe."))
            self.audit_btn.configure(text=tr("Déverrouiller"), command=lambda: self.app.navigate("vault"))
        else:
            self.audit_sub.configure(text=tr('{n} identifiant(s) : fuites, robustesse et réutilisation.', n=len(v.entries)))
            self.audit_btn.configure(text=tr("Lancer l'audit"), command=self.run_audit)

    def set_kind(self, kind):
        self.kind = kind
        for k, c in self.chip.items():
            c.configure(bg=T.ACCENT_BG if k == kind else T.SURFACE_2, fg="white" if k == kind else T.MUTED)
        self.pwd.configure(show="•" if kind in PRIVATE_KINDS else "")
        self.pwd.delete(0, "end")
        self.privacy.configure(text=PRIVACY[kind])
        self.one_result.configure(text="")
        self.one_details.configure(text="")
        self.pwd.focus_set()

    def check_one(self):
        value = self.pwd.get()
        if not value:
            return
        kind = self.kind
        self.check_btn.state(["disabled"])
        self.one_result.configure(text=tr("Vérification…"), fg=T.MUTED)
        self.one_details.configure(text="")

        def work():
            if kind == "password":
                return password_pwned_count(value)
            return identity_check(kind, value)

        def done(res):
            self.check_btn.state(["!disabled"])
            if kind in PRIVATE_KINDS:
                self.pwd.delete(0, "end")
            if isinstance(res, Exception):
                self.one_result.configure(text=f"{T.icon('warning')}  {res}", fg=T.WARN)
                return
            if kind == "password":
                if res:
                    self.one_result.configure(text=tr("Ce mot de passe apparaît {res:,} fois dans des fuites. Ne l'utilisez plus.", res=res).replace(",", " "), fg=T.DANGER)
                else:
                    self.one_result.configure(text=tr("Aucune fuite connue pour ce mot de passe."), fg=T.OK)
                return
            self.one_result.configure(text=res.summary, fg=T.STATUS_COLORS.get(res.state, T.TEXT))
            details = []
            if res.breaches:
                details.append(tr("Fuites : ") + ", ".join(res.breaches[:40]) + (" …" if len(res.breaches) > 40 else ""))
            details += [f"•  {a}" for a in res.advice]
            if res.sent_to:
                details.append(tr("Donnée transmise à : ") + ", ".join(res.sent_to))
            self.one_details.configure(text="\n".join(details))

        run_in_background(self, work, done)

    def run_audit(self):
        v = self.app.state.vault
        if v is None:
            return
        pwds = {site: e.password for site, e in v.entries.items()}
        self.audit_btn.state(["disabled"])
        self.audit_sub.configure(text=tr("Audit en cours…"))

        def work():
            leaks, cache = {}, {}
            for site, pwd in pwds.items():
                if pwd not in cache:
                    cache[pwd] = password_pwned_count(pwd)
                leaks[site] = cache[pwd]
            return leaks

        def done(res):
            self.audit_btn.state(["!disabled"])
            if isinstance(res, HibpError | Exception):
                self.audit_sub.configure(text=tr('Erreur : {res}', res=res))
                return
            reuse = reused(pwds)
            self.tree.delete(*self.tree.get_children())
            leaked = 0
            for site in sorted(pwds, key=str.lower):
                n = res[site]
                s = estimate(pwds[site])
                leaked += bool(n)
                tag = "bad" if n else "warn" if (s.score < 3 or site in reuse) else "good"
                self.tree.insert("", "end", text=f"  {site}", tags=(tag,), values=(
                    tr('●  {n} fuite(s)', n=n) if n else tr("●  Aucune"),
                    s.label,
                    (tr("Aussi utilisé pour : ") + ", ".join(reuse[site])) if site in reuse else tr("Unique"),
                ))
            self.app.state.leaked_count = leaked
            self.audit_sub.configure(text=tr('{leaked} mot(s) de passe compromis  ·  {n} réutilisé(s)  ·  {v} faible(s)', leaked=leaked, n=len(reuse), v=sum(estimate(p).score < 3 for p in pwds.values())))
            self.app.toast(tr("Audit terminé"), "danger" if leaked else "ok")

        run_in_background(self, work, done)
