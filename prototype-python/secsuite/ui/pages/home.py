"""Tableau de bord : état de protection global et accès rapide aux modules."""

from __future__ import annotations

import time
import tkinter as tk
from tkinter import ttk

from ... import config
from ...i18n import tr
from .. import theme as T
from ...system import prereqs
from ..widgets import Card, Dialog, ScrollFrame, ShieldBadge, label, open_uri, run_in_background, status_pill


def _ago(ts: float) -> str:
    if not ts:
        return tr("jamais")
    d = time.time() - ts
    if d < 60:
        return tr("à l'instant")
    if d < 3600:
        return tr('il y a {v} min', v=int(d // 60))
    if d < 86400:
        return tr("il y a {v} h", v=int(d // 3600))
    return time.strftime(tr("le %d/%m/%Y à %H:%M"), time.localtime(ts))


class HomePage(tk.Frame):
    def __init__(self, master, app):
        super().__init__(master, bg=T.BG)
        self.app = app
        scroll = ScrollFrame(self, bg=T.BG)
        scroll.pack(fill="both", expand=True)
        body = scroll.inner

        # --- Bandeau d'état -------------------------------------------------
        hero = Card(body, padding=28)
        hero.pack(fill="x")
        self.shield = ShieldBadge(hero.body, size=128)
        self.shield.pack(side="left", padx=(0, 28))
        txt = tk.Frame(hero.body, bg=T.SURFACE)
        txt.pack(side="left", fill="both", expand=True)
        self.title = label(txt, "", 22, "bold")
        self.title.pack(anchor="w", pady=(10, 2))
        self.subtitle = label(txt, "", 10, fg=T.MUTED, wraplength=520, justify="left")
        self.subtitle.pack(anchor="w")
        self.last = label(txt, "", 9, fg=T.MUTED)
        self.last.pack(anchor="w", pady=(10, 0))
        actions = tk.Frame(hero.body, bg=T.SURFACE)
        actions.pack(side="right", anchor="center")
        ttk.Button(actions, text=tr("Analyse rapide"), style="Big.Accent.TButton",
                   command=lambda: app.navigate("scan", start="quick")).pack(fill="x")
        ttk.Button(actions, text=tr("Autres analyses"), style="Ghost.TButton",
                   command=lambda: app.navigate("scan")).pack(fill="x", pady=(8, 0))

        # --- Cartes modules -------------------------------------------------
        grid = tk.Frame(body, bg=T.BG)
        grid.pack(fill="x", pady=(18, 0))
        for c in range(2):
            grid.columnconfigure(c, weight=1, uniform="col")
        self.cards = {}
        specs = [
            ("scan", "scan", tr("Antivirus")),
            ("vault", "vault", tr("Coffre-fort")),
            ("identity", "identity", tr("Protection de l'identité")),
            ("network", "network", tr("Réseau & confidentialité")),
        ]
        for i, (key, ico, name) in enumerate(specs):
            card = Card(grid, padding=18, cursor="hand2")
            card.grid(row=i // 2, column=i % 2, sticky="nsew", padx=(0 if i % 2 == 0 else 9, 9 if i % 2 == 0 else 0), pady=(0, 18))
            head = tk.Frame(card.body, bg=T.SURFACE)
            head.pack(fill="x")
            tk.Label(head, text=T.icon(ico), font=T.icon_font(18), fg=T.ACCENT, bg=T.SURFACE).pack(side="left")
            label(head, name, 12, "bold").pack(side="left", padx=10)
            pill_holder = tk.Frame(head, bg=T.SURFACE)
            pill_holder.pack(side="right")
            detail = label(card.body, "", 9, fg=T.MUTED, justify="left", anchor="w", wraplength=380)
            detail.pack(fill="x", pady=(12, 0))
            self.cards[key] = (pill_holder, detail)
            for w in (card, card.body, head, detail):
                w.bind("<Button-1>", lambda e, k=key: app.navigate(k))
        self._build_prereqs(body)

    # --- Pré-requis -----------------------------------------------------------------------
    def _build_prereqs(self, parent):
        card = Card(parent, padding=20)
        card.pack(fill="x", pady=(0, 18))
        head = tk.Frame(card.body, bg=T.SURFACE)
        head.pack(fill="x")
        label(head, tr("Pré-requis"), 12, "bold").pack(side="left")
        self.prereq_summary = label(head, "", 9, fg=T.MUTED)
        self.prereq_summary.pack(side="left", padx=12)
        ttk.Button(head, text=tr("Re-détecter"), style="Ghost.TButton", command=self.refresh_prereqs).pack(side="right")
        label(card.body, tr("Programmes externes à télécharger pour activer toutes les fonctions. Cliquez sur « Guide » "
                            "pour savoir où les placer afin que la suite les trouve (dossier du programme : {dir}).",
                            dir=config.app_dir()), 9, fg=T.MUTED, wraplength=1000, justify="left",
              anchor="w").pack(fill="x", pady=(6, 10))
        self.prereq_rows = tk.Frame(card.body, bg=T.SURFACE)
        self.prereq_rows.pack(fill="x")
        self._prereqs_loaded = False

    def refresh_prereqs(self):
        self.prereq_summary.configure(text=tr("Détection en cours…"))
        run_in_background(self, prereqs.check_all, self._fill_prereqs)

    def _fill_prereqs(self, res):
        for w in self.prereq_rows.winfo_children():
            w.destroy()
        if isinstance(res, Exception):
            self.prereq_summary.configure(text=str(res))
            return
        self._prereqs_loaded = True
        found = sum(1 for s in res if s.found)
        missing = sum(1 for s in res if s.state == "missing")
        self.prereq_summary.configure(text=tr("{found}/{total} détecté(s)", found=found, total=len(res))
                                      + (tr("  ·  {n} manquant(s)", n=missing) if missing else ""))
        pills = {"found": (tr("Détecté"), "ok"), "missing": (tr("Manquant"), "warn"), "optional": (tr("Facultatif"), "off")}
        for i, st in enumerate(res):
            p = st.prereq
            row = tk.Frame(self.prereq_rows, bg=T.SURFACE)
            row.pack(fill="x", pady=(0 if i == 0 else 8, 0))
            if i:
                tk.Frame(self.prereq_rows, bg=T.BORDER, height=1).pack(fill="x", before=row, pady=(8, 0))
            left = tk.Frame(row, bg=T.SURFACE, width=130)
            left.pack(side="left", fill="y")
            left.pack_propagate(False)
            text, state = pills[st.state]
            status_pill(left, text, state).pack(anchor="nw", pady=(2, 0))
            mid = tk.Frame(row, bg=T.SURFACE)
            mid.pack(side="left", fill="x", expand=True)
            title = tk.Frame(mid, bg=T.SURFACE)
            title.pack(fill="x")
            label(title, p.name, 10, "bold").pack(side="left")
            label(title, "  ·  " + p.feature, 9, fg=T.ACCENT).pack(side="left")
            label(mid, p.why, 9, fg=T.MUTED, wraplength=720, justify="left", anchor="w").pack(fill="x", pady=(2, 0))
            if st.detail:
                label(mid, st.detail, 8, fg=T.OK, wraplength=720, justify="left", anchor="w").pack(fill="x", pady=(2, 0))
            right = tk.Frame(row, bg=T.SURFACE)
            right.pack(side="right", anchor="n")
            ttk.Button(right, text=tr("Guide"), style="Ghost.TButton", command=lambda p=p: self.show_guide(p)).pack(side="right")
            ttk.Button(right, text=tr("Télécharger"), style="Ghost.TButton" if st.found else "Accent.TButton",
                       command=lambda u=p.url: open_uri(self, u)).pack(side="right", padx=8)

    def show_guide(self, p):
        d = Dialog(self, tr("Installer {name}", name=p.name), width=620)
        label(d.body, p.why, 9, fg=T.MUTED, wraplength=560, justify="left", anchor="w").pack(fill="x", pady=(0, 10))
        for n, step in enumerate(p.steps, 1):
            row = tk.Frame(d.body, bg=T.SURFACE)
            row.pack(fill="x", pady=3)
            label(row, f"{n}.", 10, "bold", T.ACCENT, width=3, anchor="nw").pack(side="left", anchor="n")
            label(row, step, 10, wraplength=520, justify="left", anchor="w").pack(side="left", fill="x")
        if p.diagnose is not None:
            self._diagnostics(d, p)
        link = label(d.body, p.url, 9, "bold", T.ACCENT, cursor="hand2", anchor="w")
        link.pack(fill="x", pady=(12, 0))
        link.bind("<Button-1>", lambda e: open_uri(self, p.url))
        ttk.Button(d.buttons, text=tr("Fermer"), style="Ghost.TButton", command=d.destroy).pack(side="right")
        ttk.Button(d.buttons, text=tr("Télécharger"), style="Accent.TButton",
                   command=lambda: open_uri(self, p.url)).pack(side="right", padx=8)
        ttk.Button(d.buttons, text=tr("Ouvrir le dossier du programme"), style="Ghost.TButton",
                   command=self._open_app_dir).pack(side="left")
        d.show_modal()

    def _diagnostics(self, dialog, p):
        """Indicateurs en direct des prérequis (ex. Windows Sandbox : édition, virtualisation BIOS, fonctionnalité)."""
        box = tk.Frame(dialog.body, bg=T.SURFACE)
        box.pack(fill="x", pady=(14, 0))
        tk.Frame(box, bg=T.BORDER, height=1).pack(fill="x", pady=(0, 8))
        label(box, tr("État sur ce PC"), 10, "bold").pack(anchor="w")
        rows = tk.Frame(box, bg=T.SURFACE)
        rows.pack(fill="x", pady=(6, 0))
        loading = label(rows, tr("Détection en cours…"), 9, fg=T.MUTED)
        loading.pack(anchor="w")
        icons = {"ok": ("check", T.OK), "bad": ("error", T.DANGER), "warn": ("warning", T.WARN),
                 "unknown": ("info", T.MUTED)}

        def fill(checks):
            for w in rows.winfo_children():
                w.destroy()
            if isinstance(checks, Exception) or not checks:
                label(rows, tr("Diagnostic indisponible."), 9, fg=T.MUTED).pack(anchor="w")
                return
            for c in checks:
                row = tk.Frame(rows, bg=T.SURFACE)
                row.pack(fill="x", pady=2)
                glyph, color = icons.get(c.state, icons["unknown"])
                tk.Label(row, text=T.icon(glyph), font=T.icon_font(12), fg=color, bg=T.SURFACE,
                         width=2).pack(side="left", anchor="n")
                col = tk.Frame(row, bg=T.SURFACE)
                col.pack(side="left", fill="x", expand=True)
                head = tk.Frame(col, bg=T.SURFACE)
                head.pack(fill="x")
                label(head, c.label, 9, "bold").pack(side="left")
                if c.detail:
                    label(head, "  ·  " + c.detail, 9, fg=color).pack(side="left")
                if c.state != "ok" and c.fix:
                    label(col, c.fix, 8, fg=T.MUTED, wraplength=500, justify="left", anchor="w").pack(fill="x")
        run_in_background(dialog, p.diagnose, fill)

    def _open_app_dir(self):
        import os
        if os.name == "nt":
            os.startfile(str(config.app_dir()))

    def _set_card(self, key: str, pill: str, state: str, detail: str) -> None:
        holder, lbl = self.cards[key]
        for w in holder.winfo_children():
            w.destroy()
        status_pill(holder, pill, state).pack()
        lbl.configure(text=detail)

    def on_show(self, **_):
        st = self.app.state
        state, title, subtitle = st.protection_state()
        self.shield.set_state(state)
        self.title.configure(text=title, fg=T.STATUS_COLORS[state] if state != "ok" else T.TEXT)
        self.subtitle.configure(text=subtitle)
        ls = st.last_scan
        self.last.configure(text=tr('Dernière analyse : {v}', v=_ago(ls.timestamp))
                                 + (tr('  ·  {scanned} fichier(s)  ·  {threats} menace(s)', scanned=ls.scanned, threats=ls.threats) if ls.timestamp else ""))

        layers = st.detection_layers()
        engines_on = {tr("YARA"), tr("VirusTotal")} & set(layers)
        self._set_card("scan", tr("Actif") if engines_on else tr("Partiel"), "ok" if engines_on else "warn",
                       tr("Couches actives : ") + ", ".join(layers))

        if st.vault is not None:
            self._set_card("vault", tr("Déverrouillé"), "info", tr('{n} identifiant(s) enregistré(s).', n=len(st.vault.entries)))
        elif config.vault_path().exists():
            self._set_card("vault", tr("Verrouillé"), "ok", tr("Chiffré en AES-256-GCM, clé dérivée par Argon2id."))
        else:
            self._set_card("vault", tr("À configurer"), "warn", tr("Créez votre coffre-fort pour stocker vos mots de passe."))

        if st.leaked_count is None:
            self._set_card("identity", tr("Non vérifié"), "off", tr("Vérifiez si vos mots de passe apparaissent dans des fuites."))
        elif st.leaked_count:
            self._set_card("identity", tr('{leaked_count} fuite(s)', leaked_count=st.leaked_count), "danger", tr("Certains mots de passe ont fuité : changez-les."))
        else:
            self._set_card("identity", tr("Aucune fuite"), "ok", tr("Aucun mot de passe du coffre trouvé dans les fuites connues."))

        net = self.app.pages.get("network") if hasattr(self.app, "pages") else None
        ks_state, ks = net.fw.killswitch_state() if net is not None else ("off", {})
        vpn = net.vpn.active if net is not None else None
        if ks_state in ("activating", "deactivating"):
            self._set_card("network", tr("Opération en cours…"), "info",
                           tr("Le kill switch modifie le pare-feu : patientez une vingtaine de secondes."))
        elif ks_state in ("interrupted", "outdated"):
            self._set_card("network", tr("Kill switch à vérifier (page Réseau)"), "warn",
                           tr("Ouvrez Réseau & VPN → Kill switch pour le désactiver puis le réactiver."))
        elif ks:
            self._set_card("network", tr("Kill switch actif"), "ok",
                           tr("Tout trafic hors VPN/Tor est bloqué (mode {m}).", m=str(ks.get("mode", "")).upper()))
        elif vpn:
            self._set_card("network", tr("VPN connecté"), "info", tr("Profil {name}. Activez le kill switch pour bloquer "
                                                                     "toute fuite si le VPN tombe.", name=vpn.name))
        else:
            self._set_card("network", tr("Non protégé"), "off", tr("VPN WireGuard / OpenVPN, Tor, proxy multi-saut et "
                                                                  "kill switch disponibles."))
        if not self._prereqs_loaded:
            self.refresh_prereqs()
