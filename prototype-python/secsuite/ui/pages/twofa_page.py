"""Page 2FA (type Google Authenticator) : comptes TOTP chiffrés, codes en temps réel et export QR « otpauth:// »
à scanner avec une application d'authentification mobile (Android / iOS).

Logique dans secsuite.twofa (sans Tk). Les secrets ne quittent jamais la machine ; le QR est généré localement.
"""

from __future__ import annotations

import tkinter as tk
from tkinter import filedialog, ttk

from ... import config
from ...twofa import totp
from ...twofa.store import TwoFAStore, TwoFAError
from ...twofa import qrcode as qr
from ...twofa.totp import Account, OtpError
from ...i18n import tr
from .. import theme as T
from ..widgets import Card, Dialog, ScrollFrame, alert, confirm, label, make_tree, page_header


class TwoFAPage(tk.Frame):
    def __init__(self, master, app):
        super().__init__(master, bg=T.BG)
        self.app = app
        self.store = TwoFAStore(config.twofa_path())
        self._tick_scheduled = False
        self.body = tk.Frame(self, bg=T.BG)
        self.body.pack(fill="both", expand=True)
        self._render()

    # ------------------------------------------------------------------ rendu principal
    def _render(self):
        for w in self.body.winfo_children():
            w.destroy()
        page_header(self.body, tr("Authentification à deux facteurs (2FA)"),
                    tr("Gérez vos codes 2FA (type Google Authenticator) et exportez-les en QR pour votre "
                       "téléphone.")).pack(fill="x", pady=(0, 16))
        if not self.store.unlocked:
            self._render_locked()
        else:
            self._render_unlocked()

    def _render_locked(self):
        card = Card(self.body, padding=22)
        card.pack(fill="x")
        exists = self.store.exists()
        label(card.body, tr("Coffre 2FA verrouillé") if exists else tr("Créer le coffre 2FA"), 12, "bold").pack(
            anchor="w", pady=(0, 6))
        label(card.body, tr("Vos comptes 2FA sont chiffrés (Argon2id + AES-256-GCM). Entrez votre mot de passe "
                            "maître pour {v}.", v=tr("les ouvrir") if exists else tr("en créer un nouveau")),
              9, fg=T.MUTED, wraplength=760, justify="left", anchor="w").pack(fill="x", pady=(0, 12))
        pwd_row = tk.Frame(card.body, bg=T.SURFACE)
        pwd_row.pack(anchor="w")
        e1 = ttk.Entry(pwd_row, show="•", width=34)
        e1.pack(side="left")
        e1.focus_set()
        e2 = None
        save_vault = tk.BooleanVar(value=False)
        if not exists:
            # Générateur de mot de passe (comme le Coffre-fort) + option d'enregistrement dans le Coffre-fort.
            def generate():
                from ...vault import generate_password
                pwd = generate_password(20, True)
                for e in (e1, e2):
                    if e is not None:
                        e.configure(show="")
                        e.delete(0, "end")
                        e.insert(0, pwd)
                save_vault.set(True)
            ttk.Button(pwd_row, text=tr("Générer"), style="Ghost.TButton", command=generate).pack(
                side="left", padx=(8, 0))
            label(card.body, tr("Confirmez le mot de passe maître"), 9, fg=T.MUTED).pack(anchor="w", pady=(10, 3))
            e2 = ttk.Entry(card.body, show="•", width=34)
            e2.pack(anchor="w")
            ttk.Checkbutton(card.body, text=tr("Enregistrer ce mot de passe dans le Coffre-fort "
                                               "(titre « 2FA Master Password »)"), variable=save_vault,
                            style="TCheckbutton").pack(anchor="w", pady=(10, 0))
        row = tk.Frame(card.body, bg=T.SURFACE)
        row.pack(fill="x", pady=(14, 0))

        def go():
            pwd = e1.get()
            if not pwd:
                return alert(self, tr("2FA"), tr("Le mot de passe maître ne peut pas être vide."), "warn")
            try:
                if exists:
                    self.store.unlock(pwd)
                else:
                    if e2 is not None and e2.get() != pwd:
                        return alert(self, tr("2FA"), tr("Les deux mots de passe ne correspondent pas."), "warn")
                    self.store.create(pwd)
            except (TwoFAError, ValueError) as exc:
                return alert(self, tr("2FA"), str(exc), "danger")
            if not exists and save_vault.get():
                self._store_in_vault(pwd)
            self._render()
            self._ensure_tick()

        ttk.Button(row, text=tr("Ouvrir") if exists else tr("Créer"), style="Accent.TButton", command=go).pack(
            side="left")
        e1.bind("<Return>", lambda e: go())
        if e2 is not None:
            e2.bind("<Return>", lambda e: go())

    def _store_in_vault(self, twofa_pwd: str):
        """Enregistre le mot de passe maître du coffre 2FA dans le Coffre-fort (entrée « 2FA Master Password »)."""
        exists = config.vault_path().exists()
        intro = tr("Entrez le mot de passe maître du Coffre-fort{v} pour y enregistrer « 2FA Master Password ».",
                   v=(" " + tr("(il sera créé)")) if not exists else "")
        self._vault_write(intro, lambda vault: vault.set(
            "2FA Master Password", user=tr("Gestionnaire 2FA"), password=twofa_pwd,
            note=tr("Mot de passe maître du coffre 2FA de Security Suite AIO.")),
            tr("Mot de passe enregistré dans le Coffre-fort"))

    def _vault_write(self, intro: str, writer, ok_msg: str):
        """Demande le mot de passe maître du Coffre-fort (ouverture ou création), applique `writer(vault)` puis
        enregistre. Factorisé pour les entrées « 2FA Master Password » et « Clés de secours »."""
        from ...vault import Vault, WrongPasswordError
        exists = config.vault_path().exists()
        d = Dialog(self, tr("Enregistrer dans le Coffre-fort"), width=460)
        label(d.body, intro, 9, fg=T.MUTED, wraplength=400, justify="left").pack(anchor="w", pady=(0, 8))
        entry = d.field(tr("Mot de passe maître du Coffre-fort"), "", show="•")
        entry.focus_set()

        def ok():
            vpwd = entry.get()
            if not vpwd:
                return
            try:
                vault = Vault.open(config.vault_path(), vpwd) if exists else Vault.create(config.vault_path(), vpwd)
                writer(vault)
                vault.save()
            except WrongPasswordError:
                return alert(d, tr("Coffre-fort"), tr("Mot de passe maître du Coffre-fort incorrect."), "danger")
            except Exception as exc:  # noqa: BLE001 — remonter proprement toute erreur de coffre
                return alert(d, tr("Coffre-fort"), str(exc), "danger")
            d.result = True
            d.destroy()
            self.app.toast(ok_msg, "ok")

        ttk.Button(d.buttons, text=tr("Enregistrer"), style="Accent.TButton", command=ok).pack(side="right")
        ttk.Button(d.buttons, text=tr("Ignorer"), style="Ghost.TButton", command=d.destroy).pack(side="right", padx=8)
        entry.bind("<Return>", lambda e: ok())
        d.show_modal()

    def _render_unlocked(self):
        head = Card(self.body, padding=16)
        head.pack(fill="x", pady=(0, 12))
        row = tk.Frame(head.body, bg=T.SURFACE)
        row.pack(fill="x")
        label(row, tr("Mes comptes"), 12, "bold").pack(side="left")
        ttk.Button(row, text=tr("Verrouiller"), style="Ghost.TButton", command=self._lock).pack(side="right")
        ttk.Button(row, text=tr("Ajouter un compte"), style="Accent.TButton", command=self._add).pack(
            side="right", padx=8)
        label(head.body, tr("Astuce : « Afficher le QR » génère un code otpauth:// à scanner avec Google "
                            "Authenticator, Authy ou Microsoft Authenticator sur votre téléphone — vos codes seront "
                            "aussi disponibles sur mobile."), 9, fg=T.MUTED, wraplength=820, justify="left",
              anchor="w").pack(fill="x", pady=(10, 0))

        card = Card(self.body, padding=14)
        card.pack(fill="both", expand=True)
        self.tree = make_tree(card.body, [("acct", tr("COMPTE"), 320, True), ("code", tr("CODE"), 140, False),
                                          ("left", tr("EXPIRE DANS"), 120, False)], height=10)
        self.tree.tag_configure("soon", foreground=T.WARN)
        btns = tk.Frame(card.body, bg=T.SURFACE)
        btns.pack(fill="x", pady=(8, 0))
        ttk.Button(btns, text=tr("Copier le code"), style="Accent.TButton", command=self._copy).pack(side="left")
        ttk.Button(btns, text=tr("Afficher le QR"), style="Ghost.TButton", command=self._show_qr).pack(
            side="left", padx=8)
        ttk.Button(btns, text=tr("Clés de secours…"), style="Ghost.TButton", command=self._add_backup_keys).pack(
            side="left", padx=(0, 8))
        ttk.Button(btns, text=tr("Supprimer"), style="Stop.TButton", command=self._remove).pack(side="left")
        self._fill()
        self._ensure_tick()

    def _add_backup_keys(self):
        """Saisir / importer des clés de secours (codes de récupération d'un site) et les ranger CHIFFRÉES dans
        le Coffre-fort (note « Clés de secours — <service> »)."""
        default = ""
        i = self._selected_index()
        if i is not None:
            a = self.store.accounts[i]
            default = a.issuer or a.label or a.title
        res = _BackupKeysDialog(self, default).show_modal()
        if not res:
            return
        service, content = res
        title = tr("Clés de secours — {s}", s=service) if service else tr("Clés de secours")
        self._vault_write(
            tr("Entrez le mot de passe maître du Coffre-fort{v} pour y enregistrer ces clés de secours sous "
               "« {t} ».", v="", t=title),
            lambda vault: vault.set_note(title, content),
            tr("Clés de secours enregistrées dans le Coffre-fort"))

    # ------------------------------------------------------------------ liste & tick
    def _fill(self):
        if not hasattr(self, "tree") or not self.tree.winfo_exists():
            return
        sel = self.tree.selection()
        self.tree.delete(*self.tree.get_children())
        for i, a in enumerate(self.store.accounts):
            try:
                code = totp.generate(a)
                code_fmt = code[:3] + " " + code[3:] if len(code) == 6 else code
            except OtpError:
                code_fmt = tr("secret invalide")
            left = int(totp.time_remaining(a.period))
            tag = ("soon",) if left <= 5 else ()
            self.tree.insert("", "end", iid=str(i), tags=tag,
                             values=(a.title, code_fmt, tr("{s} s", s=left)))
        if sel and sel[0] in self.tree.get_children():
            self.tree.selection_set(sel[0])

    def _ensure_tick(self):
        if not self._tick_scheduled:
            self._tick_scheduled = True
            self.after(1000, self._tick)

    def _tick(self):
        self._tick_scheduled = False
        if self.store.unlocked and getattr(self.app, "current", None) == "twofa":
            self._fill()
        if self.store.unlocked:
            self._ensure_tick()

    def _selected_index(self) -> int | None:
        sel = self.tree.selection()
        return int(sel[0]) if sel else None

    # ------------------------------------------------------------------ actions
    def _lock(self):
        self.store.lock()
        self._render()

    def _copy(self):
        i = self._selected_index()
        if i is None:
            return alert(self, tr("2FA"), tr("Sélectionnez un compte."), "warn")
        try:
            code = totp.generate(self.store.accounts[i])
        except OtpError as exc:
            return alert(self, tr("2FA"), str(exc), "danger")
        self.clipboard_clear()
        self.clipboard_append(code)
        self.app.toast(tr("Code copié"), "ok")

    def _remove(self):
        i = self._selected_index()
        if i is None:
            return alert(self, tr("2FA"), tr("Sélectionnez un compte."), "warn")
        a = self.store.accounts[i]
        if not confirm(self, tr("Supprimer le compte 2FA"),
                       tr("Supprimer « {t} » ? Sans sauvegarde du secret, vous perdrez l'accès à ce compte si "
                          "vous n'avez pas d'autre méthode 2FA.", t=a.title), danger=True):
            return
        try:
            self.store.remove(i)
        except TwoFAError as exc:
            return alert(self, tr("2FA"), str(exc), "danger")
        self._fill()

    def _add(self):
        res = _AddDialog(self).show_modal()
        if not res:
            return
        try:
            self.store.add(res)
        except TwoFAError as exc:
            return alert(self, tr("2FA"), str(exc), "danger")
        self._fill()
        self.app.toast(tr("Compte 2FA ajouté"), "ok")

    def _show_qr(self):
        i = self._selected_index()
        if i is None:
            return alert(self, tr("2FA"), tr("Sélectionnez un compte."), "warn")
        a = self.store.accounts[i]
        try:
            uri = totp.build_uri(a)
            matrix = qr.matrix_with_quiet_zone(uri, "M", quiet=4)
        except (OtpError, ValueError) as exc:
            return alert(self, tr("2FA"), str(exc), "danger")
        _QrDialog(self, a.title, matrix).show_modal()

    def on_show(self, **_):
        self._ensure_tick()


class _AddDialog(Dialog):
    """Ajout d'un compte : par URI otpauth:// (collée) OU par saisie manuelle."""

    def __init__(self, master):
        super().__init__(master, tr("Ajouter un compte 2FA"), width=480)
        label(self.body, tr("Collez une URI otpauth:// (depuis un QR) :"), 9, "bold", T.MUTED).pack(
            anchor="w", pady=(4, 3))
        self.uri = ttk.Entry(self.body, width=52)
        self.uri.pack(fill="x")
        self.uri.focus_set()   # prêt à coller (clic droit → Coller, ou Ctrl+V)
        label(self.body, tr("— ou saisissez manuellement —"), 9, fg=T.MUTED).pack(anchor="w", pady=(12, 6))
        self.issuer = self.field(tr("Service (émetteur)"), "")
        self.account = self.field(tr("Compte (identifiant / e-mail)"), "")
        self.secret = self.field(tr("Clé secrète (Base32)"), "")
        opts = tk.Frame(self.body, bg=T.SURFACE)
        opts.pack(fill="x", pady=(8, 0))
        label(opts, tr("Chiffres"), 9, fg=T.MUTED).grid(row=0, column=0, sticky="w")
        self.digits = tk.StringVar(value="6")
        ttk.Combobox(opts, textvariable=self.digits, values=["6", "7", "8"], state="readonly", width=4).grid(
            row=0, column=1, padx=(6, 18))
        label(opts, tr("Période (s)"), 9, fg=T.MUTED).grid(row=0, column=2, sticky="w")
        self.period = tk.StringVar(value="30")
        ttk.Entry(opts, textvariable=self.period, width=5).grid(row=0, column=3, padx=(6, 18))
        label(opts, tr("Algorithme"), 9, fg=T.MUTED).grid(row=0, column=4, sticky="w")
        self.algo = tk.StringVar(value="SHA1")
        ttk.Combobox(opts, textvariable=self.algo, values=["SHA1", "SHA256", "SHA512"], state="readonly",
                     width=8).grid(row=0, column=5, padx=(6, 0))
        ttk.Button(self.buttons, text=tr("Ajouter"), style="Accent.TButton", command=self._ok).pack(side="right")
        ttk.Button(self.buttons, text=tr("Annuler"), style="Ghost.TButton", command=self.destroy).pack(
            side="right", padx=8)

    def _ok(self):
        uri = self.uri.get().strip()
        try:
            if uri:
                account = totp.parse_uri(uri)
            else:
                secret = totp.normalize_secret(self.secret.get())
                totp.decode_secret(secret)       # valide
                digits = int(self.digits.get()) if self.digits.get().isdigit() else 6
                period = int(self.period.get()) if self.period.get().strip().isdigit() else 30
                account = Account(issuer=self.issuer.get().strip(), label=self.account.get().strip(),
                                  secret=secret, digits=digits, period=max(1, period),
                                  algorithm=self.algo.get())
                if not account.issuer and not account.label:
                    raise OtpError(tr("Indiquez au moins un service ou un identifiant."))
        except (OtpError, ValueError) as exc:
            return alert(self, tr("2FA"), str(exc), "warn")
        self.result = account
        self.destroy()


class _BackupKeysDialog(Dialog):
    """Saisie ou import (.txt) des clés de secours / codes de récupération fournis par un site."""

    def __init__(self, master, default_service: str = ""):
        super().__init__(master, tr("Clés de secours"), width=480)
        label(self.body, tr("Collez les codes de récupération (un par ligne) fournis par le site, ou importez le "
                            "fichier .txt téléchargé. Ils seront chiffrés dans le Coffre-fort."), 9, fg=T.MUTED,
              wraplength=420, justify="left").pack(anchor="w", pady=(0, 10))
        self.service = self.field(tr("Service"), default_service)
        label(self.body, tr("Codes de récupération"), 9, "bold", T.MUTED).pack(anchor="w", pady=(10, 3))
        self.text = tk.Text(self.body, height=7, width=48, bg=T.SURFACE_2, fg=T.TEXT, relief="flat",
                            font=("Consolas", 10), padx=8, pady=6, wrap="none")
        self.text.pack(fill="x")
        ttk.Button(self.body, text=tr("Importer un fichier .txt"), style="Ghost.TButton",
                   command=self._import).pack(anchor="w", pady=(8, 0))
        ttk.Button(self.buttons, text=tr("Enregistrer"), style="Accent.TButton", command=self._ok).pack(side="right")
        ttk.Button(self.buttons, text=tr("Annuler"), style="Ghost.TButton", command=self.destroy).pack(
            side="right", padx=8)

    def _import(self):
        path = filedialog.askopenfilename(parent=self, title=tr("Fichier de clés de secours (.txt)"),
                                          filetypes=[(tr("Fichier texte"), "*.txt"), (tr("Tous les fichiers"), "*.*")])
        if not path:
            return
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                content = f.read(65536)      # borne : un fichier de codes est petit
        except OSError as exc:
            return alert(self, tr("Clés de secours"), str(exc), "danger")
        self.text.delete("1.0", "end")
        self.text.insert("1.0", content)

    def _ok(self):
        lines = [ln.strip() for ln in self.text.get("1.0", "end").splitlines() if ln.strip()]
        if not lines:
            return alert(self, tr("Clés de secours"), tr("Aucun code à enregistrer."), "warn")
        self.result = (self.service.get().strip(), "\n".join(lines))
        self.destroy()


class _QrDialog(Dialog):
    """Affiche le QR otpauth:// d'un compte, à scanner avec une application d'authentification mobile."""

    def __init__(self, master, title: str, matrix: list[list[int]]):
        super().__init__(master, tr("QR pour mobile"), width=360)
        label(self.body, title, 11, "bold").pack(anchor="w", pady=(0, 4))
        label(self.body, tr("Scannez ce code avec Google Authenticator, Authy ou Microsoft Authenticator."),
              9, fg=T.MUTED, wraplength=320, justify="left").pack(anchor="w", pady=(0, 12))
        self._img = _matrix_to_photoimage(matrix, scale=6)
        holder = tk.Frame(self.body, bg="#ffffff", padx=0, pady=0)
        holder.pack()
        tk.Label(holder, image=self._img, bd=0, bg="#ffffff").pack()
        ttk.Button(self.buttons, text=tr("Fermer"), style="Accent.TButton", command=self.destroy).pack(side="right")


def _matrix_to_photoimage(matrix: list[list[int]], scale: int = 6) -> tk.PhotoImage:
    """Rend une matrice de modules (1=sombre) en tk.PhotoImage noir/blanc, agrandie d'un facteur `scale`."""
    n = len(matrix)
    base = tk.PhotoImage(width=n, height=n)
    rows = []
    for row in matrix:
        rows.append("{" + " ".join("#000000" if v else "#ffffff" for v in row) + "}")
    base.put(" ".join(rows))
    return base.zoom(scale)
