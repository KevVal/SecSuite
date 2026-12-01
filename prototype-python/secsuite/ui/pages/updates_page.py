"""Page « Mises à jour » : réception (tous les utilisateurs) et déploiement (auteur uniquement).

- Réception : vérifie le manifeste signé, télécharge et installe (modèle pull — rien ne se télécharge tant que
  l'auteur n'a pas déployé une version plus récente).
- Déploiement (visible seulement si la clé privée de signature est présente) : bouton « Déployer la mise à jour »
  qui signe et prépare les fichiers à publier.
"""

from __future__ import annotations

import tkinter as tk
from tkinter import filedialog, ttk

from ... import config
from ...version import __version__
from ...updater import service, settings
from ...updater.deploy import DeployError, deploy
from ...updater.manifest import ManifestError, parse_version
from ...i18n import tr
from .. import theme as T
from ..widgets import Card, ScrollFrame, alert, confirm, label, page_header, run_in_background, set_toggle, status_pill


def _next_version(v: str) -> str:
    parts = list(parse_version(v)) or [0, 0, 0]
    while len(parts) < 3:
        parts.append(0)
    parts[-1] += 1
    return ".".join(str(p) for p in parts)


class UpdatesPage(tk.Frame):
    def __init__(self, master, app):
        super().__init__(master, bg=T.BG)
        self.app = app
        scroll = ScrollFrame(self, bg=T.BG)
        scroll.pack(fill="both", expand=True)
        body = scroll.inner
        page_header(body, tr("Mises à jour"),
                    tr("Recevez automatiquement les nouvelles versions publiées par l'auteur.")).pack(
            fill="x", pady=(0, 16))

        # --- Réception --------------------------------------------------------
        card = Card(body, padding=18)
        card.pack(fill="x", pady=(0, 14))
        label(card.body, tr("Version installée : {v}", v=__version__), 11, "bold").pack(anchor="w")
        self.recv_info = label(card.body, "", 9, fg=T.MUTED, wraplength=820, justify="left", anchor="w")
        self.recv_info.pack(fill="x", pady=(6, 10))
        row = tk.Frame(card.body, bg=T.SURFACE)
        row.pack(fill="x")
        self.check_btn = ttk.Button(row, text=tr("Vérifier les mises à jour"), style="Accent.TButton",
                                    command=self._check)
        self.check_btn.pack(side="left")
        self.install_btn = ttk.Button(row, text=tr("Installer la mise à jour"), style="Start.TButton",
                                      command=self._install)
        self.auto = tk.BooleanVar(value=bool(app.state.prefs.get("auto_update", True)))
        ttk.Checkbutton(card.body, text=tr("Vérifier et proposer les mises à jour automatiquement au démarrage"),
                        variable=self.auto, style="TCheckbutton", command=self._save_auto).pack(
            anchor="w", pady=(12, 0))
        if not settings.is_configured():
            label(card.body, tr("Les mises à jour ne sont pas encore configurées (URL du manifeste et clé publique). "
                                "Voir docs/updates.md."), 9, fg=T.WARN, wraplength=820, justify="left",
                  anchor="w").pack(fill="x", pady=(10, 0))
        self._manifest = getattr(app, "_update_available", None)

        # --- Déploiement (auteur) --------------------------------------------
        if settings.is_author():
            self._build_author(body)

        self._refresh_recv()

    # ------------------------------------------------------------------ réception
    def _refresh_recv(self):
        m = self._manifest
        if m is not None:
            self.recv_info.configure(text=tr("Mise à jour disponible : version {v}.", v=m.version)
                                     + ("\n" + m.notes if m.notes else ""), fg=T.OK)
            self.install_btn.pack(side="left", padx=8)
        else:
            self.install_btn.pack_forget()

    def _save_auto(self):
        self.app.state.set_pref("auto_update", bool(self.auto.get()))

    def _check(self):
        if not settings.is_configured():
            return alert(self, tr("Mises à jour"), tr("Configurez d'abord la source des mises à jour."), "warn")
        self.check_btn.state(["disabled"])
        self.recv_info.configure(text=tr("Vérification en cours…"), fg=T.MUTED)

        def done(res):
            self.check_btn.state(["!disabled"])
            if isinstance(res, ManifestError):
                return self.recv_info.configure(text=str(res), fg=T.DANGER)
            if isinstance(res, Exception):
                return self.recv_info.configure(text=tr("Vérification impossible : {e}", e=str(res)), fg=T.DANGER)
            self._manifest = res
            self.app._update_available = res
            if res is None:
                self.recv_info.configure(text=tr("Vous avez déjà la dernière version."), fg=T.OK)
            self._refresh_recv()
        run_in_background(self, service.check_for_update, done)

    def _install(self):
        m = self._manifest
        if m is None:
            return
        if not confirm(self, tr("Installer la mise à jour"),
                       tr("Télécharger et installer la version {v} ? L'application redémarrera.", v=m.version)):
            return
        self.install_btn.state(["disabled"])
        self.recv_info.configure(text=tr("Téléchargement en cours…"), fg=T.MUTED)

        def work():
            staged = service.download(m)
            return service.install(staged)

        def done(res):
            self.install_btn.state(["!disabled"])
            if isinstance(res, Exception):
                return self.recv_info.configure(text=tr("Échec : {e}", e=str(res)), fg=T.DANGER)
            if res == "elevate":
                staged = service.updates_dir() / f"SecSuite-{m.version}.exe"
                if service.elevate_and_install(staged):
                    self.app.quit()        # libère l'exe pour l'applicateur élevé
                else:
                    self.recv_info.configure(text=tr("Autorisation administrateur refusée."), fg=T.WARN)
            else:
                self.recv_info.configure(text=tr("Mise à jour installée. Redémarrage…"), fg=T.OK)
                self.app.quit()
        run_in_background(self, work, done)

    # ------------------------------------------------------------------ déploiement (auteur)
    def _build_author(self, body):
        card = Card(body, padding=18)
        card.pack(fill="x")
        label(card.body, tr("Déploiement (auteur)"), 12, "bold").pack(anchor="w")
        label(card.body, tr("Signe et prépare une mise à jour. Les utilisateurs la recevront automatiquement. "
                            "Rien n'est téléchargé chez eux tant que vous n'avez pas déployé."), 9, fg=T.MUTED,
              wraplength=820, justify="left", anchor="w").pack(fill="x", pady=(6, 10))
        grid = tk.Frame(card.body, bg=T.SURFACE)
        grid.pack(fill="x")
        label(grid, tr("Nouvelle version"), 10).grid(row=0, column=0, sticky="w", padx=(0, 10), pady=4)
        self.dep_version = tk.StringVar(value=_next_version(__version__))
        ttk.Entry(grid, textvariable=self.dep_version, width=12).grid(row=0, column=1, sticky="w", pady=4)
        label(grid, tr("Nouveautés (facultatif)"), 10).grid(row=1, column=0, sticky="w", padx=(0, 10), pady=4)
        self.dep_notes = ttk.Entry(grid, width=48)
        self.dep_notes.grid(row=1, column=1, sticky="w", pady=4)
        label(grid, tr("Exécutable à publier"), 10).grid(row=2, column=0, sticky="w", padx=(0, 10), pady=4)
        default_exe = str(service.target_exe())   # l'exe du projet (SecSuite_Dev.exe) : à publier comme mise à jour
        self.dep_exe = tk.StringVar(value=default_exe)
        ttk.Entry(grid, textvariable=self.dep_exe, width=48).grid(row=2, column=1, sticky="w", pady=4)
        ttk.Button(grid, text=tr("Parcourir…"), style="Ghost.TButton",
                   command=self._pick_exe).grid(row=2, column=2, padx=6)
        label(grid, tr("Dossier de sortie"), 10).grid(row=3, column=0, sticky="w", padx=(0, 10), pady=4)
        self.dep_out = tk.StringVar(value=str(config.releases_dir()))
        ttk.Entry(grid, textvariable=self.dep_out, width=48).grid(row=3, column=1, sticky="w", pady=4)
        label(grid, tr("Installeur à publier (1re installation)"), 10).grid(row=4, column=0, sticky="w",
                                                                            padx=(0, 10), pady=4)
        self.dep_installer = tk.StringVar(value=str(config.app_dir() / "SecSuite_install.exe"))
        ttk.Entry(grid, textvariable=self.dep_installer, width=48).grid(row=4, column=1, sticky="w", pady=4)

        # --- Publication GitHub (pour que TOUS les PC téléchargent) ---
        label(card.body, tr("Publication GitHub"), 10, "bold").pack(anchor="w", pady=(12, 4))
        if settings.GITHUB_REPO:
            label(card.body, tr("Dépôt : {r}. Au déploiement, le manifeste et l'exe sont téléversés dans la "
                                "dernière release ; toutes les installations les récupèrent.", r=settings.GITHUB_REPO),
                  9, fg=T.MUTED, wraplength=820, justify="left", anchor="w").pack(fill="x")
            trow = tk.Frame(card.body, bg=T.SURFACE)
            trow.pack(fill="x", pady=(6, 0))
            label(trow, tr("Jeton d'accès GitHub"), 10).pack(side="left", padx=(0, 10))
            self.dep_token = ttk.Entry(trow, show="•", width=42)
            self.dep_token.pack(side="left")
            if settings.github_token():
                self.dep_token.insert(0, settings.github_token())
            ttk.Button(trow, text=tr("Enregistrer le jeton"), style="Ghost.TButton",
                       command=self._save_token).pack(side="left", padx=8)
        else:
            self.dep_token = None
            label(card.body, tr("Dépôt GitHub non configuré. Renseignez GITHUB_REPO dans "
                                "secsuite/updater/settings.py (ex. « utilisateur/repo ») puis reconstruisez. Voir "
                                "docs/updates.md."), 9, fg=T.WARN, wraplength=820, justify="left",
                  anchor="w").pack(fill="x")

        self.dep_info = label(card.body, "", 9, fg=T.MUTED, wraplength=820, justify="left", anchor="w")
        self.dep_info.pack(fill="x", pady=(10, 6))
        ttk.Button(card.body, text=tr("Déployer la mise à jour"), style="Accent.TButton",
                   command=self._deploy).pack(anchor="w")

    def _pick_exe(self):
        f = filedialog.askopenfilename(parent=self, title=tr("Exécutable à publier"),
                                       filetypes=[("exe", "*.exe")])
        if f:
            self.dep_exe.set(f)

    def _save_token(self):
        if self.dep_token is None:
            return
        settings.save_github_token(self.dep_token.get())
        self.app.toast(tr("Jeton enregistré"), "ok")

    def _deploy(self):
        version = self.dep_version.get().strip()
        if parse_version(version) <= parse_version(__version__):
            return alert(self, tr("Déploiement"), tr("La nouvelle version doit être supérieure à {v}.",
                                                     v=__version__), "warn")
        out = self.dep_out.get().strip()
        base = settings.DOWNLOAD_BASE or ("file:///" + out.replace("\\", "/"))
        exe, notes = self.dep_exe.get().strip(), self.dep_notes.get().strip()
        repo = settings.GITHUB_REPO
        token = self.dep_token.get().strip() if getattr(self, "dep_token", None) else settings.github_token()
        gh = bool(repo and token)
        msg = (tr("Signer, préparer et PUBLIER la version {v} sur GitHub ({r}) ?", v=version, r=repo) if gh
               else tr("Signer et préparer la version {v} dans {o} ?", v=version, o=out))
        if not confirm(self, tr("Déployer la mise à jour"), msg):
            return
        if gh and self.dep_token is not None:
            settings.save_github_token(token)

        installer = self.dep_installer.get().strip()

        def work():
            res = deploy(exe, version, base, out, settings.signing_key_path(), notes=notes)
            url = None
            if gh:
                from ...updater import github
                extra = [installer] if installer else []
                url = github.publish(repo, token, version, res.manifest_path, res.exe_path, notes=notes,
                                     extra_assets=extra)
            return (res, url)

        def done(result):
            if isinstance(result, Exception):
                return alert(self, tr("Déploiement"), str(result), "danger")
            res, url = result
            if url:
                self.dep_info.configure(text=tr("Publié sur GitHub : {u}\n\nToutes les installations recevront la "
                                                "version {v} automatiquement.", u=url, v=res.version), fg=T.OK)
            else:
                self.dep_info.configure(
                    text=tr("Déployé : {m}\nExe : {e}\nSHA-256 : {h}\n\nTéléversez ces deux fichiers à l'URL de "
                            "téléchargement configurée (ou, pour un test local, pointez SECSUITE_UPDATE_URL vers "
                            "« {m} »).", m=res.manifest_path, e=res.exe_path, h=res.sha256), fg=T.OK)
            self.app.toast(tr("Mise à jour déployée (v{v})", v=res.version), "ok")
        run_in_background(self, work, done)

    def on_show(self, **_):
        self._manifest = getattr(self.app, "_update_available", None)
        self._refresh_recv()
