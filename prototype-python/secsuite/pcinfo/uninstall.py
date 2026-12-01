"""Désinstallation façon Revo Uninstaller (sans Tk, testable) : liste des programmes installés (clés
« Uninstall » du registre), lancement du désinstalleur de l'éditeur, puis RECHERCHE des restes
(dossiers, raccourcis, clés de registre) rattachés au programme et SUPPRESSION réelle.

Sécurité (mêmes principes que le shredder) :
- Tout tourne EN UTILISATEUR : jamais de tâche élevée « supprimer un chemin arbitraire » (trop
  dangereux en administrateur). Les restes sous Program Files / HKLM ne partent que si l'application
  a été relancée en administrateur ; sinon l'échec « accès refusé » est signalé honnêtement.
- `uninstall_protected_reason` REFUSE le dossier Windows, `ProgramData\\Microsoft`, les RACINES
  (Program Files, ProgramData, AppData…) et le dossier de données de l'app : seul un SOUS-dossier qui
  porte le nom du programme peut être proposé, et ce garde-fou le revérifie avant toute suppression.
- La recherche est volontairement CONSERVATRICE : un reste n'est retenu que si son nom correspond à un
  jeton significatif (≥ 4 caractères) tiré du nom du programme ou de son éditeur.

Le lecteur de registre est injectable (`reader`) pour que les tests ne touchent jamais au vrai
registre ; les racines de fichiers aussi (`file_roots`)."""

from __future__ import annotations

import os
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from ..i18n import tr

# ----------------------------------------------------------------------------- lecture du registre
# reader(hive, subpath) -> (valeurs: dict[str, object], sous-clés: list[str]). hive ∈ HIVES.
RegReader = Callable[[str, str], "tuple[dict, list[str]]"]

HIVES = {
    "HKLM": ("HKEY_LOCAL_MACHINE", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    "HKLM32": ("HKEY_LOCAL_MACHINE", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
    "HKCU": ("HKEY_CURRENT_USER", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
}

# Jetons trop génériques pour servir de critère de correspondance (sinon on supprimerait n'importe quoi :
# « engine » matcherait UnrealEngine/WallpaperEngine, « cheat » matcherait EasyAntiCheat/Cheat Happens…).
_STOP = {
    "the", "inc", "llc", "ltd", "corp", "corporation", "company", "gmbh", "sarl", "software", "soft",
    "technologies", "technology", "systems", "system", "solutions", "labs", "team", "project",
    "application", "app", "apps", "version", "update", "updater", "setup", "installer", "install",
    "program", "programs", "files", "common", "windows", "microsoft", "data", "local", "roaming",
    "appdata", "temp", "cache", "user", "users", "public", "bit", "x64", "x86", "win", "win32",
    "win64", "edition", "free", "pro", "plus", "home", "studio", "launcher", "client", "service",
    # mots génériques de noms de produits (très partagés → sources de faux positifs)
    "engine", "cheat", "anti", "game", "games", "gaming", "editor", "manager", "player", "media",
    "viewer", "driver", "drivers", "services", "server", "helper", "agent", "core", "cloud", "store",
    "suite", "premium", "enterprise", "security", "antivirus", "cleaner", "booster", "utility",
    "utilities", "assistant", "framework", "runtime", "visual", "intel", "nvidia", "realtek", "tool",
    "tools", "online", "desktop", "mobile", "studioone", "creative", "control", "center", "settings",
}


def _winreg_reader(hive: str, subpath: str) -> "tuple[dict, list[str]]":
    import winreg
    root_name, _ = HIVES.get(hive, (hive, ""))
    root = getattr(winreg, {"HKEY_LOCAL_MACHINE": "HKEY_LOCAL_MACHINE",
                            "HKEY_CURRENT_USER": "HKEY_CURRENT_USER"}.get(root_name, root_name))
    access = winreg.KEY_READ
    if hive in ("HKLM32",):
        access |= winreg.KEY_WOW64_32KEY
    elif hive == "HKLM":
        access |= winreg.KEY_WOW64_64KEY
    try:
        h = winreg.OpenKey(root, subpath, 0, access)
    except OSError:
        return {}, []
    values: dict = {}
    subs: list[str] = []
    with h:
        i = 0
        while True:
            try:
                name, data, _ = winreg.EnumValue(h, i)
                values[name] = data
                i += 1
            except OSError:
                break
        i = 0
        while True:
            try:
                subs.append(winreg.EnumKey(h, i))
                i += 1
            except OSError:
                break
    return values, subs


# ----------------------------------------------------------------------------- programmes installés
@dataclass
class InstalledApp:
    key: str                      # sous-clé du registre (identifiant)
    hive: str                     # "HKLM" | "HKLM32" | "HKCU"
    name: str
    version: str = ""
    publisher: str = ""
    install_location: str = ""
    uninstall_cmd: str = ""       # QuietUninstallString sinon UninstallString
    quiet: bool = False           # vrai si une commande silencieuse est disponible
    icon: str = ""
    estimated_kb: int = 0
    install_date: str = ""

    @property
    def registry_path(self) -> str:
        return f"{self.hive}\\{HIVES[self.hive][1]}\\{self.key}"


def _s(values: dict, name: str) -> str:
    v = values.get(name)
    return str(v).strip() if v is not None else ""


def _is_real_program(values: dict) -> bool:
    """Écarte les composants système, mises à jour Windows et entrées sans nom (comme le Panneau de config.)."""
    if not _s(values, "DisplayName"):
        return False
    if values.get("SystemComponent"):
        return False
    if _s(values, "ReleaseType") in ("Security Update", "Update Rollup", "Hotfix"):
        return False
    if values.get("ParentKeyName") or values.get("ParentDisplayName"):
        return False  # entrée fille d'un autre programme (déjà couverte par le parent)
    if _s(values, "WindowsInstaller") == "1" and not _s(values, "UninstallString"):
        return False
    return True


def list_installed(reader: RegReader | None = None) -> list[InstalledApp]:
    """Programmes installés visibles, fusionnés des trois emplacements « Uninstall » (dédoublonnés par nom)."""
    reader = reader or _winreg_reader
    out: dict[str, InstalledApp] = {}
    for hive in ("HKLM", "HKLM32", "HKCU"):
        _, subs = reader(hive, HIVES[hive][1])
        for key in subs:
            values, _ = reader(hive, f"{HIVES[hive][1]}\\{key}")
            if not _is_real_program(values):
                continue
            quiet = _s(values, "QuietUninstallString")
            app = InstalledApp(
                key=key, hive=hive, name=_s(values, "DisplayName"), version=_s(values, "DisplayVersion"),
                publisher=_s(values, "Publisher"), install_location=_s(values, "InstallLocation"),
                uninstall_cmd=quiet or _s(values, "UninstallString"), quiet=bool(quiet),
                icon=_s(values, "DisplayIcon"), install_date=_s(values, "InstallDate"),
                estimated_kb=int(values.get("EstimatedSize") or 0))
            dedup = app.name.lower() + "|" + app.version
            out.setdefault(dedup, app)
    return sorted(out.values(), key=lambda a: a.name.lower())


# ----------------------------------------------------------------------------- recherche des restes
@dataclass
class Leftover:
    kind: str            # "folder" | "shortcut" | "registry"
    path: str            # chemin de fichier, ou "HIVE\\Sous\\Clé" pour le registre
    hive: str = ""       # pour le registre : "HKCU" | "HKLM" | "HKLM32"
    detail: str = ""


@dataclass
class Leftovers:
    folders: list[Leftover] = field(default_factory=list)
    shortcuts: list[Leftover] = field(default_factory=list)
    registry: list[Leftover] = field(default_factory=list)

    def all(self) -> list[Leftover]:
        return self.folders + self.shortcuts + self.registry


def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


_VERSIONISH = re.compile(r"^(?:v?\d+(?:[._]\d+)*[a-z]?|x64|x86|win32|win64|64bit|32bit|bit|rc\d*|beta|alpha)$", re.I)


def core_name(app: InstalledApp) -> str:
    """Nom du PRODUIT sans version, normalisé (minuscules alphanumériques). '' si trop court (< 5).
    Ex. « Cheat Engine 7.7 » → « cheatengine ». C'est le critère de correspondance FIABLE (contigu)."""
    words = [w for w in re.findall(r"[A-Za-z0-9]+", app.name) if not _VERSIONISH.match(w)]
    key = _norm(" ".join(words))
    return key if len(key) >= 5 else ""


def tokens(app: InstalledApp) -> list[str]:
    """Jetons distinctifs (≥ 6 caractères, hors mots génériques) du nom et de l'éditeur : correspondance
    SECONDAIRE, en plus du nom complet. Les mots courts ou génériques sont écartés (faux positifs)."""
    out: list[str] = []
    seen: set[str] = set()
    for raw in re.findall(r"[A-Za-z0-9]{2,}", f"{app.name} {app.publisher}"):
        t = raw.lower()
        if len(t) >= 6 and t not in _STOP and not t.isdigit() and t not in seen:
            seen.add(t)
            out.append(t)
    return out


def _matches(name: str, core: str, toks: list[str]) -> bool:
    """Correspondance STRICTE : le nom complet du produit (contigu) OU un jeton distinctif long, contenu dans
    le nom du candidat. Plus de correspondance bidirectionnelle sur des mots courts."""
    n = _norm(name)
    if len(n) < 4:
        return False
    if core and core in n:
        return True
    return any(t in n for t in toks)


def _default_file_roots() -> list[Path]:
    roots: list[Path] = []
    for var in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData", "APPDATA", "LOCALAPPDATA"):
        v = os.environ.get(var)
        if v:
            roots.append(Path(v))
    la = os.environ.get("LOCALAPPDATA")
    if la:
        roots.append(Path(la) / "Programs")
    seen, uniq = set(), []
    for r in roots:
        k = str(r).lower()
        if k not in seen:
            seen.add(k)
            uniq.append(r)
    return uniq


def _start_menu_roots() -> list[Path]:
    out = []
    for base in (os.environ.get("APPDATA"), os.environ.get("ProgramData")):
        if base:
            out.append(Path(base) / "Microsoft" / "Windows" / "Start Menu" / "Programs")
    return out


def find_leftovers(app: InstalledApp, file_roots: list[Path] | None = None,
                   reader: RegReader | None = None, start_menu: list[Path] | None = None) -> Leftovers:
    """Restes rattachés au programme : sous-dossiers, raccourcis et clés de registre dont le nom correspond."""
    reader = reader or _winreg_reader
    core = core_name(app)
    toks = tokens(app)
    res = Leftovers()
    seen_dirs: set[str] = set()

    def add_folder(p: Path, detail: str) -> None:
        key = str(p).lower()
        if key in seen_dirs:
            return
        seen_dirs.add(key)
        res.folders.append(Leftover("folder", str(p), detail=detail))

    loc = app.install_location
    if loc and os.path.isdir(loc):
        add_folder(Path(loc), tr("dossier d'installation déclaré"))
    if core or toks:
        for root in (file_roots if file_roots is not None else _default_file_roots()):
            try:
                entries = list(os.scandir(root))
            except OSError:
                continue
            for e in entries:
                if e.is_dir() and _matches(e.name, core, toks):
                    add_folder(Path(e.path), tr("nom correspondant dans {root}", root=root.name))
        # Raccourcis du menu Démarrer
        for sm in (start_menu if start_menu is not None else _start_menu_roots()):
            for dirpath, dirs, files in os.walk(sm):
                for d in list(dirs):
                    if _matches(d, core, toks):
                        res.shortcuts.append(Leftover("shortcut", os.path.join(dirpath, d), detail=tr("dossier de raccourcis")))
                        dirs.remove(d)  # ne pas redescendre : le dossier entier part
                for fn in files:
                    if fn.lower().endswith(".lnk") and _matches(os.path.splitext(fn)[0], core, toks):
                        res.shortcuts.append(Leftover("shortcut", os.path.join(dirpath, fn), detail=tr("raccourci")))
        # Clés de registre : Software\<éditeur ou produit> dans HKCU et HKLM (+ 32 bits)
        for hive in ("HKCU", "HKLM", "HKLM32"):
            _, subs = reader(hive, "SOFTWARE")
            for name in subs:
                if _matches(name, core, toks):
                    res.registry.append(Leftover("registry", f"{hive}\\SOFTWARE\\{name}", hive=hive,
                                                 detail=tr("clé de l'éditeur/produit")))
    # La clé « Uninstall » elle-même (laissée si le désinstalleur a échoué)
    _, subs = reader(app.hive, HIVES[app.hive][1])
    if app.key in subs:
        res.registry.append(Leftover("registry", app.registry_path, hive=app.hive, detail=tr("entrée de désinstallation")))
    return res


# ----------------------------------------------------------------------------- garde-fou de suppression
def _resolved(path: str | os.PathLike) -> Path:
    try:
        return Path(path).resolve()
    except OSError:
        return Path(os.path.abspath(path))


def _protected_roots() -> list[Path]:
    """Racines dont le dossier LUI-MÊME ne doit jamais être supprimé (mais un sous-dossier nommé, oui)."""
    out = []
    for var in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData", "APPDATA", "LOCALAPPDATA"):
        v = os.environ.get(var)
        if v:
            out.append(_resolved(v))
    la = os.environ.get("LOCALAPPDATA")
    if la:
        out.append(_resolved(Path(la) / "Programs"))
    return out


def uninstall_protected_reason(path: str | os.PathLike, data_dir: Path | None = None) -> str | None:
    """Raison de refuser la suppression de ce chemin, ou None. Autorise un SOUS-dossier d'application mais
    jamais une racine, le dossier Windows, un composant Microsoft, ou le dossier de données de l'app."""
    p = _resolved(path)
    if p.parent == p:
        return tr("C'est la racine d'un lecteur.")
    sysroot = os.environ.get("SystemRoot")
    if sysroot:
        sr = _resolved(sysroot)
        if p == sr or sr in p.parents:
            return tr("Dossier Windows protégé.")
    pd = os.environ.get("ProgramData")
    if pd:
        ms = _resolved(Path(pd) / "Microsoft")
        if p == ms or ms in p.parents:
            return tr("Composant Microsoft protégé.")
    for root in _protected_roots():
        if p == root:
            return tr("C'est un dossier racine du système, pas un dossier de programme.")
    if data_dir is not None:
        dd = _resolved(data_dir)
        if p == dd or dd in p.parents or p in dd.parents:
            return tr("Dossier de données de l'application.")
    return None


@dataclass
class RemovalResult:
    removed: list[str] = field(default_factory=list)
    errors: list[tuple] = field(default_factory=list)   # (chemin, message)


def delete_paths(paths: list[str], data_dir: Path | None = None,
                 on_item: Callable[[str], None] | None = None) -> RemovalResult:
    """Suppression réelle (récursive) des dossiers / fichiers, avec garde-fou. EN UTILISATEUR : un reste sous
    Program Files échoue en « accès refusé » si l'application n'est pas administrateur — signalé, pas forcé."""
    res = RemovalResult()
    for raw in paths:
        if on_item:
            on_item(raw)
        reason = uninstall_protected_reason(raw, data_dir)
        if reason:
            res.errors.append((raw, reason))
            continue
        p = Path(raw)
        try:
            if p.is_dir() and not p.is_symlink():
                shutil.rmtree(p)
            elif p.exists():
                p.unlink()
            else:
                continue
            res.removed.append(raw)
        except OSError as exc:
            res.errors.append((raw, _os_error(exc)))
    return res


def _os_error(exc: OSError) -> str:
    if getattr(exc, "winerror", None) in (5,) or isinstance(exc, PermissionError):
        return tr("accès refusé (relancez l'application en administrateur pour ce reste).")
    return str(exc)


def delete_registry_keys(keys: list[tuple]) -> RemovalResult:
    """Supprime des clés de registre (HIVE, sous-chemin) récursivement. HKCU en utilisateur ; HKLM exige
    l'administrateur (sinon « accès refusé », signalé). Chaque clé est revérifiée côté système."""
    import winreg
    res = RemovalResult()
    roots = {"HKCU": winreg.HKEY_CURRENT_USER, "HKLM": winreg.HKEY_LOCAL_MACHINE, "HKLM32": winreg.HKEY_LOCAL_MACHINE}
    for hive, subpath in keys:
        root = roots.get(hive)
        if root is None or not subpath or subpath.count("\\") < 1:
            res.errors.append((f"{hive}\\{subpath}", tr("clé non valide")))
            continue
        access = winreg.KEY_ALL_ACCESS | (winreg.KEY_WOW64_32KEY if hive == "HKLM32" else
                                          winreg.KEY_WOW64_64KEY if hive == "HKLM" else 0)
        try:
            _delete_tree(winreg, root, subpath, access)
            res.removed.append(f"{hive}\\{subpath}")
        except FileNotFoundError:
            res.removed.append(f"{hive}\\{subpath}")  # déjà absente = objectif atteint
        except OSError as exc:
            res.errors.append((f"{hive}\\{subpath}", _os_error(exc)))
    return res


def _delete_tree(winreg, root, subpath: str, access: int) -> None:
    """Supprime une clé et toutes ses sous-clés (DeleteKey échoue si des filles subsistent)."""
    try:
        h = winreg.OpenKey(root, subpath, 0, access)
    except FileNotFoundError:
        return
    with h:
        while True:
            try:
                child = winreg.EnumKey(h, 0)
            except OSError:
                break
            _delete_tree(winreg, root, f"{subpath}\\{child}", access)
    delete = winreg.DeleteKeyEx if hasattr(winreg, "DeleteKeyEx") else None
    if delete is not None:
        delete(root, subpath, access & (winreg.KEY_WOW64_32KEY | winreg.KEY_WOW64_64KEY), 0)
    else:
        winreg.DeleteKey(root, subpath)
