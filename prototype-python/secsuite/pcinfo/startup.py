"""Applications de démarrage (façon onglet « Démarrage » du Gestionnaire des tâches), sans Tk.

Sources : clés `Run` du registre (HKCU, HKLM, HKLM 32 bits) et dossiers « Démarrage » (utilisateur et
commun). L'état activé / désactivé vient des clés `StartupApproved` — EXACTEMENT le mécanisme du
Gestionnaire des tâches, donc réversible.

Désactiver / réactiver une entrée UTILISATEUR (HKCU, dossier de l'utilisateur) se fait sans droits ;
les entrées MACHINE (HKLM, dossier commun) exigent l'administrateur. Lecteur et écrivain de registre,
et liste des dossiers, sont injectables → testables sans toucher au vrai registre."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

RUN_PATH = r"Software\Microsoft\Windows\CurrentVersion\Run"
APPROVED_RUN = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"
APPROVED_FOLDER = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder"

RegReader = Callable[[str, str], "tuple[dict, list]"]           # (hive, subpath) -> (valeurs, sous-clés)
RegWriter = Callable[[str, str, str, bytes], None]             # (hive, subpath, name, value_bytes)


@dataclass
class StartupEntry:
    name: str
    command: str
    location: str      # libellé lisible (affiché)
    scope: str         # "user" | "machine"
    source: str        # "registry" | "folder"
    hive: str          # HKCU | HKLM | HKLM32
    enabled: bool

    @property
    def approved_key(self) -> str:
        """Nom de valeur dans StartupApproved : la valeur Run pour le registre, le fichier .lnk pour un dossier."""
        return self.name if self.source == "registry" else Path(self.command).name


def _enabled_from_approved(value) -> bool:
    """StartupApproved : 1er octet PAIR = activé, IMPAIR = désactivé ; valeur absente = activé (défaut Windows)."""
    if not value:
        return True
    try:
        return not (value[0] & 1)
    except (TypeError, IndexError):
        return True


def _default_folders() -> list:
    out = []
    appdata = os.environ.get("APPDATA")
    if appdata:
        out.append((Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup", "user", "HKCU"))
    pd = os.environ.get("ProgramData")
    if pd:
        out.append((Path(pd) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup", "machine", "HKLM"))
    return out


def _scan_folder(base: Path) -> list:
    try:
        return [p for p in base.iterdir() if p.is_file() and p.name.lower() != "desktop.ini"]
    except OSError:
        return []


def list_startup(reg_read: RegReader | None = None, folders: list | None = None) -> list[StartupEntry]:
    """Entrées de démarrage (registre Run + dossiers Démarrage), avec leur état activé/désactivé."""
    reg_read = reg_read or _winreg_reader
    out: list[StartupEntry] = []
    for hive, scope, loc in (("HKCU", "user", "HKCU\\…\\Run"), ("HKLM", "machine", "HKLM\\…\\Run"),
                             ("HKLM32", "machine", "HKLM\\…\\Run (32 bits)")):
        values, _ = reg_read(hive, RUN_PATH)
        approved, _ = reg_read(hive, APPROVED_RUN)
        for name, cmd in values.items():
            out.append(StartupEntry(name, str(cmd), loc, scope, "registry", hive,
                                    _enabled_from_approved(approved.get(name))))
    for base, scope, hive in (folders if folders is not None else _default_folders()):
        approved, _ = reg_read(hive, APPROVED_FOLDER)
        label = "Dossier Démarrage" if scope == "user" else "Dossier Démarrage (commun)"
        for path in _scan_folder(Path(base)):
            out.append(StartupEntry(path.stem, str(path), label, scope, "folder", hive,
                                    _enabled_from_approved(approved.get(path.name))))
    out.sort(key=lambda e: e.name.lower())
    return out


def set_enabled(entry: StartupEntry, enabled: bool, write: RegWriter | None = None) -> None:
    """Active / désactive une entrée via StartupApproved (réversible). HKCU : sans droits ; HKLM : administrateur
    requis (lève PermissionError sinon)."""
    sub = APPROVED_RUN if entry.source == "registry" else APPROVED_FOLDER
    value = bytes([0x02 if enabled else 0x03] + [0] * 11)   # 12 octets ; octet 0 : 02 = activé, 03 = désactivé
    (write or _winreg_writer)(entry.hive, sub, entry.approved_key, value)


# ----------------------------------------------------------------------------- winreg (défaut)
def _winreg_handles(hive: str):
    import winreg
    root = winreg.HKEY_CURRENT_USER if hive == "HKCU" else winreg.HKEY_LOCAL_MACHINE
    flag = winreg.KEY_WOW64_32KEY if hive == "HKLM32" else (winreg.KEY_WOW64_64KEY if hive == "HKLM" else 0)
    return winreg, root, flag


def _winreg_reader(hive: str, subpath: str) -> "tuple[dict, list]":
    winreg, root, flag = _winreg_handles(hive)
    try:
        h = winreg.OpenKey(root, subpath, 0, winreg.KEY_READ | flag)
    except OSError:
        return {}, []
    values, subs = {}, []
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


def _winreg_writer(hive: str, subpath: str, name: str, value: bytes) -> None:
    winreg, root, flag = _winreg_handles(hive)
    key = winreg.CreateKeyEx(root, subpath, 0, winreg.KEY_SET_VALUE | flag)
    with key:
        winreg.SetValueEx(key, name, 0, winreg.REG_BINARY, value)
