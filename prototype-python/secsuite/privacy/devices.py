"""Accès webcam et micro : lecture du « magasin de consentement » de Windows (CapabilityAccessManager).

Windows note, par application, l'autorisation (Allow / Deny / Prompt) et les horodatages du DERNIER usage
(LastUsedTimeStart / LastUsedTimeStop, en FILETIME). Quand une application utilise la caméra ou le micro,
LastUsedTimeStart est renseigné et LastUsedTimeStop vaut 0 : c'est ainsi que Windows affiche son témoin
« caméra en cours d'utilisation ». On lit la même source, SANS rien modifier.

Clés : HKCU\\…\\ConsentStore\\{webcam,microphone}\\<app> (applications du Store) et
       HKCU\\…\\ConsentStore\\{webcam,microphone}\\NonPackaged\\<chemin encodé> (applications classiques).
Le lecteur de registre est injectable (tests sans Windows).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

CONSENT_BASE = r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore"
KINDS = ("webcam", "microphone")
# (valeurs du registre, sous-clés) d'un chemin HKCU
RegReader = Callable[[str], "tuple[dict, list[str]]"]


@dataclass
class DeviceAccess:
    kind: str            # webcam | microphone
    app_id: str          # identifiant brut (famille de paquet, ou chemin encodé NonPackaged)
    display: str         # nom lisible
    value: str           # Allow | Deny | Prompt | (vide)
    last_start: float | None   # epoch, ou None
    last_stop: float | None
    packaged: bool

    @property
    def in_use(self) -> bool:
        return self.last_start is not None and not self.last_stop

    @property
    def last_used(self) -> float | None:
        return self.last_start


def filetime_to_epoch(ft) -> float | None:
    """FILETIME (100 ns depuis 1601) → epoch Unix. 0 ou invalide → None."""
    try:
        ft = int(ft)
    except (TypeError, ValueError):
        return None
    if ft <= 0:
        return None
    return ft / 1e7 - 11_644_473_600


def decode_nonpackaged(name: str) -> str:
    """Nom de sous-clé NonPackaged → chemin de l'exécutable (« # » code le séparateur)."""
    return name.replace("#", "\\")


def display_name(app_id: str, packaged: bool) -> str:
    if packaged:
        base = app_id.split("_", 1)[0]          # retire le hash d'éditeur (…_8wekyb3d8bbwe)
        return base.rsplit(".", 1)[-1] if "." in base else base
    path = decode_nonpackaged(app_id)
    return path.rsplit("\\", 1)[-1] or path


def _entry(kind: str, name: str, values: dict, packaged: bool) -> DeviceAccess:
    return DeviceAccess(
        kind=kind,
        app_id=name,
        display=display_name(name, packaged),
        value=str(values.get("Value") or ""),
        last_start=filetime_to_epoch(values.get("LastUsedTimeStart")),
        last_stop=filetime_to_epoch(values.get("LastUsedTimeStop")),
        packaged=packaged,
    )


def read_access(kind: str, read: RegReader | None = None, used_only: bool = False) -> list[DeviceAccess]:
    """Liste des applications connues du magasin de consentement pour « webcam » ou « microphone »."""
    read = read or _winreg_reader
    out: list[DeviceAccess] = []
    base = f"{CONSENT_BASE}\\{kind}"
    values, subs = read(base)
    for name in subs:
        if name.lower() == "nonpackaged":
            np_base = f"{base}\\NonPackaged"
            _, np_subs = read(np_base)
            for np in np_subs:
                v, _ = read(f"{np_base}\\{np}")
                out.append(_entry(kind, np, v, packaged=False))
        else:
            v, _ = read(f"{base}\\{name}")
            out.append(_entry(kind, name, v, packaged=True))
    if used_only:
        out = [a for a in out if a.last_start is not None]
    out.sort(key=lambda a: (not a.in_use, -(a.last_start or 0), a.display.lower()))
    return out


def in_use_now(read: RegReader | None = None) -> list[DeviceAccess]:
    return [a for k in KINDS for a in read_access(k, read) if a.in_use]


def usage_recorded(rows: list[DeviceAccess]) -> bool:
    """Windows enregistre-t-il l'historique d'usage pour cette catégorie ? (Certaines versions ne le font pas
    pour la caméra : on évite alors d'afficher « Jamais utilisé » à tort.)"""
    return any(a.last_start is not None for a in rows)


def _winreg_reader(path: str) -> tuple[dict, list[str]]:
    import winreg
    try:
        h = winreg.OpenKey(winreg.HKEY_CURRENT_USER, path)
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
