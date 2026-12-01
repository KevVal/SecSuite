"""Blocage webcam / micro via le magasin de consentement (HKCU, SANS administrateur, réversible).

Poser `Value = Deny` au niveau global d'une catégorie coupe l'accès pour TOUTES les applications respectant
le système de permissions de Windows (applications du Store et applications classiques modernes). Au niveau
d'une application, on bloque juste celle-ci.

LIMITE HONNÊTE (affichée à l'utilisateur) : une application ancienne ou malveillante peut ouvrir la caméra /
le micro directement (DirectShow / Media Foundation) en ignorant ce réglage. Le blocage SÛR est de désactiver
le périphérique dans le Gestionnaire de périphériques (administrateur) — prévu comme option renforcée.
"""

from __future__ import annotations

from typing import Callable

from ..i18n import tr
from .devices import CONSENT_BASE, KINDS

ALLOW, DENY, PROMPT = "Allow", "Deny", "Prompt"
# writer(path, name, value) écrit une valeur REG_SZ ; reader(path, name) la lit (None si absente)
Writer = Callable[[str, str, str], None]
Reader = Callable[[str, str], "str | None"]


class ConsentError(Exception):
    pass


def _check_kind(kind: str) -> None:
    if kind not in KINDS:
        raise ConsentError(tr("Type de périphérique inconnu."))


def set_global_access(kind: str, allow: bool, write: Writer | None = None) -> str:
    """Autorise (Allow) ou bloque (Deny) la catégorie entière pour l'utilisateur courant. Renvoie la valeur posée."""
    _check_kind(kind)
    value = ALLOW if allow else DENY
    (write or _winreg_writer)(f"{CONSENT_BASE}\\{kind}", "Value", value)
    return value


def set_app_access(kind: str, app_id: str, allow: bool, packaged: bool = True, write: Writer | None = None) -> str:
    """Autorise ou bloque UNE application (sous-clé du magasin). Renvoie la valeur posée."""
    _check_kind(kind)
    if not app_id or "\\" in app_id or "/" in app_id:
        raise ConsentError(tr("Identifiant d'application invalide."))
    base = f"{CONSENT_BASE}\\{kind}" + ("" if packaged else "\\NonPackaged")
    value = ALLOW if allow else DENY
    (write or _winreg_writer)(f"{base}\\{app_id}", "Value", value)
    return value


def global_value(kind: str, read: Reader | None = None) -> str:
    _check_kind(kind)
    return (read or _winreg_reader)(f"{CONSENT_BASE}\\{kind}", "Value") or PROMPT


def _winreg_writer(path: str, name: str, value: str) -> None:
    import winreg
    try:
        key = winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_SET_VALUE)
    except OSError as exc:
        raise ConsentError(str(exc)) from exc
    with key:
        winreg.SetValueEx(key, name, 0, winreg.REG_SZ, value)


def _winreg_reader(path: str, name: str) -> str | None:
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path) as h:
            v, _ = winreg.QueryValueEx(h, name)
            return str(v)
    except OSError:
        return None
