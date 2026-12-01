"""Traductions de l'interface.

Principe : le texte français EST la clé. Le code écrit tr("Coffre-fort") ; chaque langue a un fichier
locales/<code>.json {texte français: traduction}. Une traduction absente retombe sur l'anglais puis
sur le français : l'interface ne casse jamais, elle affiche au pire le texte d'origine.
Les mêmes fichiers JSON serviront à la future interface Tauri/React (i18next accepte ce format).

Paramètres nommés : tr("{n} capteur(s)", n=3) — chaque traduction doit garder les mêmes {noms}.
"""

from __future__ import annotations

import json
import locale
import os
from pathlib import Path

SOURCE = "fr"
FALLBACK = "en"
LOCALES_DIR = Path(__file__).resolve().parent / "locales"

# code → nom affiché dans sa propre langue (ordre du sélecteur)
LANGUAGES = {
    "en": "English",
    "zh": "中文（简体）",
    "es": "Español",
    "fr": "Français",
    "pt": "Português",
    "ru": "Русский",
    "de": "Deutsch",
    "ja": "日本語",
}
# Préparées mais désactivées : écriture de droite à gauche, mal gérée par Tkinter (prévues pour Tauri)
RTL_PENDING = {"ar": "العربية"}

_current = SOURCE
_catalogs: dict[str, dict[str, str]] = {}


def _catalog(code: str) -> dict[str, str]:
    if code not in _catalogs:
        try:
            _catalogs[code] = json.loads((LOCALES_DIR / f"{code}.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            _catalogs[code] = {}
    return _catalogs[code]


def tr(text: str, /, **kw) -> str:
    """Traduit `text` (français) dans la langue courante, puis remplit les {paramètres}.

    `text` est positionnel uniquement : un paramètre de gabarit peut lui-même s'appeler {text}."""
    out = text
    if _current != SOURCE:
        core = text.strip()  # « (masqué) » et non «   (masqué) » : la mise en page reste dans le code
        if core:
            lead, trail = text[:len(text) - len(text.lstrip())], text[len(text.rstrip()):]
            found = _catalog(_current).get(core) or _catalog(FALLBACK).get(core)
            if found:
                out = lead + found + trail
    if kw:
        try:
            return out.format(**kw)
        except (KeyError, IndexError, ValueError):
            return text.format(**kw)  # traduction défectueuse : on garde l'original
    return out


def current() -> str:
    return _current


def set_language(code: str) -> str:
    """Active une langue ("auto" = langue de Windows). Retourne le code réellement utilisé."""
    global _current
    _current = resolve(code)
    return _current


# --- Détection de la langue du système -----------------------------------------------------------
def system_languages() -> list[str]:
    """Langues préférées de l'utilisateur, par ordre (ex. ["ar-TN", "fr-FR", "en-US"])."""
    langs: list[str] = []
    if os.name == "nt":
        try:
            import ctypes
            from ctypes import wintypes
            k32 = ctypes.windll.kernel32
            num, size = wintypes.ULONG(), wintypes.ULONG(0)
            MUI_LANGUAGE_NAME = 0x8
            if k32.GetUserPreferredUILanguages(MUI_LANGUAGE_NAME, ctypes.byref(num), None, ctypes.byref(size)):
                buf = ctypes.create_unicode_buffer(size.value)
                if k32.GetUserPreferredUILanguages(MUI_LANGUAGE_NAME, ctypes.byref(num), buf, ctypes.byref(size)):
                    langs = [x for x in ctypes.wstring_at(buf, size.value).split("\0") if x]
        except (OSError, AttributeError):
            pass
    if not langs:
        for var in ("LC_ALL", "LC_MESSAGES", "LANG"):
            if os.environ.get(var):
                langs.append(os.environ[var].split(".")[0])
        try:
            loc = locale.getlocale()[0]
            if loc:
                langs.append(loc)
        except ValueError:
            pass
    return langs


def match(tags: list[str]) -> str:
    """Première langue disponible parmi `tags` (« pt-BR » → pt, « zh-Hant-TW » → zh), sinon l'anglais."""
    for tag in tags:
        base = tag.replace("_", "-").split("-")[0].lower()
        if base in LANGUAGES:
            return base
    return FALLBACK


def resolve(code: str | None) -> str:
    if code and code in LANGUAGES:
        return code
    return match(system_languages())


def saved_choice() -> str:
    """Choix enregistré (« auto » ou un code). SECSUITE_LANG le remplace (tests, captures d'écran)."""
    env = os.environ.get("SECSUITE_LANG")
    if env:
        return env
    try:
        from .. import config
        data = json.loads((config.data_dir() / "ui_state.json").read_text(encoding="utf-8"))
        return str(data.get("prefs", {}).get("language") or "auto")
    except (OSError, ValueError, AttributeError):
        return "auto"


# Langue appliquée dès l'import : des textes de l'interface sont calculés au chargement des modules.
_current = resolve(saved_choice())
