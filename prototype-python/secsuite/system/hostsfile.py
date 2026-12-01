"""Lecture / écriture du fichier hosts de Windows (`C:\\Windows\\System32\\drivers\\etc\\hosts`).

Le fichier hosts fait correspondre un nom de domaine à une adresse IP AVANT toute requête DNS : il sert à
bloquer un domaine (→ 0.0.0.0) ou à forcer une adresse. Il se trouve dans System32 : sa modification exige
l'administrateur.

Sécurité : l'écriture passe par la tâche élevée `write-hosts` (system/elevated.py) qui appelle `write_hosts`
avec le contenu, mais écrit TOUJOURS à ce chemin FIXE (jamais un chemin reçu de l'interface). La lecture se
fait en utilisateur. `path` n'est paramétrable que pour les tests (jamais exposé à l'interface)."""

from __future__ import annotations

import os
from pathlib import Path

MAX_SIZE = 1_000_000   # 1 Mo : un fichier hosts normal fait quelques kilo-octets


def hosts_path() -> Path:
    root = os.environ.get("SystemRoot", r"C:\Windows")
    return Path(root) / "System32" / "drivers" / "etc" / "hosts"


def read_hosts(path: str | os.PathLike | None = None) -> str:
    """Contenu du fichier hosts (chaîne vide s'il est absent)."""
    p = Path(path) if path is not None else hosts_path()
    try:
        return p.read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return ""


def write_hosts(content: str, path: str | os.PathLike | None = None) -> None:
    """Écrit le fichier hosts (fins de ligne CRLF, UTF-8 sans BOM). Lève ValueError si le contenu est
    invalide (type ou taille). Le chemin par défaut est le hosts système ; `path` ne sert qu'aux tests."""
    if not isinstance(content, str):
        raise ValueError("Contenu du fichier hosts invalide.")
    if len(content.encode("utf-8", "replace")) > MAX_SIZE:
        raise ValueError("Fichier hosts trop volumineux.")
    normalized = content.replace("\r\n", "\n").replace("\r", "\n").replace("\n", "\r\n")
    p = Path(path) if path is not None else hosts_path()
    p.write_text(normalized, encoding="utf-8", newline="")
