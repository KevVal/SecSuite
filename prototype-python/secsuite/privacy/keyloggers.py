"""Détection d'enregistreurs de frappe (keyloggers) parmi les PROCESSUS EN COURS.

Approche réaliste en mode utilisateur : on inspecte l'exécutable de chaque processus et on cherche la
COMBINAISON typique d'un keylogger — lecture du clavier (SetWindowsHookEx bas niveau, GetAsyncKeyState,
GetKeyboardState, RegisterRawInputDevices) ET lecture de la fenêtre active (GetForegroundWindow,
GetWindowText). Une signature numérique valide abaisse la suspicion (raccourcis globaux, jeux, outils
d'accessibilité utilisent aussi ces fonctions).

LIMITE HONNÊTE : ceci DÉTECTE un keylogger probable ; il n'empêche pas la capture. Le chiffrement des frappes
au niveau du pilote (pour neutraliser un keylogger) relève du pilote noyau de la Phase 4. Un keylogger écrit
en .NET, en script, ou chargé comme DLL dans un autre processus peut échapper à cette analyse statique.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable

from ..i18n import tr
from ..scanner.pe import parse_pe, verify_signature

KEY_READ = ("SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState", "GetKeyboardState",
            "RegisterRawInputDevices", "GetRawInputData")
FOREGROUND = ("GetForegroundWindow", "GetWindowTextA", "GetWindowTextW", "GetKeyNameTextA", "GetKeyNameTextW")


@dataclass
class KeyloggerSuspect:
    pid: int
    name: str
    exe: str
    severity: str        # high | medium
    signed: str          # valid | invalid | unsigned | unknown
    apis: list[str]
    reason: str


def inspect_exe(path: str, read_bytes: Callable[[str], bytes] | None = None,
                signer: Callable[[str], str] | None = None) -> tuple[str, list[str], str] | None:
    """(gravité, API détectées, signature) si l'exécutable a un profil de keylogger, sinon None.
    `read_bytes`/`signer` injectables pour les tests."""
    read_bytes = read_bytes or (lambda p: Path(p).read_bytes())
    try:
        data = read_bytes(path)
    except OSError:
        return None
    pe = parse_pe(data)
    if pe is None:
        return None
    keys = pe.imported(*KEY_READ)
    if not keys or not pe.imported(*FOREGROUND):
        return None
    signed = (signer or verify_signature)(path)
    severity = "medium" if signed == "valid" else "high"
    return severity, sorted(keys), signed


def scan_processes(processes: Iterable | None = None, read_bytes: Callable[[str], bytes] | None = None,
                   signer: Callable[[str], str] | None = None, on_progress: Callable[[int, int], None] | None = None
                   ) -> list[KeyloggerSuspect]:
    """Analyse les processus en cours (psutil) et renvoie les suspects. `processes` injectable pour les tests :
    itérable de (pid, name, exe)."""
    rows = list(processes) if processes is not None else _psutil_processes()
    seen: dict[str, tuple] = {}            # exe → (severity, apis, signed) pour ne lire chaque binaire qu'une fois
    out: list[KeyloggerSuspect] = []
    for i, (pid, name, exe) in enumerate(rows):
        if on_progress:
            on_progress(i + 1, len(rows))
        if not exe:
            continue
        key = exe.lower()
        if key not in seen:
            seen[key] = inspect_exe(exe, read_bytes, signer)
        info = seen[key]
        if not info:
            continue
        severity, apis, signed = info
        reason = (tr("Lit le clavier et la fenêtre active ; signé, souvent légitime (raccourcis, jeu).")
                  if severity == "medium" else
                  tr("Lit le clavier et la fenêtre active, sans signature valide : comportement de keylogger."))
        out.append(KeyloggerSuspect(pid, name, exe, severity, signed, apis, reason))
    out.sort(key=lambda s: (s.severity != "high", s.name.lower()))
    return out


def _psutil_processes():
    import psutil
    for p in psutil.process_iter(["pid", "name", "exe"]):
        info = p.info
        yield info.get("pid"), info.get("name") or "", info.get("exe") or ""
