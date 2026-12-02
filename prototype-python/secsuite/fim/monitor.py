"""Instantané d'intégrité, comparaison à la référence et persistance.

Un instantané est un dictionnaire plat {clé_entrée: valeur_texte}. La clé_entrée commence par l'id de
la cible, suivie d'un séparateur et du détail (nom de valeur, sous-clé). La comparaison produit des
`Change` (ajouté / modifié / supprimé) triés par gravité. Référence stockée en JSON dans le dossier de
données. AUCUNE écriture système : le FIM observe, il ne corrige pas.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from ..pcinfo.startup import _winreg_reader   # (hive, subpath) -> (valeurs: dict, sous-clés: list)
from .targets import Target, TARGETS

SEP = "\x1f"   # séparateur d'unité : absent des noms de valeurs/clés réels
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}
SEVERITY_LABELS = {"high": "Critique", "medium": "À vérifier", "low": "Mineur"}

RegReader = Callable[[str, str], "tuple[dict, list]"]
FileReader = Callable[[str], "bytes | None"]


def _fmt(data) -> str:
    """Rend une valeur de registre en texte stable (str, int, octets, REG_MULTI_SZ)."""
    if isinstance(data, bytes):
        return "hex:" + data.hex()
    if isinstance(data, (list, tuple)):
        return "\n".join(str(x) for x in data)
    return str(data)


def _read_file(path: str) -> "bytes | None":
    try:
        with open(path, "rb") as f:
            return f.read()
    except OSError:
        return None


@dataclass
class Change:
    kind: str          # "added" | "removed" | "modified" | "suspect"
    target_id: str
    detail: str        # nom de valeur / sous-clé, ou "" pour une cible simple
    label: str         # libellé français de la cible (traduit à l'affichage)
    severity: str      # "high" | "medium" | "low"
    before: str
    after: str


def take_snapshot(reg_read: RegReader | None = None, read_file: FileReader | None = None,
                  targets: "list[Target] | None" = None) -> "dict[str, str]":
    """Lit l'état courant de toutes les cibles. Lecture seule."""
    reg_read = reg_read or _winreg_reader
    read_file = read_file or _read_file
    targets = TARGETS if targets is None else targets
    snap: dict[str, str] = {}
    for t in targets:
        if t.kind == "reg_values":
            values, _ = reg_read(t.hive, t.path)
            for name, data in values.items():
                snap[f"{t.id}{SEP}{name}"] = _fmt(data)
        elif t.kind == "reg_value":
            values, _ = reg_read(t.hive, t.path)
            if t.name in values:
                snap[t.id] = _fmt(values[t.name])
        elif t.kind == "ifeo":
            _, subs = reg_read(t.hive, t.path)
            for sub in subs:
                vals, _ = reg_read(t.hive, f"{t.path}\\{sub}")
                dbg = vals.get("Debugger")
                if dbg:
                    snap[f"{t.id}{SEP}{sub}"] = _fmt(dbg)
        elif t.kind == "file":
            data = read_file(os.path.expandvars(t.file))
            snap[t.id] = ("sha256:" + hashlib.sha256(data).hexdigest()) if data is not None else "absent"
    return snap


def _catalog(targets: "list[Target] | None") -> "dict[str, Target]":
    return {t.id: t for t in (TARGETS if targets is None else targets)}


def _target_of(entry_key: str) -> str:
    return entry_key.split(SEP, 1)[0]


def _detail_of(entry_key: str) -> str:
    return entry_key.split(SEP, 1)[1] if SEP in entry_key else ""


def _change(kind: str, key: str, before: str, after: str, cat: "dict[str, Target]") -> Change:
    t = cat.get(_target_of(key))
    label = t.label if t else _target_of(key)
    severity = t.severity if t else "medium"
    return Change(kind, _target_of(key), _detail_of(key), label, severity, before, after)


def diff(old: "dict[str, str]", new: "dict[str, str]",
         targets: "list[Target] | None" = None) -> "list[Change]":
    """Écarts entre la référence `old` et l'instantané `new`, triés par gravité puis cible."""
    cat = _catalog(targets)
    out: list[Change] = []
    for key in new.keys() - old.keys():
        out.append(_change("added", key, "", new[key], cat))
    for key in old.keys() - new.keys():
        out.append(_change("removed", key, old[key], "", cat))
    for key in old.keys() & new.keys():
        if old[key] != new[key]:
            out.append(_change("modified", key, old[key], new[key], cat))
    out.sort(key=lambda c: (SEVERITY_ORDER.get(c.severity, 9), c.target_id, c.detail))
    return out


def baseline_warnings(snapshot: "dict[str, str]", targets: "list[Target] | None" = None) -> "list[Change]":
    """Anomalies visibles DÈS la référence : une valeur attendue (ex. Shell = explorer.exe) qui diffère."""
    out: list[Change] = []
    for t in (TARGETS if targets is None else targets):
        if t.kind == "reg_value" and t.expected and t.id in snapshot:
            current = snapshot[t.id]
            if current.strip().lower() != t.expected.strip().lower():
                out.append(Change("suspect", t.id, "", t.label, t.severity, t.expected, current))
    return out


# --------------------------------------------------------------------------- persistance de la référence
def baseline_path() -> Path:
    from .. import config
    return config.data_dir() / "fim-baseline.json"


def save_baseline(snapshot: "dict[str, str]", path: "Path | None" = None) -> None:
    path = path or baseline_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {"version": 1, "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
               "entries": snapshot}
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)   # écriture atomique


def load_baseline(path: "Path | None" = None) -> "dict[str, str] | None":
    path = path or baseline_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    entries = data.get("entries")
    return entries if isinstance(entries, dict) else None


def has_baseline(path: "Path | None" = None) -> bool:
    try:
        return (path or baseline_path()).is_file()
    except OSError:
        return False


def check(reg_read: RegReader | None = None, read_file: FileReader | None = None,
          targets: "list[Target] | None" = None,
          baseline: "dict[str, str] | None" = None) -> "tuple[dict[str, str], list[Change] | None]":
    """Instantané courant + écarts vs référence (None s'il n'existe pas encore de référence)."""
    snap = take_snapshot(reg_read, read_file, targets)
    base = baseline if baseline is not None else load_baseline()
    changes = diff(base, snap, targets) if base is not None else None
    return snap, changes
