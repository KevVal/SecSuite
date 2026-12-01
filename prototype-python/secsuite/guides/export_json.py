"""Exporte le contenu des fiches matérielles (`HARDWARE`) en JSON pour l'interface Tauri.

Source UNIQUE = ce module Python ; le JSON est régénéré, jamais édité à la main :

    python -m secsuite.guides.export_json

Écrit `desktop-ui/src/data/hardware.json`. Les chaînes restent en français (= clés de traduction, déjà
présentes dans les catalogues i18n partagés). Les tuples deviennent des tableaux.
"""

from __future__ import annotations

import json
from pathlib import Path

from .hardware import HARDWARE

# Ordre et clés d'ancrage 3D : le schéma Tauri place chaque composant sur la carte mère (voir Guides.tsx).
ORDER = ["cpu", "motherboard", "ram", "gpu", "storage", "psu", "cooling", "case"]


def build() -> dict:
    out = {}
    for key in ORDER:
        info = HARDWARE[key]
        out[key] = {
            "name": info["name"],
            "summary": info["summary"],
            "sections": [[title, list(bullets)] for title, bullets in info["sections"]],
            "table": None if not info["table"] else [info["table"][0], list(info["table"][1]),
                                                     [list(r) for r in info["table"][2]]],
        }
    return out


def main() -> None:
    repo = Path(__file__).resolve().parents[3]           # …/Mon_AV
    dest = repo / "desktop-ui" / "src" / "data" / "hardware.json"
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(build(), ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(f"écrit : {dest}")


if __name__ == "__main__":
    main()
