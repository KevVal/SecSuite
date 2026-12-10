"""Rapport de diagnostic ANONYMISÉ (local, hors-ligne, sans Tk).

Construit par ALLOW-LIST : on n'ajoute QUE des champs explicitement autorisés. Tout le reste est
exclu par construction — en particulier les `detail` de `HealthItem` / `prereqs.Status` (qui
peuvent contenir des CHEMINS) et toute info identifiante (nom de machine, utilisateur, HWID, IP,
e-mail). Voir docs/support-remote-access.md §3.A et la règle de confidentialité du dépôt.

Rien n'est transmis automatiquement : l'UI AFFICHE le rapport, l'utilisateur l'envoie à la main.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Mapping

from ..i18n import tr

REPORT_VERSION = 1
REPORT_FORMAT = "secsuite-diagnostic"

# Clés de premier niveau du rapport — figées (vérifiées par test).
TOP_KEYS = ("format", "version", "generated", "app_version", "os", "protections", "components",
            "anomalies")

# Champs OS autorisés. JAMAIS : hostname / node (nom de machine), user, serial, uuid, mac, ip.
_OS_FIELDS = ("system", "release", "build", "edition", "display_version")


@dataclass
class Anomaly:
    """Anomalie récente, réduite à ce qui est non identifiant : un TYPE, une gravité, un compte.
    Jamais de chemin de fichier, d'URL, d'IP ni de nom de processus personnel."""
    kind: str          # type générique (ex. "menace_reseau", "comportement", "integrite")
    severity: str      # "info" | "warn" | "danger"
    count: int = 1


# ------------------------------------------------------------------ construction (allow-list)
def _os_section(os_info: Mapping) -> "dict[str, str]":
    """Ne retient QUE les champs autorisés et non vides ; tout champ supplémentaire est écarté."""
    return {k: str(os_info[k]) for k in _OS_FIELDS if os_info.get(k)}


def _protection(item) -> "dict[str, str]":
    # key + label (identifiant français) + status. On N'INCLUT PAS item.detail ni item.nav.
    return {"key": item.key, "label": item.label, "status": item.status}


def _component(status) -> "dict[str, str]":
    # key + state seulement. On N'INCLUT PAS status.detail (peut contenir un CHEMIN) ni le nom.
    return {"key": status.prereq.key, "state": status.state}


def _anomaly(a: Anomaly) -> "dict[str, object]":
    return {"kind": a.kind, "severity": a.severity, "count": int(a.count)}


def build_report(*, app_version: str, os_info: Mapping, health_items, prereq_statuses,
                 anomalies=(), now: datetime | None = None) -> dict:
    """Assemble le rapport à partir de faits DÉJÀ collectés ailleurs (pur, testable).

    `health_items` = system.health.HealthItem ; `prereq_statuses` = system.prereqs.Status ;
    `anomalies` = liste d'`Anomaly`. Aucun de leurs champs « detail » n'entre dans le rapport.
    """
    moment = (now or datetime.now(timezone.utc)).replace(microsecond=0)
    return {
        "format": REPORT_FORMAT,
        "version": REPORT_VERSION,
        "generated": moment.isoformat(),
        "app_version": str(app_version),
        "os": _os_section(os_info),
        "protections": [_protection(it) for it in health_items],
        "components": [_component(s) for s in prereq_statuses],
        "anomalies": [_anomaly(a) for a in anomalies],
    }


def to_json(report: Mapping) -> str:
    return json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True)


# ------------------------------------------------------------------ collecte OS (impur, sans Tk)
def collect_os() -> "dict[str, str]":
    """Édition/build de Windows, SANS rien d'identifiant (pas de nom de machine ni d'utilisateur)."""
    import platform
    info: "dict[str, str]" = {
        "system": platform.system(),
        "release": platform.release(),
        "build": platform.version(),
    }
    if os.name == "nt":
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as key:
                for value, dest in (("EditionID", "edition"), ("DisplayVersion", "display_version")):
                    try:
                        info[dest] = str(winreg.QueryValueEx(key, value)[0])
                    except OSError:
                        pass
        except OSError:
            pass
    # On ne garde que les champs autorisés (barrière finale).
    return {k: v for k, v in info.items() if k in _OS_FIELDS and v}


# ------------------------------------------------------------------ rendu lisible (traduit)
def _status_label(status: str) -> str:
    return {
        "ok": tr("OK"),
        "info": tr("À vérifier"),
        "warn": tr("À activer"),
        "danger": tr("Problème"),
    }.get(status, status)


def _state_label(state: str) -> str:
    return {
        "found": tr("Installé"),
        "missing": tr("Manquant"),
        "optional": tr("Facultatif, non installé"),
    }.get(state, state)


def _severity_label(severity: str) -> str:
    return {
        "info": tr("Information"),
        "warn": tr("Avertissement"),
        "danger": tr("Critique"),
    }.get(severity, severity)


def render_text(report: Mapping, component_names: "Mapping[str, str] | None" = None) -> str:
    """Version lisible (langue courante). `component_names` = {clé prérequis: nom} pour l'affichage ;
    à défaut, la clé est montrée telle quelle."""
    names = component_names or {}
    lines: list[str] = []
    lines.append(tr("Rapport de diagnostic — SecSuite {v}", v=report.get("app_version", "?")))
    osd = report.get("os", {})
    osline = " ".join(str(osd[k]) for k in _OS_FIELDS if osd.get(k))
    lines.append(tr("Système : {os}", os=osline or tr("inconnu")))
    lines.append(tr("Généré : {t}", t=report.get("generated", "")))
    lines.append("")

    lines.append(tr("Protections :"))
    for p in report.get("protections", []):
        lines.append("  [" + _status_label(p.get("status", "")) + "] " + tr(p.get("label", "")))

    lines.append("")
    lines.append(tr("Composants externes :"))
    for c in report.get("components", []):
        key = c.get("key", "")
        lines.append("  [" + _state_label(c.get("state", "")) + "] " + str(names.get(key, key)))

    lines.append("")
    lines.append(tr("Anomalies récentes :"))
    anomalies = report.get("anomalies", [])
    if not anomalies:
        lines.append("  " + tr("Aucune anomalie enregistrée."))
    else:
        for a in anomalies:
            lines.append("  " + tr("{n}× {kind} ({sev})", n=a.get("count", 1), kind=a.get("kind", "?"),
                                   sev=_severity_label(a.get("severity", ""))))
    return "\n".join(lines)
