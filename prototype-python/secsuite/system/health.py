"""Santé de la suite (sans Tk) : agrège l'état des protections en une liste lisible + un niveau global.

Pure et testable : prend un instantané de faits (booléens/valeurs collectés par l'UI depuis les préférences
et l'état courant) et renvoie des `HealthItem`. Le niveau global est le pire des items. Les prérequis
externes (Npcap, YARA, clés API…) sont fournis séparément par system/prereqs.py et affichés par la page.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..i18n import tr

LEVELS = ("ok", "info", "warn", "danger")

# Libellés des protections : français dans les données, traduits à l'affichage (tr(it.label)).
# Déclarés ici pour que i18n/extract.display_keys les récolte (sinon absents des catalogues).
PROTECTION_LABELS = {
    "realtime": "Protection en temps réel",
    "threat": "Surveillance des menaces réseau",
    "updates": "Mises à jour automatiques",
    "fim": "Intégrité système",
    "defaultdeny": "Zéro Confiance",
    "removable": "Surveillance USB",
    "schedule": "Analyses planifiées",
}


def worse(a: str, b: str) -> str:
    return a if LEVELS.index(a) >= LEVELS.index(b) else b


@dataclass
class HealthFacts:
    realtime: bool = False
    threat_monitor: bool = True
    removable_autoscan: bool = True
    default_deny: bool = False
    schedule_enabled: bool = False
    fim_baseline: bool = False
    auto_update_enabled: bool = True
    auto_update_configured: bool = False
    updates_available: bool = False


@dataclass
class HealthItem:
    key: str
    label: str          # libellé français (traduit à l'affichage)
    status: str         # "ok" | "info" | "warn" | "danger"
    detail: str         # courte explication / conseil
    nav: str = ""       # clé de page à ouvrir pour agir (facultatif)


def _recommended(key: str, label: str, on: bool, nav: str,
                 off_detail: str, on_detail: str, off_status: str = "warn") -> HealthItem:
    """Protection RECOMMANDÉE active : on → ok, off → `off_status` (warn par défaut).
    `off_detail` / `on_detail` sont déjà traduits par l'appelant (tr("…") au point d'appel,
    afin que l'extracteur i18n récolte les littéraux)."""
    if on:
        return HealthItem(key, label, "ok", on_detail, nav)
    return HealthItem(key, label, off_status, off_detail, nav)


def evaluate_protections(f: HealthFacts) -> "list[HealthItem]":
    items: list[HealthItem] = []

    items.append(_recommended(
        "realtime", PROTECTION_LABELS["realtime"], f.realtime, "realtime",
        tr("Désactivée : les nouveaux programmes ne sont pas analysés à leur démarrage."),
        tr("Active : chaque nouveau programme est analysé.")))

    items.append(_recommended(
        "threat", PROTECTION_LABELS["threat"], f.threat_monitor, "threat",
        tr("Désactivée : les attaques réseau ne sont plus détectées."),
        tr("Active : le trafic entrant est surveillé.")))

    # Mises à jour : non configuré (info) < disponible (warn) < désactivé (warn) < à jour (ok).
    if not f.auto_update_configured:
        items.append(HealthItem("updates", PROTECTION_LABELS["updates"], "info",
                                tr("Non configurées pour cette installation."), "updates"))
    elif f.updates_available:
        items.append(HealthItem("updates", PROTECTION_LABELS["updates"], "warn",
                                tr("Une mise à jour est disponible : installez-la."), "updates"))
    elif f.auto_update_enabled:
        items.append(HealthItem("updates", PROTECTION_LABELS["updates"], "ok",
                                tr("Activées : vous recevez les correctifs."), "updates"))
    else:
        items.append(HealthItem("updates", PROTECTION_LABELS["updates"], "warn",
                                tr("Désactivées : vous pourriez manquer des correctifs de sécurité."), "updates"))

    # Protections OPTIONNELLES : désactivé n'est pas un problème (info), activé = ok.
    items.append(HealthItem("fim", PROTECTION_LABELS["fim"],
                            "ok" if f.fim_baseline else "info",
                            tr("Référence établie.") if f.fim_baseline
                            else tr("Aucune référence : établissez-la pour détecter les altérations."), "fim"))
    items.append(HealthItem("defaultdeny", PROTECTION_LABELS["defaultdeny"],
                            "ok" if f.default_deny else "info",
                            tr("Actif : seuls les programmes de confiance sont autorisés.") if f.default_deny
                            else tr("Désactivé (mode avancé)."), "defaultdeny"))
    items.append(HealthItem("removable", PROTECTION_LABELS["removable"],
                            "ok" if f.removable_autoscan else "info",
                            tr("Active : les périphériques sont analysés à l'insertion.") if f.removable_autoscan
                            else tr("Désactivée : les périphériques USB ne sont pas analysés automatiquement."),
                            "scan"))
    items.append(HealthItem("schedule", PROTECTION_LABELS["schedule"],
                            "ok" if f.schedule_enabled else "info",
                            tr("Activées.") if f.schedule_enabled
                            else tr("Désactivées : aucune analyse automatique programmée."), "schedule"))
    return items


def overall(items: "list[HealthItem]") -> str:
    level = "ok"
    for it in items:
        level = worse(it.status, level)
    return level


def summary_counts(items: "list[HealthItem]") -> "dict[str, int]":
    counts = {lv: 0 for lv in LEVELS}
    for it in items:
        counts[it.status] = counts.get(it.status, 0) + 1
    return counts
