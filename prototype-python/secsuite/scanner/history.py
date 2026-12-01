"""Historique des rapports d'analyse : modèle de rapport, sauvegarde (JSON dans data_dir/reports), liste,
chargement et FORMATAGE STRICT selon le cahier des charges.

Un rapport = en-tête (date/heure + disques analysés) puis, pour chaque menace, une ligne :
    [chemin complet] [ACTION EFFECTUÉE] [TYPE DE MENACE] — [information comportementale]

Aucune dépendance Tkinter : entièrement testable. Les libellés fixes passent par tr() (traduits à l'affichage) ;
le type de menace et l'information viennent de l'analyse (données, laissées telles quelles).
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path

from ..i18n import tr

# Action effectuée sur une menace : clé stable (stockée) → libellé français (clé tr, traduit à l'affichage).
ACTION_LABELS = {
    "quarantined": "MIS EN QUARANTAINE",
    "deleted": "SUPPRIMÉ",
    "blocked": "BLOQUÉ",
    "detected": "DÉTECTÉ",
    "ignored": "IGNORÉ",
    "error": "ERREUR",
}


@dataclass
class ThreatEntry:
    path: str
    action: str = "detected"       # clé de ACTION_LABELS
    threat_type: str = ""          # ex. « Keylogger » (déjà lisible ; donnée d'analyse)
    info: str = ""                 # information comportementale (ex. « Envoie des données vers 1.2.3.4 »)


@dataclass
class ScanReport:
    started: float                                  # epoch du début d'analyse
    disks: list[str] = field(default_factory=list)  # ex. ["C:/", "D:/"]
    kind: str = ""                                  # rapide / complète / dossier…
    files_scanned: int = 0
    duration: float = 0.0                           # secondes
    threats: list[ThreatEntry] = field(default_factory=list)
    rebooted: bool = False                          # un redémarrage a-t-il suivi l'analyse ?

    @property
    def when(self) -> datetime:
        return datetime.fromtimestamp(self.started)

    @property
    def threat_count(self) -> int:
        return len(self.threats)

    def header(self) -> str:
        """« Analyse du JJ/MM/AAAA à HH:MM | Disques : C:/, D:/ »."""
        dt = self.when
        disks = ", ".join(self.disks) if self.disks else tr("tous les disques")
        return (tr("Analyse du {date} à {time}", date=dt.strftime("%d/%m/%Y"), time=dt.strftime("%H:%M"))
                + " | " + tr("Disques : {disks}", disks=disks))

    def threat_lines(self) -> list[str]:
        """Une ligne par menace, au format « chemin [ACTION] [TYPE] — info »."""
        out = []
        for t in self.threats:
            action = tr(ACTION_LABELS.get(t.action, ACTION_LABELS["detected"]))
            typ = t.threat_type or tr("Menace")
            line = f"{t.path} [{action}] [{typ}]"
            if t.info:
                line += f" — {t.info}"
            out.append(line)
        return out

    def to_text(self) -> str:
        lines = [self.header(), ""]
        lines += self.threat_lines() if self.threats else [tr("Aucune menace détectée.")]
        return "\n".join(lines)


@dataclass
class ReportMeta:
    path: Path
    started: float
    threats: int

    @property
    def when(self) -> datetime:
        return datetime.fromtimestamp(self.started)

    def label(self) -> str:
        dt = self.when
        return tr("Analyse du {date} à {time}", date=dt.strftime("%d/%m/%Y"), time=dt.strftime("%H:%M"))


def _report_from_dict(d: dict) -> ScanReport:
    threats = [ThreatEntry(path=str(t.get("path", "")), action=str(t.get("action", "detected")),
                           threat_type=str(t.get("threat_type", "")), info=str(t.get("info", "")))
               for t in d.get("threats", [])]
    return ScanReport(started=float(d.get("started", 0.0)), disks=[str(x) for x in d.get("disks", [])],
                      kind=str(d.get("kind", "")), files_scanned=int(d.get("files_scanned", 0)),
                      duration=float(d.get("duration", 0.0)), threats=threats, rebooted=bool(d.get("rebooted", False)))


def save(report: ScanReport, reports_dir: str | Path) -> Path:
    """Écrit le rapport dans `reports_dir/scan-AAAAmmjj-HHMMSS.json` (suffixe -N en cas de collision)."""
    d = Path(reports_dir)
    d.mkdir(parents=True, exist_ok=True)
    base = datetime.fromtimestamp(report.started).strftime("scan-%Y%m%d-%H%M%S")
    path = d / f"{base}.json"
    i = 1
    while path.exists():
        path = d / f"{base}-{i}.json"
        i += 1
    path.write_text(json.dumps(asdict(report), ensure_ascii=False, indent=1), encoding="utf-8")
    return path


def list_reports(reports_dir: str | Path) -> list[ReportMeta]:
    """Rapports présents, du plus récent au plus ancien (métadonnées seules, lecture légère)."""
    d = Path(reports_dir)
    if not d.is_dir():
        return []
    metas: list[ReportMeta] = []
    for p in d.glob("scan-*.json"):
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        metas.append(ReportMeta(p, float(data.get("started", 0.0)), len(data.get("threats", []))))
    metas.sort(key=lambda m: m.started, reverse=True)
    return metas


def load(path: str | Path) -> ScanReport:
    return _report_from_dict(json.loads(Path(path).read_text(encoding="utf-8")))


def has_any(reports_dir: str | Path) -> bool:
    return bool(list_reports(reports_dir))
