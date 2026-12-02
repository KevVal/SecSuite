"""Moniteur d'intégrité système (FIM — File Integrity Monitoring).

Surveille les points de PERSISTANCE classiques de Windows (clés de registre de démarrage automatique,
Winlogon, détournement d'exécutable IFEO, fichier hosts) et signale toute altération silencieuse par
rapport à une RÉFÉRENCE établie par l'utilisateur. Lecture seule : le FIM ne modifie jamais le registre
ni les fichiers. Logique sans Tk, lecteur de registre injectable → testable sans toucher au vrai registre.
"""

from .targets import Target, TARGETS
from .monitor import (Change, take_snapshot, diff, baseline_warnings, check, save_baseline, load_baseline,
                      has_baseline, baseline_path, SEVERITY_LABELS)

__all__ = ["Target", "TARGETS", "Change", "take_snapshot", "diff", "baseline_warnings", "check",
           "save_baseline", "load_baseline", "has_baseline", "baseline_path", "SEVERITY_LABELS"]
