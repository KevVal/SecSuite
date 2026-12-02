"""Catalogue des cibles surveillées par le FIM.

Chaque cible vise un point de persistance utilisé par les malwares pour survivre à un redémarrage.
Les libellés sont en français (données) et traduits à l'affichage. Gravité : « high » = détournement
de démarrage très probablement malveillant, « medium » = à vérifier.
"""

from __future__ import annotations

from dataclasses import dataclass, field

# Chemins de registre (sous la ruche indiquée par Target.hive : HKCU / HKLM / HKLM32).
RUN = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUNONCE = r"Software\Microsoft\Windows\CurrentVersion\RunOnce"
POLICIES_RUN = r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"
WINLOGON = r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon"
IFEO = r"Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"


@dataclass(frozen=True)
class Target:
    """Une cible du FIM.

    kind :
      - « reg_values » : toutes les valeurs d'une clé (une valeur ajoutée/retirée/modifiée = un écart) ;
      - « reg_value »  : une valeur nommée précise (name) ; `expected` permet d'avertir dès la référence ;
      - « ifeo »       : sous-clés avec une valeur « Debugger » (détournement d'exécutable) ;
      - « file »       : empreinte SHA-256 d'un fichier (chemin avec variables d'environnement).
    """
    id: str
    kind: str
    label: str
    severity: str = "high"
    hive: str = ""
    path: str = ""
    name: str = ""
    file: str = ""
    expected: str = ""


TARGETS: list[Target] = [
    Target("run-hkcu", "reg_values", "Démarrage automatique (utilisateur)", "high", hive="HKCU", path=RUN),
    Target("run-hklm", "reg_values", "Démarrage automatique (machine)", "high", hive="HKLM", path=RUN),
    Target("run-hklm32", "reg_values", "Démarrage automatique (machine, 32 bits)", "high", hive="HKLM32", path=RUN),
    Target("runonce-hkcu", "reg_values", "Démarrage unique (utilisateur)", "high", hive="HKCU", path=RUNONCE),
    Target("runonce-hklm", "reg_values", "Démarrage unique (machine)", "high", hive="HKLM", path=RUNONCE),
    Target("policies-run-hkcu", "reg_values", "Stratégie de démarrage (utilisateur)", "high", hive="HKCU",
           path=POLICIES_RUN),
    Target("policies-run-hklm", "reg_values", "Stratégie de démarrage (machine)", "high", hive="HKLM",
           path=POLICIES_RUN),
    Target("winlogon-shell", "reg_value", "Shell d'ouverture de session (Winlogon)", "high", hive="HKLM",
           path=WINLOGON, name="Shell", expected="explorer.exe"),
    Target("winlogon-userinit", "reg_value", "Userinit (Winlogon)", "high", hive="HKLM", path=WINLOGON,
           name="Userinit"),
    Target("ifeo", "ifeo", "Détournement d'exécutable (IFEO Debugger)", "high", hive="HKLM", path=IFEO),
    Target("hosts", "file", "Fichier hosts", "medium",
           file=r"%SystemRoot%\System32\drivers\etc\hosts"),
]
