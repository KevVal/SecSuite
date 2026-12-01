"""Services Windows (façon services.msc / onglet « Services » du Gestionnaire des tâches), sans Tk.

Lecture via Win32_Service (CIM) : nom, nom affiché, état, type de démarrage, PID, description. Le
« runner » (commande système) est injectable et le parseur est pur → testables sans Windows.

Démarrer / arrêter / redémarrer un service exige l'administrateur : `control_service` VALIDE le nom
du service (jeu de caractères restreint) et l'action (liste fermée) ; la tâche élevée `service-control`
l'appelle. On ne lance jamais une commande arbitraire."""

from __future__ import annotations

import json
import os
import re
import subprocess
from dataclasses import dataclass
from typing import Callable

_NO_WINDOW = 0x08000000 if os.name == "nt" else 0
Runner = Callable[[list], "tuple[int, str]"]

# Nom de service Windows : lettres/chiffres et quelques signes. VALIDÉ avant toute action élevée.
VALID_NAME = re.compile(r"^[A-Za-z0-9_.\-]{1,256}$")

_STATE = {"Running": "running", "Stopped": "stopped", "Start Pending": "start_pending",
          "Stop Pending": "stop_pending", "Paused": "paused", "Continue Pending": "continue_pending",
          "Pause Pending": "pause_pending"}
_MODE = {"Auto": "auto", "Automatic": "auto", "Manual": "manual", "Disabled": "disabled",
         "Boot": "boot", "System": "system"}

LIST_PS = ("Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | "
           "Select-Object Name,DisplayName,State,StartMode,ProcessId,Description | ConvertTo-Json -Compress")


@dataclass
class ServiceInfo:
    name: str
    display: str
    state: str          # running | stopped | start_pending | … | unknown
    start_mode: str     # auto | manual | disabled | boot | system | unknown
    pid: int
    description: str

    @property
    def running(self) -> bool:
        return self.state == "running"


def _system_runner(args: list) -> "tuple[int, str]":
    r = subprocess.run(args, capture_output=True, text=True, creationflags=_NO_WINDOW, timeout=60,
                       encoding="utf-8", errors="replace")
    return r.returncode, ((r.stdout or "") + (r.stderr or ""))


def _ps(script: str) -> list:
    return ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
            "[Console]::OutputEncoding=[Text.Encoding]::UTF8; " + script]


def parse_services(text: str) -> list[ServiceInfo]:
    """Sortie JSON de Win32_Service → liste de ServiceInfo (triée par nom affiché). Pur, testé."""
    try:
        data = json.loads(text or "null")
    except ValueError:
        return []
    if isinstance(data, dict):
        data = [data]
    out = []
    for r in data or []:
        out.append(ServiceInfo(
            name=str(r.get("Name") or ""),
            display=str(r.get("DisplayName") or r.get("Name") or ""),
            state=_STATE.get(str(r.get("State") or ""), "unknown"),
            start_mode=_MODE.get(str(r.get("StartMode") or ""), "unknown"),
            pid=int(r.get("ProcessId") or 0),
            description=str(r.get("Description") or ""),
        ))
    out.sort(key=lambda s: (s.display or s.name).lower())
    return out


def list_services(runner: Runner | None = None) -> list[ServiceInfo]:
    _, out = (runner or _system_runner)(_ps(LIST_PS))
    return parse_services(out)


def valid_service_name(name: str) -> bool:
    return bool(VALID_NAME.match(name or ""))


def control_service(name: str, action: str, runner: Runner | None = None) -> None:
    """Démarre / arrête / redémarre un service (administrateur requis). Lève ValueError si le nom ou l'action
    est invalide, OSError si la commande échoue. Le nom est VALIDÉ : jamais une commande arbitraire."""
    if action not in ("start", "stop", "restart"):
        raise ValueError("Action de service invalide.")
    if not valid_service_name(name):
        raise ValueError("Nom de service invalide.")
    verb = {"start": "Start-Service", "stop": "Stop-Service", "restart": "Restart-Service"}[action]
    code, out = (runner or _system_runner)(_ps(f"{verb} -Name '{name}' -ErrorAction Stop"))
    if code != 0:
        line = next((l.strip() for l in (out or "").splitlines() if l.strip()), "")
        raise OSError(line or f"{verb} (code {code})")
