"""Lancement de l'interface à l'ouverture de session Windows.

Par défaut : clé Run de l'utilisateur (HKCU\\...\\Run), droits normaux (CLAUDE.md §5.2), même si
l'activation a été faite depuis une session élevée.
Exception choisie par l'utilisateur (option « Toujours lancer en administrateur », désactivée par
défaut) : tâche planifiée « à l'ouverture de session, privilèges les plus élevés », limitée à
l'utilisateur courant, sans invite UAC au démarrage. Sa création exige l'administrateur (tâche
« autostart-admin-on » de system/elevated.py) ; la commande lancée est calculée ici, jamais reçue.
Le futur core-engine, lui, sera un service Windows démarré avant l'ouverture de session.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Callable
from xml.sax.saxutils import escape

RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
VALUE_NAME = "SecuritySuiteAIO"
TASK_NAME = "SecuritySuiteAIO (administrateur)"
_NO_WINDOW = 0x08000000 if os.name == "nt" else 0
MINIMIZED_FLAG = "--minimized"

try:
    import winreg
except ImportError:  # pragma: no cover - hors Windows
    winreg = None


def launch_command(script: Path | None = None, python: Path | None = None) -> str:
    """Commande enregistrée au démarrage de session (sans console)."""
    if getattr(sys, "frozen", False):
        return f'"{Path(sys.executable)}" {MINIMIZED_FLAG}'
    script = Path(script or Path(__file__).resolve().parents[2] / "run_gui.py")
    python = Path(python or sys.executable)
    windowed = python.with_name("pythonw.exe")
    if python.name.lower() == "python.exe" and windowed.exists():
        python = windowed
    return f'"{python}" "{script}" {MINIMIZED_FLAG}'


def launch_parts(script: Path | None = None, python: Path | None = None) -> tuple[str, str]:
    """(programme, arguments) de launch_command(), séparés pour la tâche planifiée."""
    cmd = launch_command(script, python)
    program, _, args = cmd[1:].partition('" ')
    return program, args


def task_xml(user: str, program: str, args: str) -> str:
    """Définition de la tâche : ouverture de session de CET utilisateur, privilèges les plus élevés,
    jamais arrêtée au bout de 72 h ni sur batterie, une seule instance."""
    workdir = str(Path(program).parent if getattr(sys, "frozen", False) else Path(args.split('"')[1]).parent
                  if args.startswith('"') else Path(program).parent)
    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Security Suite AIO</Description></RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>{escape(user)}</UserId></LogonTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>{escape(user)}</UserId><LogonType>InteractiveToken</LogonType>
    <RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
  </Settings>
  <Actions Context="Author"><Exec><Command>{escape(program)}</Command><Arguments>{escape(args)}</Arguments>
    <WorkingDirectory>{escape(workdir)}</WorkingDirectory></Exec></Actions>
</Task>
"""


Runner = Callable[[list[str]], tuple[int, str]]


def _run(cmd: list[str]) -> tuple[int, str]:
    r = subprocess.run(cmd, capture_output=True, text=True, creationflags=_NO_WINDOW, timeout=30, errors="replace")
    return r.returncode, (r.stdout + r.stderr).strip()


def current_user() -> str:
    dom, user = os.environ.get("USERDOMAIN", ""), os.environ.get("USERNAME", "")
    return f"{dom}\\{user}" if dom else user


def admin_task_enabled(runner: Runner = _run) -> bool:
    try:
        return runner(["schtasks", "/Query", "/TN", TASK_NAME])[0] == 0
    except (OSError, subprocess.SubprocessError):
        return False


def enable_admin_task(runner: Runner = _run, user: str | None = None, reg=None) -> None:
    """Crée la tâche (administrateur requis) et retire l'entrée HKCU pour éviter un double lancement."""
    program, args = launch_parts()
    xml = task_xml(user or current_user(), program, args)
    fd, path = tempfile.mkstemp(suffix=".xml")
    try:
        with os.fdopen(fd, "w", encoding="utf-16") as f:
            f.write(xml)
        code, out = runner(["schtasks", "/Create", "/TN", TASK_NAME, "/XML", path, "/F"])
        if code != 0:
            raise OSError(out or f"schtasks {code}")
    finally:
        os.unlink(path)
    disable(reg)


def disable_admin_task(runner: Runner = _run) -> None:
    if admin_task_enabled(runner):
        code, out = runner(["schtasks", "/Delete", "/TN", TASK_NAME, "/F"])
        if code != 0:
            raise OSError(out or f"schtasks {code}")


def is_supported() -> bool:
    return os.name == "nt" and winreg is not None


def is_enabled(reg=None) -> bool:
    reg = reg or winreg
    if reg is None:
        return False
    try:
        with reg.OpenKey(reg.HKEY_CURRENT_USER, RUN_KEY, 0, reg.KEY_READ) as k:
            value, _ = reg.QueryValueEx(k, VALUE_NAME)
            return bool(value)
    except OSError:
        return False


def current_command(reg=None) -> str | None:
    reg = reg or winreg
    try:
        with reg.OpenKey(reg.HKEY_CURRENT_USER, RUN_KEY, 0, reg.KEY_READ) as k:
            return reg.QueryValueEx(k, VALUE_NAME)[0]
    except (OSError, AttributeError):
        return None


def enable(command: str | None = None, reg=None) -> str:
    reg = reg or winreg
    if reg is None:
        raise OSError("Démarrage automatique disponible uniquement sous Windows")
    command = command or launch_command()
    with reg.CreateKeyEx(reg.HKEY_CURRENT_USER, RUN_KEY, 0, reg.KEY_SET_VALUE) as k:
        reg.SetValueEx(k, VALUE_NAME, 0, reg.REG_SZ, command)
    return command


def disable(reg=None) -> None:
    reg = reg or winreg
    if reg is None:
        return
    try:
        with reg.OpenKey(reg.HKEY_CURRENT_USER, RUN_KEY, 0, reg.KEY_SET_VALUE) as k:
            reg.DeleteValue(k, VALUE_NAME)
    except FileNotFoundError:
        pass  # déjà désactivé


def started_minimized(argv=None) -> bool:
    return MINIMIZED_FLAG in (sys.argv if argv is None else argv)
