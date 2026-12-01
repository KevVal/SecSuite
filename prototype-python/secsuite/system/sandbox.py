"""Windows Sandbox : exécuter un fichier suspect dans un Windows jetable, isolé du PC.

Windows Sandbox (Windows 10/11 Pro, Entreprise, Éducation) démarre un Windows vierge dans une petite
machine virtuelle ; tout est effacé à sa fermeture. On y partage UNIQUEMENT une copie du fichier, dans
un dossier dédié et en LECTURE SEULE : le programme testé ne voit ni vos autres téléchargements ni vos
cookies / mots de passe (le Windows de la Sandbox est vide).
Réseau désactivé par défaut : un stealer ne peut rien envoyer ; activez-le pour observer ses connexions
(dans ce cas il ne trouvera de toute façon aucune donnée personnelle à voler).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from xml.sax.saxutils import escape

from ..config import data_dir
from ..i18n import tr

_NO_WINDOW = 0x08000000 if os.name == "nt" else 0
SANDBOX_EXE = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "WindowsSandbox.exe"
FEATURE = "Containers-DisposableClientVM"
GUEST_DIR = r"C:\Users\WDAGUtilityAccount\Desktop\Analyse"
# Activation de la fonctionnalité (tâche administrateur « enable-sandbox », commande FIXE)
ENABLE_CMD = ["dism.exe", "/online", "/enable-feature", f"/featurename:{FEATURE}", "/all", "/norestart"]


def available() -> bool:
    return SANDBOX_EXE.is_file()


# ------------------------------------------------------------------------- diagnostic des prérequis
# Windows Sandbox exige : une édition Pro/Entreprise/Éducation, la virtualisation (Intel VT-x / AMD-V) activée
# dans le BIOS/UEFI, et la fonctionnalité Windows « Windows Sandbox » activée. Quand il n'est pas disponible,
# on dit LEQUEL de ces points bloque, sans rien modifier (lecture seule, exécuté en non-administrateur).

PRO_EDITIONS = ("Professional", "ProfessionalN", "ProfessionalWorkstation", "ProfessionalWorkstationN",
                "Enterprise", "EnterpriseN", "EnterpriseS", "EnterpriseSN", "Education", "EducationN",
                "ServerStandard", "ServerDatacenter")
HOME_EDITIONS = ("Core", "CoreN", "CoreSingleLanguage", "CoreCountrySpecific")


@dataclass
class Check:
    key: str
    label: str
    state: str          # ok | bad | warn | unknown
    detail: str = ""
    fix: str = ""       # ce que l'utilisateur doit faire si l'état n'est pas « ok »


_PROBE = (
    "$e=(Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion' -EA SilentlyContinue).EditionID;"
    "$p=Get-CimInstance Win32_Processor -EA SilentlyContinue|Select-Object -First 1;"
    "$c=Get-CimInstance Win32_ComputerSystem -EA SilentlyContinue;"
    "$f=Get-CimInstance Win32_OptionalFeature -Filter \"Name='Containers-DisposableClientVM'\" -EA SilentlyContinue;"
    "[pscustomobject]@{edition=$e;virt=$p.VirtualizationFirmwareEnabled;slat=$p.SecondLevelAddressTranslationExtensions;"
    "hypervisor=$c.HypervisorPresent;feature=$f.InstallState;cpu=$p.Name}|ConvertTo-Json -Compress")


def probe_requirements() -> dict:
    """Interroge Windows (registre + CIM) en lecture seule. {} si l'interrogation échoue."""
    if os.name != "nt":
        return {}
    try:
        out = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", _PROBE],
                             capture_output=True, text=True, creationflags=_NO_WINDOW, timeout=20,
                             encoding="utf-8", errors="replace")
        data = json.loads(out.stdout or "null")
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError, subprocess.SubprocessError):
        return {}


def evaluate(info: dict, sandbox_present: bool) -> list[Check]:
    """Transforme les infos système en indicateurs lisibles (logique pure, testée sans Windows)."""
    checks: list[Check] = []

    edition = str(info.get("edition") or "")
    if edition in PRO_EDITIONS:
        checks.append(Check("edition", tr("Édition de Windows"), "ok", edition))
    elif edition in HOME_EDITIONS:
        checks.append(Check("edition", tr("Édition de Windows"), "bad", edition,
                            tr("Windows Famille ne permet pas Windows Sandbox : il faut l'édition Pro, Entreprise ou "
                               "Éducation.")))
    elif edition:
        checks.append(Check("edition", tr("Édition de Windows"), "warn", edition,
                            tr("Édition non reconnue : Windows Sandbox requiert Pro, Entreprise ou Éducation.")))
    else:
        checks.append(Check("edition", tr("Édition de Windows"), "unknown", tr("non détectée")))

    hyper = info.get("hypervisor")
    virt = info.get("virt")
    if hyper is True:
        # Un hyperviseur tourne déjà (Hyper-V, sécurité basée sur la virtualisation) : « virt » est alors
        # souvent rapporté False à tort ; la virtualisation est bien active et utilisable.
        checks.append(Check("virtualization", tr("Virtualisation (BIOS/UEFI)"), "ok",
                            tr("active (un hyperviseur Windows est en cours d'exécution)")))
    elif virt is True:
        checks.append(Check("virtualization", tr("Virtualisation (BIOS/UEFI)"), "ok", tr("activée (Intel VT-x / AMD-V)")))
    elif virt is False:
        checks.append(Check("virtualization", tr("Virtualisation (BIOS/UEFI)"), "bad", tr("désactivée"),
                            tr("Redémarrez dans le BIOS/UEFI (touche Suppr/F2/F10 au démarrage) et activez « Intel "
                               "Virtualization Technology (VT-x) » ou « AMD-V / SVM Mode », puis enregistrez.")))
    else:
        checks.append(Check("virtualization", tr("Virtualisation (BIOS/UEFI)"), "unknown", tr("état inconnu"),
                            tr("Vérifiez dans le Gestionnaire des tâches → Performance → Processeur : « Virtualisation : "
                               "Activé ».")))

    feature = info.get("feature")
    if sandbox_present or feature == 1:
        checks.append(Check("feature", tr("Fonctionnalité « Windows Sandbox »"), "ok", tr("activée")))
    elif feature == 2:
        checks.append(Check("feature", tr("Fonctionnalité « Windows Sandbox »"), "bad", tr("désactivée"),
                            tr("Activez-la : bouton « Activer Windows Sandbox » (invite UAC), ou Fonctionnalités Windows "
                               "→ cochez « Windows Sandbox », puis redémarrez.")))
    elif feature == 3:
        checks.append(Check("feature", tr("Fonctionnalité « Windows Sandbox »"), "bad", tr("absente"),
                            tr("La fonctionnalité n'est pas proposée sur cette édition de Windows.")))
    else:
        checks.append(Check("feature", tr("Fonctionnalité « Windows Sandbox »"), "unknown", tr("état inconnu")))
    return checks


def requirements() -> list[Check]:
    """Diagnostic complet (interrogation système + évaluation). Appeler hors du thread Tk."""
    return evaluate(probe_requirements(), available())


def blocking_reason(checks: list[Check]) -> str:
    """Première raison qui empêche Windows Sandbox (pour un résumé court), ou '' si tout est vert."""
    bad = next((c for c in checks if c.state == "bad"), None)
    return f"{bad.label} : {bad.fix or bad.detail}" if bad else ""


def wsb_config(host_folder: str, file_name: str, networking: bool, autorun: bool) -> str:
    guest_file = GUEST_DIR + "\\" + file_name
    command = (f'cmd.exe /c start "" "{guest_file}"' if autorun else f'explorer.exe "{GUEST_DIR}"')
    return f"""<Configuration>
  <Networking>{"Default" if networking else "Disable"}</Networking>
  <ClipboardRedirection>Disable</ClipboardRedirection>
  <PrinterRedirection>Disable</PrinterRedirection>
  <AudioInput>Disable</AudioInput>
  <VideoInput>Disable</VideoInput>
  <ProtectedClient>Enable</ProtectedClient>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>{escape(host_folder)}</HostFolder>
      <SandboxFolder>{escape(GUEST_DIR)}</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>{escape(command)}</Command>
  </LogonCommand>
</Configuration>
"""


def prepare(file: str | os.PathLike, networking: bool = False, autorun: bool = False,
            root: Path | None = None) -> Path:
    """Copie le fichier seul dans un dossier dédié et écrit la configuration .wsb ; renvoie son chemin."""
    src = Path(file)
    base = Path(root) if root else data_dir() / "sandbox"
    folder = base / time.strftime("%Y%m%d-%H%M%S")
    folder.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, folder / src.name)
    wsb = base / f"{folder.name}.wsb"
    wsb.write_text(wsb_config(str(folder), src.name, networking, autorun), encoding="utf-8")
    return wsb


def launch(file: str | os.PathLike, networking: bool = False, autorun: bool = False) -> Path:
    if not available():
        raise OSError("Windows Sandbox n'est pas activé")
    wsb = prepare(file, networking, autorun)
    os.startfile(str(wsb))  # type: ignore[attr-defined]
    return wsb
