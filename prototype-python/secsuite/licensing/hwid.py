"""Identifiant machine stable pour l'activation de licence (côté CLIENT PUBLIC).

Ce module calcule un `machine_hwid` = SHA-256 salé de 4 identifiants matériels lus en LECTURE SEULE
(WMI/CIM + registre, sans privilège administrateur) :
    1. Win32_ComputerSystemProduct.UUID   (UUID SMBIOS)
    2. Win32_BaseBoard.SerialNumber        (n° de série carte mère)
    3. Win32_DiskDrive.SerialNumber        (disque principal — celui qui porte C:, sinon index 0)
    4. HKLM\\SOFTWARE\\Microsoft\\Cryptography\\MachineGuid

IMPORTANT (vie privée) : SEUL le hachage quitte la machine. Les valeurs brutes (UUID, n° de série…)
ne sont JAMAIS transmises ni journalisées — elles servent uniquement à dériver l'empreinte locale.
Le sel APP_SALT n'est pas un secret : il ne fait que « cloisonner » le hachage à cette application.

La partie calcul (`compute_hwid`) est PURE et testable ; la collecte OS (`collect_sources`) est isolée.
Résilience : chaque source manquante devient "" ; l'empreinte reste stable après une réinstallation
de l'application tant qu'au moins une source matérielle stable subsiste (UUID SMBIOS / carte mère).
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess

# Sel de cloisonnement (NON secret). Ne pas changer sans invalider toutes les empreintes existantes.
APP_SALT = "SecuritySuiteAIO/hwid/v1"

# Ordre FIXE de concaténation (ne jamais réordonner : changerait toutes les empreintes).
ORDER = ("smbios_uuid", "baseboard_serial", "disk0_serial", "machine_guid")

# Valeurs génériques/placeholder des cartes mères OEM : à écarter (sinon deux PC auraient la même).
GENERIC = {
    "", "TO BE FILLED BY O.E.M.", "DEFAULT STRING", "NONE", "NOT APPLICABLE", "NOT SPECIFIED",
    "SYSTEM SERIAL NUMBER", "SYSTEM PRODUCT NAME", "O.E.M.", "OEM", "INVALID", "0", "NULL",
    "00000000-0000-0000-0000-000000000000", "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF",
    "FFFFFFFFFFFFFFFF", ".",
}


def _norm(value) -> str:
    """Nettoie une valeur brute : chaîne, trim, majuscules, espaces internes compactés."""
    if value is None:
        return ""
    return " ".join(str(value).strip().upper().split())


def _keep(value) -> str:
    """Valeur retenue (vide si générique/placeholder)."""
    v = _norm(value)
    return "" if v in GENERIC else v


def clean_sources(sources: dict) -> "dict[str, str]":
    """Normalise et filtre les 4 sources ; renvoie un dict complet (clés de ORDER, "" si absent)."""
    return {k: _keep(sources.get(k, "")) for k in ORDER}


def is_reliable(cleaned: "dict[str, str]") -> bool:
    """Empreinte fiable si au moins 2 sources valides (évite les collisions sur PC mal renseignés)."""
    return sum(1 for k in ORDER if cleaned.get(k)) >= 2


def compute_hwid(sources: dict, salt: str = APP_SALT) -> str:
    """PUR : empreinte SHA-256 salée des sources (ordre fixe). `sources` = valeurs brutes ou nettoyées."""
    cleaned = clean_sources(sources)
    chain = "|".join(cleaned[k] for k in ORDER)
    return hashlib.sha256(f"{salt}:{chain}".encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------- collecte OS (impure)
_PS = r"""
$ErrorActionPreference = 'SilentlyContinue'
$o = [ordered]@{}
$o.smbios_uuid = (Get-CimInstance Win32_ComputerSystemProduct).UUID
$o.baseboard_serial = (Get-CimInstance Win32_BaseBoard).SerialNumber
$sysDrive = $env:SystemDrive
$part = Get-CimInstance Win32_DiskPartition
$disk0 = $null
try {
  $logical = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$sysDrive'"
  if ($logical) {
    $pq = "ASSOCIATORS OF {Win32_LogicalDisk.DeviceID='$sysDrive'} WHERE AssocClass=Win32_LogicalDiskToPartition"
    $pt = Get-CimInstance -Query $pq | Select-Object -First 1
    if ($pt) {
      $dq = "ASSOCIATORS OF {Win32_DiskPartition.DeviceID='$($pt.DeviceID)'} WHERE AssocClass=Win32_DiskDriveToDiskPartition"
      $disk0 = Get-CimInstance -Query $dq | Select-Object -First 1
    }
  }
} catch {}
if (-not $disk0) { $disk0 = Get-CimInstance Win32_DiskDrive | Where-Object { $_.Index -eq 0 } | Select-Object -First 1 }
if (-not $disk0) { $disk0 = Get-CimInstance Win32_DiskDrive | Select-Object -First 1 }
$o.disk0_serial = if ($disk0) { $disk0.SerialNumber } else { '' }
$o | ConvertTo-Json -Compress
"""


def _read_machine_guid() -> str:
    """MachineGuid du registre (HKLM, lecture seule, sans admin). Vue 64 bits forcée."""
    if os.name != "nt":
        return ""
    try:
        import winreg  # noqa: PLC0415 — Windows uniquement
        access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", 0, access) as k:
            value, _ = winreg.QueryValueEx(k, "MachineGuid")
            return value or ""
    except OSError:
        return ""


def _run_powershell(script: str, timeout: float = 30) -> str:
    flags = 0x08000000 if os.name == "nt" else 0  # CREATE_NO_WINDOW
    try:
        out = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                             capture_output=True, text=True, timeout=timeout, creationflags=flags,
                             encoding="utf-8", errors="replace")
        return out.stdout or ""
    except (OSError, subprocess.SubprocessError):
        return ""


def collect_sources() -> "dict[str, str]":
    """Lit les 4 sources sur la machine. Jamais d'exception : une source absente → "" (résilience)."""
    sources = {k: "" for k in ORDER}
    sources["machine_guid"] = _read_machine_guid()
    if os.name != "nt":
        return sources
    raw = _run_powershell(_PS).strip()
    if raw:
        try:
            data = json.loads(raw.splitlines()[-1])
            sources["smbios_uuid"] = data.get("smbios_uuid") or ""
            sources["baseboard_serial"] = data.get("baseboard_serial") or ""
            sources["disk0_serial"] = data.get("disk0_serial") or ""
        except (ValueError, IndexError, AttributeError):
            pass
    return sources


def machine_hwid() -> str:
    """Empreinte machine prête à envoyer (hachage seul). Robuste : renvoie toujours un hex SHA-256."""
    return compute_hwid(collect_sources())
