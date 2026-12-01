"""Inventaire matériel (statique) via CIM/WMI : CPU, carte mère, BIOS, RAM, GPU, disques, réseau.

Une seule invocation PowerShell, résultat JSON mis en cache. Les identifiants matériels (HWID :
numéros de série, UUID, adresses MAC) sont des données sensibles : ils restent sur la machine et
l'interface les masque par défaut.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import subprocess
from functools import lru_cache

from ..i18n import tr

_PS = r"""
$ErrorActionPreference = 'SilentlyContinue'
function S($cls, $props, $filter) {
  if ($filter) { Get-CimInstance $cls -Filter $filter | Select-Object $props } else { Get-CimInstance $cls | Select-Object $props }
}
$o = [ordered]@{}
$o.os = Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber, OSArchitecture,
  @{n='InstallDate';e={$_.InstallDate.ToString('yyyy-MM-dd')}}, @{n='LastBoot';e={$_.LastBootUpTime.ToString('yyyy-MM-dd HH:mm')}}
$o.system = S Win32_ComputerSystem @('Manufacturer','Model','SystemType','TotalPhysicalMemory')
$o.product = S Win32_ComputerSystemProduct @('UUID','IdentifyingNumber','Vendor','Name')
$o.cpu = @(S Win32_Processor @('Name','Manufacturer','ProcessorId','NumberOfCores','NumberOfLogicalProcessors',
  'MaxClockSpeed','L2CacheSize','L3CacheSize','SocketDesignation','VirtualizationFirmwareEnabled'))
$o.board = S Win32_BaseBoard @('Manufacturer','Product','Version','SerialNumber')
$o.bios = Get-CimInstance Win32_BIOS | Select-Object Manufacturer, SMBIOSBIOSVersion, SerialNumber,
  @{n='ReleaseDate';e={$_.ReleaseDate.ToString('yyyy-MM-dd')}}
$o.ram = @(S Win32_PhysicalMemory @('Manufacturer','PartNumber','SerialNumber','Capacity','Speed','ConfiguredClockSpeed','DeviceLocator','SMBIOSMemoryType'))
$o.gpu = @(S Win32_VideoController @('Name','DriverVersion','AdapterRAM','PNPDeviceID','CurrentHorizontalResolution','CurrentVerticalResolution','CurrentRefreshRate'))
$o.disks = @(S Win32_DiskDrive @('Model','SerialNumber','Size','InterfaceType','FirmwareRevision'))
$o.physical_disks = @(Get-PhysicalDisk | Select-Object FriendlyName, @{n='MediaType';e={"$($_.MediaType)"}}, @{n='BusType';e={"$($_.BusType)"}}, @{n='Health';e={"$($_.HealthStatus)"}}, SerialNumber, Size, SpindleSpeed)
$o.chassis = @((Get-CimInstance Win32_SystemEnclosure).ChassisTypes)
$o.nics = @(S Win32_NetworkAdapter @('Name','MACAddress','Speed','NetEnabled') 'PhysicalAdapter=True')
$o.secure_boot = try { Confirm-SecureBootUEFI } catch { $null }
$o | ConvertTo-Json -Depth 4 -Compress
"""

RAM_TYPES = {20: "DDR", 21: "DDR2", 24: "DDR3", 26: "DDR4", 34: "DDR5", 30: "LPDDR4", 35: "LPDDR5"}

# --- Mémoire : fabricant ------------------------------------------------------------------------
# Windows renvoie souvent un code fabricant JEDEC (ex. « 80CE ») au lieu du nom. Codes vérifiés uniquement ;
# à défaut, la référence (PartNumber) trahit souvent la marque par son préfixe.
JEDEC_VENDORS = {"80CE": "Samsung", "CE00": "Samsung", "00CE": "Samsung", "80AD": "SK hynix", "AD00": "SK hynix",
                 "00AD": "SK hynix", "802C": "Micron", "2C00": "Micron", "002C": "Micron", "859B": "Crucial",
                 "9B85": "Crucial", "04CD": "G.Skill", "CD04": "G.Skill", "029E": "Corsair", "9E02": "Corsair",
                 "0198": "Kingston", "9801": "Kingston"}
PART_PREFIXES = [("M471", "Samsung"), ("M378", "Samsung"), ("M425", "Samsung"), ("M474", "Samsung"),
                 ("M393", "Samsung"), ("M323", "Samsung"), ("HMAA", "SK hynix"), ("HMA", "SK hynix"),
                 ("HMCG", "SK hynix"), ("HMT", "SK hynix"), ("MTA", "Micron"), ("MTC", "Micron"), ("CT", "Crucial"),
                 ("BL", "Crucial Ballistix"), ("F4-", "G.Skill"), ("F5-", "G.Skill"), ("CMK", "Corsair"),
                 ("CMW", "Corsair"), ("CMH", "Corsair"), ("CMSX", "Corsair"), ("KF", "Kingston FURY"),
                 ("KVR", "Kingston"), ("KHX", "Kingston HyperX"), ("HX4", "Kingston HyperX"), ("RMSA", "Ramaxel"),
                 ("RMUA", "Ramaxel"), ("AD4", "ADATA"), ("AD5", "ADATA"), ("AX4", "ADATA XPG"), ("TLZ", "Team Group"),
                 ("TF", "Team Group T-Force"), ("TED", "Team Group"), ("PSD", "Patriot"), ("PVS", "Patriot Viper")]


def ram_vendor(manufacturer: str | None, part: str | None) -> tuple[str | None, str]:
    """(marque ou None, référence nettoyée). Le nom en clair est gardé ; un code JEDEC connu est traduit ;
    sinon on tente le préfixe de la référence."""
    man = str(manufacturer or "").strip()
    part = " ".join(str(part or "").split())
    code = man.upper().replace("0X", "")
    if man and not re.fullmatch(r"[0-9A-Fa-f]{4}", man) and man.lower() not in ("unknown", "undefined", "manufacturer"):
        return man, part
    if code in JEDEC_VENDORS:
        return JEDEC_VENDORS[code], part
    for prefix, brand in PART_PREFIXES:
        if part.upper().startswith(prefix):
            return brand, part
    return None, part


# --- Disques : type, format et connexion ---------------------------------------------------------
PORTABLE_CHASSIS = {8, 9, 10, 11, 12, 14, 30, 31, 32}
_M2_LENGTH = re.compile(r"\b(2230|2242|2260|2280|22110)\b")
_NVME_HINTS = re.compile(r"nvme|mtfdhb|\bsn\d{3}\b|\bpm9\w*|\b9[789]0 (pro|evo)", re.I)


def is_portable(data: dict) -> bool:
    return bool(set(data.get("chassis") or []) & PORTABLE_CHASSIS)


def disk_profile(disk: dict, phys: dict | None, portable: bool = False) -> dict:
    """{"kind", "form", "bus", "probable"} en français (traduits par l'interface).

    Windows ne communique ni le format physique ni la longueur M.2 : ils sont DÉDUITS (bus, vitesse de
    rotation, PC portable, longueur citée dans le modèle) et marqués « probable » quand ils ne sont pas sûrs."""
    phys = phys or {}
    model = str(disk.get("Model") or phys.get("FriendlyName") or "")
    bus_raw = str(phys.get("BusType") or disk.get("InterfaceType") or "").upper()
    media = str(phys.get("MediaType") or "").upper()
    try:
        spindle = int(phys.get("SpindleSpeed")) if phys.get("SpindleSpeed") is not None else None
    except (TypeError, ValueError):
        spindle = None
    if spindle is not None and spindle >= 4294967295:
        spindle = None  # « inconnu »
    nvme = "NVME" in bus_raw or bool(_NVME_HINTS.search(model))
    hdd = media == "HDD" or (spindle is not None and 0 < spindle < 20000)
    ssd = not hdd and (nvme or media in ("SSD", "SCM") or spindle == 0 or "SSD" in model.upper())
    bus = {"NVME": "NVMe (PCIe)", "SATA": "SATA", "ATA": "SATA", "RAID": "RAID (Intel RST / contrôleur)",
           "USB": "USB", "SAS": "SAS", "SCSI": "SCSI"}.get(bus_raw, bus_raw or "?")
    if bus_raw == "USB":
        return {"kind": "SSD" if ssd else "Disque dur (HDD)" if hdd else "Disque externe", "form": "Externe (USB)",
                "bus": bus, "probable": False}
    if nvme:
        m = _M2_LENGTH.search(model)
        return {"kind": "SSD NVMe", "form": f"M.2 {m.group(1) if m else '2280'}", "bus": bus, "probable": not m}
    if ssd:
        if "M.2" in model.upper():
            return {"kind": "SSD SATA", "form": "M.2", "bus": bus, "probable": False}
        return {"kind": "SSD SATA", "form": "2,5 pouces", "bus": bus, "probable": True}
    if hdd:
        small = portable or (spindle is not None and spindle <= 5400)
        return {"kind": "Disque dur (HDD)", "form": "2,5 pouces" if small else "3,5 pouces", "bus": bus,
                "probable": True}
    return {"kind": "Inconnu", "form": "?", "bus": bus, "probable": True}


def match_physical(data: dict) -> list[tuple[dict, dict]]:
    """Associe chaque Win32_DiskDrive à son MSFT_PhysicalDisk (par nom, sinon par ordre)."""
    disks, physical = data.get("disks", []), data.get("physical_disks", [])
    by_name = {str(p.get("FriendlyName", "")).strip(): p for p in physical}
    out = []
    for i, d in enumerate(disks):
        p = by_name.get(str(d.get("Model", "")).strip())
        if p is None and len(disks) == len(physical):
            p = physical[i]
        out.append((d, p or {}))
    return out


def disk_summary(disk: dict, phys: dict | None, portable: bool = False) -> str:
    """« SSD NVMe · M.2 2280 (probable) · NVMe (PCIe) » dans la langue de l'interface."""
    prof = disk_profile(disk, phys, portable)
    form = tr(prof["form"]) + (" " + tr("(probable)") if prof["probable"] else "")
    return f"{tr(prof['kind'])} · {form} · {tr(prof['bus'])}"


# Champs considérés comme identifiants matériels (masqués par défaut dans l'UI)
SENSITIVE_KEYS = {"ProcessorId", "SerialNumber", "UUID", "IdentifyingNumber", "MACAddress", "PNPDeviceID"}


def _run_powershell(script: str, timeout: float = 60) -> str:
    flags = 0x08000000 if os.name == "nt" else 0  # CREATE_NO_WINDOW : pas de console qui clignote
    out = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                         capture_output=True, text=True, timeout=timeout, creationflags=flags,
                         encoding="utf-8", errors="replace")
    return out.stdout


def _clean(v):
    if isinstance(v, str):
        return v.strip()
    if isinstance(v, list):
        return [_clean(x) for x in v]
    if isinstance(v, dict):
        return {k: _clean(x) for k, x in v.items()}
    return v


@lru_cache(maxsize=1)
def collect() -> dict:
    if os.name != "nt":
        return {"os": {"Caption": platform.platform()}}
    raw = _run_powershell(_PS)
    try:
        data = json.loads(raw.strip().splitlines()[-1]) if raw.strip() else {}
    except (ValueError, IndexError):
        data = {}
    data = _clean(data)
    for key in ("cpu", "ram", "gpu", "disks", "physical_disks", "nics"):  # toujours des listes
        v = data.get(key)
        data[key] = [] if v is None else v if isinstance(v, list) else [v]
    return data


def machine_fingerprint(data: dict) -> str:
    """Empreinte stable de la machine (SHA-256 des identifiants matériels principaux)."""
    parts = [
        *(c.get("ProcessorId", "") for c in data.get("cpu", [])),
        (data.get("board") or {}).get("SerialNumber", ""),
        (data.get("product") or {}).get("UUID", ""),
        *(d.get("SerialNumber", "") for d in data.get("disks", [])),
    ]
    return hashlib.sha256("|".join(p or "" for p in parts).encode()).hexdigest()


def fmt_bytes(n: float | int | None) -> str:
    if not n:
        return "—"
    n = float(n)
    for unit in ("o", "Ko", "Mo", "Go", "To"):
        if n < 1024 or unit == "To":
            return f"{n:.0f} {tr(unit)}" if unit in ("o", "Ko") else f"{n:.1f} {tr(unit)}"
        n /= 1024
    return f"{n:.1f} {tr('To')}"


def sections(data: dict) -> list[tuple[str, list[tuple[str, str, bool]]]]:
    """Inventaire mis en forme : [(titre, [(libellé, valeur, sensible)])]."""
    def row(label, value, key=""):
        return (label, "—" if value in (None, "", []) else str(value), key in SENSITIVE_KEYS)

    out = []
    os_ = data.get("os") or {}
    sys_ = data.get("system") or {}
    prod = data.get("product") or {}
    out.append(("Système", [
        row("Fabricant / modèle", f"{sys_.get('Manufacturer', '')} {sys_.get('Model', '')}".strip()),
        row("Système d'exploitation", f"{os_.get('Caption', '')} ({os_.get('OSArchitecture', '')})"),
        row("Version / build", f"{os_.get('Version', '')} · build {os_.get('BuildNumber', '')}"),
        row("Installé le", os_.get("InstallDate")),
        row("Dernier démarrage", os_.get("LastBoot")),
        row("Secure Boot", {True: "Activé", False: "Désactivé"}.get(data.get("secure_boot"), "Inconnu (droits admin requis)")),
        row("UUID système", prod.get("UUID"), "UUID"),
        row("N° de série", prod.get("IdentifyingNumber"), "IdentifyingNumber"),
        row("Empreinte machine (HWID)", machine_fingerprint(data), "UUID"),
    ]))
    for c in data.get("cpu", []):
        out.append(("Processeur", [
            row("Modèle", c.get("Name")),
            row("Cœurs / threads", f"{c.get('NumberOfCores')} / {c.get('NumberOfLogicalProcessors')}"),
            row("Fréquence de base", f"{c.get('MaxClockSpeed')} MHz"),
            row("Cache L2 / L3", f"{fmt_bytes((c.get('L2CacheSize') or 0) * 1024)} / {fmt_bytes((c.get('L3CacheSize') or 0) * 1024)}"),
            row("Socket", c.get("SocketDesignation")),
            row("Virtualisation (VT-x/AMD-V)", "Activée" if c.get("VirtualizationFirmwareEnabled") else "Désactivée"),
            row("ProcessorId", c.get("ProcessorId"), "ProcessorId"),
        ]))
    b, bios = data.get("board") or {}, data.get("bios") or {}
    out.append(("Carte mère & BIOS", [
        row("Carte mère", f"{b.get('Manufacturer', '')} {b.get('Product', '')}".strip()),
        row("Révision", b.get("Version")),
        row("N° de série carte mère", b.get("SerialNumber"), "SerialNumber"),
        row("BIOS", f"{bios.get('Manufacturer', '')} {bios.get('SMBIOSBIOSVersion', '')}".strip()),
        row("Date du BIOS", bios.get("ReleaseDate")),
        row("N° de série BIOS", bios.get("SerialNumber"), "SerialNumber"),
    ]))
    rows = [row("Total", fmt_bytes(sys_.get("TotalPhysicalMemory")))]
    for m in data.get("ram", []):
        kind = RAM_TYPES.get(m.get("SMBIOSMemoryType"), "")
        brand, part = ram_vendor(m.get("Manufacturer"), m.get("PartNumber"))
        rows.append(row(m.get("DeviceLocator") or "Barrette",
                        f"{fmt_bytes(m.get('Capacity'))} {kind} {m.get('ConfiguredClockSpeed') or m.get('Speed')} MT/s"))
        rows.append(row("  Marque", brand or tr("Non identifiée (code fabricant {code})",
                                                code=str(m.get("Manufacturer") or "?").strip())))
        rows.append(row("  Référence", part))
        rows.append(row("  N° de série", m.get("SerialNumber"), "SerialNumber"))
    out.append(("Mémoire", rows))
    for g in data.get("gpu", []):
        out.append(("Carte graphique", [
            row("Modèle", g.get("Name")),
            row("Pilote", g.get("DriverVersion")),
            row("Affichage", f"{g.get('CurrentHorizontalResolution')}×{g.get('CurrentVerticalResolution')} @ {g.get('CurrentRefreshRate')} Hz"
                if g.get("CurrentHorizontalResolution") else None),
            row("ID matériel", g.get("PNPDeviceID"), "PNPDeviceID"),
        ]))
    portable = is_portable(data)
    for d, p in match_physical(data):
        prof = disk_profile(d, p, portable)
        out.append(("Stockage", [
            row("Modèle", d.get("Model")),
            row("Capacité", fmt_bytes(d.get("Size"))),
            row("Type", tr(prof["kind"])),
            row("Format", tr(prof["form"]) + (" " + tr("(probable)") if prof["probable"] else "")),
            row("Connexion", tr(prof["bus"])),
            row("État de santé", p.get("Health")),
            row("Firmware", d.get("FirmwareRevision")),
            row("N° de série", d.get("SerialNumber"), "SerialNumber"),
        ]))
    rows = []
    for n in data.get("nics", []):
        rows.append(row(n.get("Name"), ("Connecté" if n.get("NetEnabled") else "Déconnecté")
                        + (f" · {int(n['Speed']) // 1_000_000} Mb/s" if n.get("NetEnabled") and n.get("Speed") else "")))
        rows.append(row("  Adresse MAC", n.get("MACAddress"), "MACAddress"))
    out.append(("Réseau", rows))
    return out
