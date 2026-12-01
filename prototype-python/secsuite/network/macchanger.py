"""Changeur d'adresse MAC — préfigure core-engine/nic-mac.

Windows lit la valeur de registre `NetworkAddress` dans la clé du pilote de la carte
(`HKLM\\SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-…}\\00XX`). Si elle est présente,
le pilote l'utilise à la place de l'adresse gravée en usine ; la carte doit être
désactivée/réactivée pour appliquer le changement.

Non destructif : l'état d'origine de chaque carte est sauvegardé AVANT toute modification
(`%APPDATA%\\SecuritySuiteAIO\\nic\\backup.json`) et restaurable à tout moment. L'écriture dans
HKLM et le redémarrage des cartes nécessitent les droits administrateur.
"""

from __future__ import annotations

import json
import os
import secrets
import subprocess
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from ..config import data_dir
from ..i18n import tr

CLASS_KEY = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}"
NCF_PHYSICAL = 0x4
NCF_HIDDEN = 0x8
_NO_WINDOW = 0x08000000 if os.name == "nt" else 0

IS_WINDOWS = os.name == "nt"
if IS_WINDOWS:
    import winreg


# --------------------------------------------------------------------------- MAC utils

def parse_mac(text: str) -> bytes:
    """Accepte 'AA-BB-CC-DD-EE-FF', 'AA:BB:…', 'AABB.CCDD.EEFF' ou 'AABBCCDDEEFF'."""
    hexs = "".join(c for c in text if c not in "-:. ")
    if len(hexs) != 12 or any(c not in "0123456789abcdefABCDEF" for c in hexs):
        raise ValueError("une adresse MAC doit contenir exactement 12 chiffres hexadécimaux")
    return bytes(int(hexs[i:i + 2], 16) for i in range(0, 12, 2))


def fmt_mac(mac: bytes) -> str:
    return "-".join(f"{b:02X}" for b in mac)


def to_registry(mac: bytes) -> str:
    """Format de la valeur `NetworkAddress` : 12 hex, sans séparateur."""
    return "".join(f"{b:02X}" for b in mac)


def is_multicast(mac: bytes) -> bool:
    return bool(mac[0] & 0x01)


def is_locally_administered(mac: bytes) -> bool:
    return bool(mac[0] & 0x02)


def validate(mac: bytes) -> str | None:
    """Renvoie None si l'adresse est parfaitement valide, un avertissement si elle est
    acceptable mais risquée, et lève ValueError si elle est invalide."""
    if mac == b"\x00" * 6 or mac == b"\xff" * 6:
        raise ValueError("adresse nulle ou de diffusion interdite")
    if is_multicast(mac):
        raise ValueError("le bit multicast (bit 0 du 1er octet) doit être à 0")
    if not is_locally_administered(mac):
        return ("bit « administrée localement » absent : la plupart des cartes Wi-Fi refuseront "
                "cette adresse (2e caractère attendu : 2, 6, A ou E)")
    return None


def wifi_compatible(mac: bytes) -> bytes:
    """Même adresse avec le bit « administrée localement » posé et le bit multicast retiré (2e caractère
    2, 6, A ou E) : seule forme acceptée par les pilotes Wi-Fi sous Windows."""
    b = bytearray(mac)
    b[0] = (b[0] | 0x02) & ~0x01
    return bytes(b)


class MacNotApplied(RuntimeError):
    """Le registre a été écrit mais le pilote a gardé son adresse (valeur refusée) : l'état a été restauré."""


def random_mac(base: bytes | None = None, keep_oui: bool = False, local: bool = True) -> bytes:
    """Génère une adresse aléatoire unicast.

    `keep_oui` conserve les 3 octets fabricant de `base` à l'identique (le bit « local »
    n'est alors PAS forcé, pour ne pas altérer l'OUI). Sinon, `local` force le bit
    « administrée localement » (requis par les cartes Wi-Fi)."""
    while True:
        b = bytearray(secrets.token_bytes(6))
        if keep_oui and base is not None:
            b[0:3] = base[0:3]
        else:
            b[0] &= ~0x01  # unicast
            if local:
                b[0] |= 0x02  # administrée localement
        if bytes(b) != b"\x00" * 6:
            return bytes(b)


# --------------------------------------------------------------------------- Cartes

@dataclass
class Adapter:
    reg_subkey: str
    instance_id: str          # NetCfgInstanceId (GUID)
    description: str          # DriverDesc
    connection_name: str     # nom de la connexion ("Ethernet", "Wi-Fi"…)
    current_mac: str | None  # "AA-BB-…" ou None
    permanent_mac: str | None
    registry_override: str | None  # valeur NetworkAddress actuelle (None = aucune)
    connected: bool
    physical: bool
    wireless: bool = False

    @property
    def is_spoofed(self) -> bool:
        return bool(self.registry_override and self.registry_override.strip())

    @property
    def override_effective(self) -> bool:
        """La carte utilise VRAIMENT l'adresse écrite dans le registre (le pilote peut l'ignorer)."""
        if not self.is_spoofed or not self.current_mac:
            return False
        try:
            return parse_mac(self.registry_override) == parse_mac(self.current_mac)
        except ValueError:
            return False


def _powershell(script: str, timeout: float = 30) -> str:
    out = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
        capture_output=True, text=True, timeout=timeout, creationflags=_NO_WINDOW,
    )
    if out.returncode != 0:
        raise RuntimeError((out.stderr or "").strip() or "échec PowerShell")
    return out.stdout


def _norm_mac(value: str | None) -> str | None:
    """Normalise une MAC Get-NetAdapter ('D4-54-8B-…' ou 'D454...') en 'D4-54-8B-…'."""
    if not value:
        return None
    try:
        return fmt_mac(parse_mac(value))
    except ValueError:
        return None


def _live_adapters() -> dict[str, dict]:
    """État réel des cartes via Get-NetAdapter, indexé par InterfaceGuid (majuscules)."""
    if not IS_WINDOWS:
        return {}
    script = ("Get-NetAdapter -IncludeHidden | Select-Object "
              "Name,InterfaceDescription,MacAddress,Status,InterfaceGuid,PermanentAddress,PhysicalMediaType | "
              "ConvertTo-Json -Depth 3")
    try:
        data = json.loads(_powershell(script) or "null")
    except (RuntimeError, json.JSONDecodeError):
        return {}
    if data is None:
        return {}
    if isinstance(data, dict):
        data = [data]
    out = {}
    for a in data:
        guid = (a.get("InterfaceGuid") or "").upper()
        if guid:
            out[guid] = a
    return out


def list_adapters(include_virtual: bool = False) -> list[Adapter]:
    """Liste les cartes réseau présentes. `include_virtual` inclut les cartes non physiques."""
    if not IS_WINDOWS:
        return []
    live = _live_adapters()
    out: list[Adapter] = []
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, CLASS_KEY) as cls:
        i = 0
        while True:
            try:
                sub = winreg.EnumKey(cls, i)
            except OSError:
                break
            i += 1
            if len(sub) != 4 or not sub.isdigit():
                continue
            try:
                k = winreg.OpenKey(cls, sub)
            except OSError:
                continue
            with k:
                guid = _reg_str(k, "NetCfgInstanceId")
                if not guid:
                    continue
                info = live.get(guid.upper())
                characteristics = _reg_int(k, "Characteristics")
                physical = bool(characteristics & NCF_PHYSICAL) and not (characteristics & NCF_HIDDEN)
                if info is None or (not physical and not include_virtual):
                    continue
                override = _reg_str(k, "NetworkAddress")
                out.append(Adapter(
                    reg_subkey=sub,
                    instance_id=guid,
                    description=_reg_str(k, "DriverDesc") or "(inconnu)",
                    connection_name=info.get("Name") or "(sans nom)",
                    current_mac=_norm_mac(info.get("MacAddress")),
                    permanent_mac=_norm_mac(info.get("PermanentAddress")),
                    registry_override=override or None,
                    connected=(info.get("Status") == "Up"),
                    physical=physical,
                    wireless=_is_wireless(info, _reg_str(k, "DriverDesc") or ""),
                ))
    out.sort(key=lambda a: a.connection_name.lower())
    return out


def _is_wireless(info: dict, desc: str) -> bool:
    media = str(info.get("PhysicalMediaType") or "")
    text = f"{media} {desc} {info.get('InterfaceDescription', '')} {info.get('Name', '')}".lower()
    return "802.11" in text or "wireless" in text or "wi-fi" in text or "wifi" in text or "wlan" in text


def live_mac(instance_id: str) -> str | None:
    """Adresse MAC réellement utilisée par la carte en ce moment."""
    info = _live_adapters().get(instance_id.upper())
    return _norm_mac(info.get("MacAddress")) if info else None


def _reg_str(key, name: str) -> str | None:
    try:
        v, _ = winreg.QueryValueEx(key, name)
        return str(v) if v is not None else None
    except OSError:
        return None


def _reg_int(key, name: str) -> int:
    try:
        v, _ = winreg.QueryValueEx(key, name)
        return int(v)
    except (OSError, ValueError, TypeError):
        return 0


def read_registry_override(reg_subkey: str) -> str | None:
    if not IS_WINDOWS:
        return None
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, f"{CLASS_KEY}\\{reg_subkey}") as k:
            v = _reg_str(k, "NetworkAddress")
            return v.strip() if v and v.strip() else None
    except OSError:
        return None


def set_registry_override(reg_subkey: str, value: str | None) -> None:
    """Écrit (value) ou supprime (None) la valeur NetworkAddress. Ne redémarre pas la carte."""
    if not IS_WINDOWS:
        raise RuntimeError("Windows uniquement")
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, f"{CLASS_KEY}\\{reg_subkey}", 0,
                        winreg.KEY_SET_VALUE | winreg.KEY_READ) as k:
        if value is None:
            try:
                winreg.DeleteValue(k, "NetworkAddress")
            except FileNotFoundError:
                pass
        else:
            winreg.SetValueEx(k, "NetworkAddress", 0, winreg.REG_SZ, value)


def restart_adapter(connection_name: str) -> None:
    """Désactive puis réactive la carte pour appliquer la nouvelle adresse (administrateur)."""
    name = connection_name.replace("'", "''")
    _powershell(f"Restart-NetAdapter -Name '{name}' -Confirm:$false -ErrorAction Stop", timeout=60)


# --------------------------------------------------------------------------- Sauvegarde

def nic_dir() -> Path:
    d = data_dir() / "nic"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _log(line: str) -> None:
    try:
        with open(data_dir() / "history.log", "a", encoding="utf-8") as f:
            f.write(f"[{datetime.now():%Y-%m-%d %H:%M:%S}] {line}\n")
    except OSError:
        pass


@dataclass
class MacBackup:
    path: Path = field(default_factory=lambda: nic_dir() / "backup.json")
    data: dict = field(default_factory=lambda: {"version": 1, "computer": os.environ.get("COMPUTERNAME", ""), "entries": []})

    @classmethod
    def load(cls, path: Path | None = None) -> "MacBackup":
        p = path or (nic_dir() / "backup.json")
        store = cls(path=p)
        if p.exists():
            try:
                store.data = json.loads(p.read_text(encoding="utf-8"))
                store.data.setdefault("entries", [])
            except (OSError, json.JSONDecodeError):
                pass
        return store

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(self.data, indent=2, ensure_ascii=False), encoding="utf-8")
        tmp.replace(self.path)

    def get(self, instance_id: str) -> dict | None:
        for e in self.data["entries"]:
            if e["instance_id"].lower() == instance_id.lower():
                return e
        return None

    def capture(self, a: Adapter, force: bool = False) -> bool:
        """Sauvegarde l'état d'origine d'une carte. Ne l'écrase jamais sans `force`.
        Renvoie True si une entrée a été créée/remplacée."""
        existing = self.get(a.instance_id)
        if existing is not None and not force:
            return False
        if existing is not None:
            self.data["entries"].remove(existing)
        self.data["entries"].append({
            "instance_id": a.instance_id,
            "reg_subkey": a.reg_subkey,
            "description": a.description,
            "connection_name": a.connection_name,
            "original_registry_value": a.registry_override,
            "original_mac": a.current_mac,
            "permanent_mac": a.permanent_mac,
            "saved_at": f"{datetime.now():%Y-%m-%d %H:%M:%S}",
        })
        return True


def _norm(v: str | None) -> str | None:
    if not v:
        return None
    v = v.strip().upper()
    return v or None


def differs_from_backup(entry: dict) -> bool:
    return _norm(read_registry_override(entry["reg_subkey"])) != _norm(entry.get("original_registry_value"))


# --------------------------------------------------------------------------- Opérations

def apply_mac(adapter: Adapter, mac: bytes, restart: bool = True, backup: MacBackup | None = None,
              verify: bool = True, wait: float = 20.0) -> None:
    """Sauvegarde l'état d'origine (si pas déjà fait), écrit la nouvelle MAC, redémarre la carte et VÉRIFIE
    que le pilote l'utilise. Sinon : valeur précédente remise, MacNotApplied levée (rien n'est laissé à moitié)."""
    validate(mac)  # lève ValueError si invalide
    if adapter.wireless and not is_locally_administered(mac):
        raise ValueError(tr("Carte Wi-Fi : Windows n'accepte qu'une adresse « administrée localement » (2e caractère "
                            "2, 6, A ou E). Une adresse qui garde le préfixe du fabricant est ignorée par le pilote. "
                            "Adresse compatible proposée : {m}", m=fmt_mac(wifi_compatible(mac))))
    store = backup or MacBackup.load()
    if store.capture(adapter, force=False):
        store.save()
        _log(f"SAUVEGARDE {adapter.connection_name} [{adapter.instance_id}]")
    previous = read_registry_override(adapter.reg_subkey)
    set_registry_override(adapter.reg_subkey, to_registry(mac))
    _log(f"CHANGEMENT {adapter.connection_name} -> {to_registry(mac)}")
    if not restart:
        return
    restart_adapter(adapter.connection_name)
    if not verify:
        return
    import time
    deadline = time.monotonic() + wait
    current = None
    while time.monotonic() < deadline:
        current = live_mac(adapter.instance_id)
        if current and parse_mac(current) == mac:
            _log(f"VÉRIFIÉ {adapter.connection_name} = {fmt_mac(mac)}")
            return
        time.sleep(1.5)
    # Le pilote a gardé son adresse : on ne laisse pas une valeur « fantôme » dans le registre
    set_registry_override(adapter.reg_subkey, previous)
    restart_adapter(adapter.connection_name)
    _log(f"REFUSÉ {adapter.connection_name} : {to_registry(mac)} ignorée (adresse réelle {current}) -> restauré")
    raise MacNotApplied(tr("Le pilote de « {name} » a ignoré l'adresse {m} (adresse réelle : {cur}). La valeur "
                           "précédente a été remise. Certaines cartes (souvent Wi-Fi) refusent le changement d'adresse.",
                           name=adapter.connection_name, m=fmt_mac(mac), cur=current or "?"))


def restore_to_factory(adapter: Adapter, restart: bool = True, backup: MacBackup | None = None) -> None:
    """Supprime la surcharge : retour à la MAC gravée en usine."""
    store = backup or MacBackup.load()
    if store.capture(adapter, force=False):
        store.save()
    set_registry_override(adapter.reg_subkey, None)
    _log(f"USINE {adapter.connection_name} [{adapter.instance_id}]")
    if restart:
        restart_adapter(adapter.connection_name)


def restore_entry(entry: dict, restart: bool = True) -> None:
    """Restaure une carte à son état sauvegardé."""
    set_registry_override(entry["reg_subkey"], entry.get("original_registry_value"))
    if restart:
        restart_adapter(entry["connection_name"])
    _log(f"RESTAURATION {entry['connection_name']} -> {entry.get('original_registry_value') or '(MAC usine)'}")


def restore_all(backup: MacBackup | None = None) -> tuple[list[str], list[str]]:
    """Restaure toutes les cartes modifiées. Renvoie (succès, erreurs)."""
    store = backup or MacBackup.load()
    ok, err = [], []
    for e in store.data["entries"]:
        if not differs_from_backup(e):
            continue
        try:
            restore_entry(e, restart=True)
            ok.append(e["connection_name"])
        except Exception as exc:  # noqa: BLE001 — on rapporte toutes les erreurs
            err.append(f"{e['connection_name']} : {exc}")
    return ok, err
