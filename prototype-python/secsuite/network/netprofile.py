"""Type du réseau actuel : domestique / privé, public, entreprise — pour adapter la protection (VPN automatique).

Sources (lecture seule) :
  - Windows : Get-NetConnectionProfile → catégorie choisie à la première connexion (Public / Privé / Domaine).
    Windows propose « Public » par défaut : beaucoup de box domestiques sont donc classées « Public ».
  - Wi-Fi : netsh wlan show interfaces → SSID et authentification (réseau OUVERT sans mot de passe = public).
  - Indice : nom de box d'opérateur (Bbox, Livebox, Freebox…) = probablement domestique.
  - Réseaux de confiance marqués par l'utilisateur (préférence « trusted_networks »).
Les interfaces de tunnel (VPN) sont ignorées : on qualifie le réseau PHYSIQUE.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from dataclasses import dataclass, field

from ..i18n import tr

_NO_WINDOW = 0x08000000 if os.name == "nt" else 0
CATEGORIES = {0: "Public", 1: "Private", 2: "DomainAuthenticated", "0": "Public", "1": "Private", "2": "DomainAuthenticated"}
ISP_BOX = re.compile(r"^(Bbox|Livebox|Freebox|SFR|NEUF|RED-|Vodafone|FRITZ!?Box|Sky|BT-|BTHub|TP-Link|NETGEAR|ASUS|"
                     r"Linksys|Proximus|Telenet|Movistar|MiFibra|MIWIFI|Fastweb|TIM-|Ziggo|Swisscom|Sunrise|Salt_|"
                     r"VM[0-9]|Virgin|Orange|Bouygues|Free_|Livebox-|Xfinity|SpectrumSetup|ATT|Telekom|o2-|Vodafone-)", re.I)


@dataclass
class NetInfo:
    interface: str = ""
    name: str = ""                 # SSID (Wi-Fi) ou nom du profil Windows
    category: str = ""             # Public | Private | DomainAuthenticated
    wifi: bool = False
    auth: str = ""                 # « WPA3-Personnel », « Ouvert »…
    connectivity: str = ""
    kind: str = "offline"          # public | private | domain | offline
    reasons: list[str] = field(default_factory=list)
    trusted: bool = False
    isp_box: bool = False

    @property
    def open_wifi(self) -> bool:
        a = self.auth.lower()
        return self.wifi and (a.startswith(("ouvert", "open")) or a in ("", "none", "aucune") and bool(self.name))

    @property
    def key(self) -> str:
        return self.name


def parse_profiles(text: str) -> list[dict]:
    try:
        data = json.loads(text or "[]")
    except ValueError:
        return []
    if isinstance(data, dict):
        data = [data]
    out = []
    for p in data:
        cat = p.get("NetworkCategory")
        out.append({"interface": p.get("InterfaceAlias", ""), "name": p.get("Name", ""),
                    "category": CATEGORIES.get(cat, str(cat or "")), "connectivity": str(p.get("IPv4Connectivity", ""))})
    return out


def parse_wlan(text: str) -> dict:
    """netsh wlan show interfaces (français ou anglais) → {ssid, auth, connected}."""
    out = {"ssid": "", "auth": "", "connected": False}
    for line in (text or "").splitlines():
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        k, v = key.strip().lower(), value.strip()
        if k == "ssid":
            out["ssid"] = v
        elif k in ("authentification", "authentication"):
            out["auth"] = v
        elif k in ("état", "state", "etat"):
            out["connected"] = v.lower() in ("connecté", "connected")
    return out


def classify(info: NetInfo, trusted: set[str]) -> NetInfo:
    info.reasons = []
    info.trusted = bool(info.key) and info.key in trusted
    info.isp_box = bool(ISP_BOX.match(info.name or ""))
    if not info.interface:
        info.kind = "offline"
        return info
    if info.open_wifi:
        info.kind = "public"
        info.reasons.append(tr("Wi-Fi ouvert sans mot de passe : tout le monde à proximité peut s'y connecter et observer le trafic."))
        return info
    if info.category == "DomainAuthenticated":
        info.kind = "domain"
        info.reasons.append(tr("Réseau d'entreprise (domaine Windows)."))
        return info
    if info.trusted:
        info.kind = "private"
        info.reasons.append(tr("Vous avez marqué ce réseau comme réseau de confiance."))
        return info
    if info.category == "Private":
        info.kind = "private"
        info.reasons.append(tr("Windows classe ce réseau comme privé."))
        return info
    info.kind = "public"
    info.reasons.append(tr("Windows classe ce réseau comme public (choix par défaut à la première connexion)."))
    if info.isp_box:
        info.reasons.append(tr("Le nom ressemble à une box d'opérateur ({name}) : c'est probablement votre réseau domestique. "
                               "Marquez-le comme réseau de confiance s'il est à vous.", name=info.name))
    if info.wifi and info.auth:
        info.reasons.append(tr("Sécurité Wi-Fi : {auth}.", auth=info.auth))
    return info


def _run(cmd: list[str]) -> str:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, creationflags=_NO_WINDOW, timeout=20,
                           encoding="utf-8", errors="replace")
        return r.stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def current(trusted: set[str] | None = None) -> NetInfo:
    """Réseau physique principal (ignore les tunnels VPN)."""
    from .leaktest import is_transition_interface, is_tunnel_interface
    profiles = parse_profiles(_run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                                    "[Console]::OutputEncoding=[Text.Encoding]::UTF8; Get-NetConnectionProfile | "
                                    "Select-Object InterfaceAlias,Name,NetworkCategory,IPv4Connectivity | ConvertTo-Json"]))
    physical = [p for p in profiles if not (is_tunnel_interface(p["interface"])
                                            or is_transition_interface(p["interface"]))]
    if not physical:
        return classify(NetInfo(), trusted or set())
    best = next((p for p in physical if "internet" in p["connectivity"].lower()), physical[0])
    info = NetInfo(best["interface"], best["name"], best["category"], connectivity=best["connectivity"])
    if "wi-fi" in best["interface"].lower() or "wlan" in best["interface"].lower() or "wireless" in best["interface"].lower():
        w = parse_wlan(_run(["netsh", "wlan", "show", "interfaces"]))
        info.wifi = True
        info.auth = w["auth"]
        if w["ssid"]:
            info.name = w["ssid"]
    return classify(info, trusted or set())


KIND_LABELS = {"public": "Réseau public", "private": "Réseau domestique / privé", "domain": "Réseau d'entreprise",
               "offline": "Hors ligne"}
