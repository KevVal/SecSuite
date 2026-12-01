"""Client VirusTotal API v3 (recherche par empreinte uniquement : aucun fichier n'est envoyé)."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass

from ..config import USER_AGENT, get_secret
from ..i18n import tr

API_URL = "https://www.virustotal.com/api/v3/files/{sha256}"


class VirusTotalError(Exception):
    pass


@dataclass
class VtReport:
    found: bool
    malicious: int = 0
    suspicious: int = 0
    undetected: int = 0
    harmless: int = 0


class VirusTotalClient:
    def __init__(self, api_key: str, timeout: float = 15.0):
        if not api_key:
            raise ValueError(tr("Clé API VirusTotal manquante (VT_API_KEY dans .env)."))
        self.api_key = api_key
        self.timeout = timeout

    @classmethod
    def from_env(cls) -> "VirusTotalClient | None":
        key = get_secret("VT_API_KEY")
        return cls(key) if key else None

    def lookup(self, sha256: str) -> VtReport:
        req = urllib.request.Request(
            API_URL.format(sha256=sha256),
            headers={"x-apikey": self.api_key, "accept": "application/json", "User-Agent": USER_AGENT},
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                data = json.load(resp)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return VtReport(found=False)
            if exc.code in (401, 403):
                raise VirusTotalError("Clé API VirusTotal refusée.") from exc
            if exc.code == 429:
                raise VirusTotalError(tr("Quota VirusTotal dépassé (4 requêtes/min en gratuit).")) from exc
            raise VirusTotalError(tr('Erreur HTTP VirusTotal {code}', code=exc.code)) from exc
        except (urllib.error.URLError, TimeoutError) as exc:
            raise VirusTotalError(tr('VirusTotal injoignable : {exc}', exc=exc)) from exc
        stats = data["data"]["attributes"]["last_analysis_stats"]
        return VtReport(
            found=True,
            malicious=stats.get("malicious", 0),
            suspicious=stats.get("suspicious", 0),
            undetected=stats.get("undetected", 0),
            harmless=stats.get("harmless", 0),
        )
