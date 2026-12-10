"""Client de vérification d'activation (CLIENT PUBLIC).

Flux : au démarrage et périodiquement, l'app envoie en HTTPS `POST <url>/api/v1/device/status`
un corps MINIMAL `{machine_hwid, app_version}` et lit `{status, message?, support_url?}`.

Règles de sûreté :
  * `status == "blocked"` (réponse EXPLICITE du serveur) → on verrouille proprement l'app (message + support),
    sans jamais toucher au système de l'utilisateur.
  * tout le reste (hors ligne, serveur injoignable, réponse illisible, HTTP != 200) → FAIL-OPEN : l'app
    continue de fonctionner. On ne bloque JAMAIS sur une incertitude réseau.
  * L'URL du serveur est lue dans la config/env ; VIDE par défaut → fonction désactivée (le dépôt public
    n'embarque aucune adresse de serveur).

Les fonctions `parse_response` et `evaluate` sont PURES (testables sans réseau).
"""

from __future__ import annotations

import json
import os
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field

STATUS_PATH = "/api/v1/device/status"
_VALID_STATUS = ("active", "blocked", "unknown", "offline", "disabled")

# Texte de DIVULGATION montré au 1er lancement et rappelé dans Paramètres (traduit à l'affichage).
DISCLOSURE_TEXT = (
    "Pour valider votre licence, cette application vérifie en ligne, au démarrage, un identifiant "
    "d'appareil anonyme (empreinte matérielle chiffrée à sens unique) et le numéro de version. "
    "Aucune donnée personnelle, aucun fichier, aucun nom d'appareil ni localisation n'est transmis. "
    "Si la vérification est impossible (hors ligne), l'application continue de fonctionner normalement."
)


def license_url() -> str:
    """URL publique du serveur de licence (SANS la route). Vide = vérification désactivée."""
    return (os.environ.get("SECSUITE_LICENSE_URL") or "").strip().rstrip("/")


# --------------------------------------------------------------------------- état persistant
@dataclass
class LicenseState:
    status: str = "unknown"          # dernier statut EXPLICITE connu (active/blocked/unknown)
    last_check: float = 0.0          # horodatage du dernier contact serveur réussi
    last_seen_online: float = 0.0    # horodatage du dernier contact réseau (même réponse neutre)
    message: str = ""
    support_url: str = ""
    blocked_since: float = 0.0

    def to_dict(self) -> dict:
        return {
            "status": self.status, "last_check": self.last_check,
            "last_seen_online": self.last_seen_online, "message": self.message,
            "support_url": self.support_url, "blocked_since": self.blocked_since,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "LicenseState":
        d = d or {}
        return cls(
            status=str(d.get("status", "unknown")),
            last_check=float(d.get("last_check", 0) or 0),
            last_seen_online=float(d.get("last_seen_online", 0) or 0),
            message=str(d.get("message", "") or ""),
            support_url=str(d.get("support_url", "") or ""),
            blocked_since=float(d.get("blocked_since", 0) or 0),
        )


# --------------------------------------------------------------------------- pur : analyse réponse
def parse_response(data) -> "dict":
    """PUR : normalise la réponse serveur en {status, message, support_url}. Inconnu → 'unknown'."""
    if not isinstance(data, dict):
        return {"status": "unknown", "message": "", "support_url": ""}
    status = str(data.get("status", "")).strip().lower()
    if status not in ("active", "blocked"):
        status = "unknown"
    return {
        "status": status,
        "message": str(data.get("message", "") or "")[:500],
        "support_url": str(data.get("support_url", "") or "")[:300],
    }


# --------------------------------------------------------------------------- pur : décision verrou
def evaluate(state: LicenseState) -> bool:
    """PUR : l'app doit-elle être verrouillée ? UNIQUEMENT si le dernier statut explicite = 'blocked'.
    Fail-open : 'unknown'/'offline'/jamais contacté ne verrouillent pas."""
    return state.status == "blocked"


# --------------------------------------------------------------------------- impur : requête réseau
def check_status(url: str, hwid: str, app_version: str, timeout: float = 6.0) -> "dict":
    """POST minimal au serveur. Renvoie parse_response(...) ou {'status':'offline'} si injoignable.
    N'envoie QUE {machine_hwid, app_version} (minimisation)."""
    if not url:
        return {"status": "disabled", "message": "", "support_url": ""}
    endpoint = url.rstrip("/") + STATUS_PATH
    payload = json.dumps({"machine_hwid": hwid, "app_version": app_version}).encode("utf-8")
    req = urllib.request.Request(endpoint, data=payload, method="POST",
                                 headers={"Content-Type": "application/json",
                                          "User-Agent": "SecuritySuiteAIO-license/1"})
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            if resp.status != 200:
                return {"status": "offline", "message": "", "support_url": ""}
            body = resp.read(65536).decode("utf-8", "replace")
        return parse_response(json.loads(body))
    except (urllib.error.URLError, OSError, ValueError, TimeoutError):
        return {"status": "offline", "message": "", "support_url": ""}


def run_check(state: LicenseState, app_version: str, hwid: str | None = None,
              now: float | None = None, timeout: float = 6.0) -> LicenseState:
    """Effectue une vérification et renvoie l'état MIS À JOUR (fail-open). Pur côté décision ; le réseau
    est isolé dans check_status. `hwid`/`now` injectables pour les tests."""
    now = time.time() if now is None else now
    url = license_url()
    if not url:
        return state  # vérification désactivée : on ne change rien
    if hwid is None:
        from .hwid import machine_hwid
        hwid = machine_hwid()
    res = check_status(url, hwid, app_version, timeout=timeout)
    st = res.get("status", "offline")
    new = LicenseState.from_dict(state.to_dict())
    if st in ("active", "blocked"):
        new.last_check = now
        new.last_seen_online = now
        new.status = st
        new.message = res.get("message", "")
        new.support_url = res.get("support_url", "")
        new.blocked_since = now if st == "blocked" and state.status != "blocked" else state.blocked_since
        if st != "blocked":
            new.blocked_since = 0.0
    elif st == "offline":
        new.last_seen_online = now  # on a tenté : pas de changement de statut (fail-open)
    return new
