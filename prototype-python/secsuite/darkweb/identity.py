"""Surveillance d'identité : e-mail, pseudo, téléphone, carte bancaire, n° de sécurité sociale, adresse.

Règle de confidentialité : une donnée n'est transmise à un service externe QUE si ce service
est le seul moyen de vérifier ET que la donnée est peu sensible (adresse e-mail).
  - Mot de passe            → k-Anonymity HIBP (5 caractères d'empreinte, voir hibp.py)
  - E-mail                  → XposedOrNot (gratuit) et/ou Have I Been Pwned (clé HIBP_API_KEY)
  - Carte bancaire / NIR    → JAMAIS envoyés : contrôle de validité local + conduite à tenir
  - Pseudo / téléphone / adresse → aucune base publique fiable : conseils de vérification
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Callable

from ..config import USER_AGENT, get_secret
from ..i18n import tr

XON_URL = "https://api.xposedornot.com/v1/check-email/{email}"
HIBP_URL = "https://haveibeenpwned.com/api/v3/breachedaccount/{email}?truncateResponse=true"
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

KINDS = {
    "password": tr("Mot de passe"),
    "email": tr("Adresse e-mail"),
    "username": tr("Pseudo / nom d'utilisateur"),
    "phone": tr("Numéro de téléphone"),
    "card": tr("Carte bancaire"),
    "nir": tr("N° de sécurité sociale"),
    "address": tr("Adresse postale"),
}


class IdentityError(Exception):
    pass


@dataclass
class IdentityReport:
    kind: str
    state: str                      # ok | danger | warn | info
    summary: str
    breaches: list[str] = field(default_factory=list)
    advice: list[str] = field(default_factory=list)
    sent_to: list[str] = field(default_factory=list)   # services ayant reçu la donnée (transparence)


def _get_json(url: str, headers: dict | None = None, timeout: float = 15):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8") or "null")
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return 404, None
        raise IdentityError(tr('Service indisponible (HTTP {code}).', code=exc.code)) from exc
    except (urllib.error.URLError, TimeoutError, ValueError) as exc:
        raise IdentityError(tr('Service injoignable : {exc}', exc=exc)) from exc


# --- E-mail ---------------------------------------------------------------------
def email_breaches(email: str, fetch: Callable = _get_json) -> tuple[list[str], list[str]]:
    """Renvoie (fuites, services interrogés)."""
    email = email.strip().lower()
    if not EMAIL_RE.match(email):
        raise IdentityError("Adresse e-mail invalide.")
    quoted = urllib.parse.quote(email)
    found: set[str] = set()
    used: list[str] = []

    status, data = fetch(XON_URL.format(email=quoted))
    used.append("XposedOrNot")
    if status == 200 and isinstance(data, dict) and data.get("breaches"):
        for group in data["breaches"]:
            found.update(group if isinstance(group, list) else [group])

    key = get_secret("HIBP_API_KEY")
    if key:
        status, data = fetch(HIBP_URL.format(email=quoted), {"hibp-api-key": key})
        used.append("Have I Been Pwned")
        if status == 200 and isinstance(data, list):
            found.update(b.get("Name", "?") for b in data)
    return sorted(found, key=str.lower), used


# --- Contrôles locaux --------------------------------------------------------------
def luhn_valid(number: str) -> bool:
    digits = [int(c) for c in re.sub(r"\D", "", number)]
    if not 12 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def format_expiry_input(text: str, deleting: bool = False) -> str:
    """Mise en forme pendant la saisie de l'expiration : « 0427 » → « 04/27 », « 4 » → « 04/ ».

    deleting=True (touche Retour arrière / Suppr) : le « / » n'est pas réinséré, pour pouvoir l'effacer.
    """
    m = re.fullmatch(r"\s*(\d{1,2})\s*/\s*(\d{4})\s*", text)  # collage « 4/2027 » ou « 04/2027 »
    if m:
        return f"{int(m.group(1)):02d}/{m.group(2)[-2:]}"
    digits = re.sub(r"\D", "", text)[:4]
    if len(digits) == 1 and digits > "1" and not deleting:
        digits = "0" + digits  # aucun mois ne commence par 2-9
    if len(digits) > 2 or (len(digits) == 2 and not deleting):
        return f"{digits[:2]}/{digits[2:]}"
    return digits


def card_network(number: str) -> str:
    """Réseau d'après le préfixe IIN/BIN. L'ordre compte : les plages les plus précises d'abord
    (Discover 622126-622925 avant UnionPay 62, Discover/UnionPay avant Maestro 56-69)."""
    n = re.sub(r"\D", "", number)

    def p(k: int) -> int:
        return int(n[:k]) if len(n) >= k else -1

    if p(2) in (34, 37):
        return "American Express"
    if 300 <= p(3) <= 305 or p(4) == 3095 or p(2) in (36, 38, 39):
        return "Diners Club"
    if 3528 <= p(4) <= 3589:
        return "JCB"
    if n.startswith("4"):
        return "Visa"
    if 51 <= p(2) <= 55 or 2221 <= p(4) <= 2720:
        return "Mastercard"
    if p(4) == 6011 or 644 <= p(3) <= 649 or p(2) == 65 or 622126 <= p(6) <= 622925:
        return "Discover"
    if p(2) == 62:
        return "UnionPay"
    if p(2) == 50 or 56 <= p(2) <= 69:
        return "Maestro"
    return "Autre réseau"


def nir_valid(nir: str) -> bool:
    """N° de sécurité sociale français (13 caractères + clé de 2 chiffres, Corse 2A/2B gérée)."""
    s = re.sub(r"\s", "", nir).upper()
    if not re.fullmatch(r"[12][0-9]{2}[0-9]{2}(?:[0-9]{2}|2A|2B)[0-9]{6}[0-9]{2}", s):
        return False
    body, key = s[:13], int(s[13:])
    if "2A" in body[5:7] or "2B" in body[5:7]:
        number = int(body.replace("2A", "19").replace("2B", "18")) - (1000000 if body[5:7] == "2A" else 2000000)
    else:
        number = int(body)
    return key == 97 - (number % 97)


def _mask(value: str, keep: int = 4) -> str:
    v = re.sub(r"\s", "", value)
    return "•" * max(len(v) - keep, 0) + v[-keep:]


ADVICE = {
    "card": [
        tr("Si vous pensez qu'elle a fuité : faites opposition immédiatement (numéro au dos de la carte, "
        "ou serveur interbancaire 0 892 705 705)."),
        tr("Activez les notifications de paiement et la validation 3-D Secure dans l'application de votre banque."),
        tr("Préférez les cartes virtuelles / e-cartes pour les achats en ligne."),
        tr("Ne communiquez jamais un code reçu par SMS : votre banque ne vous le demandera jamais."),
    ],
    "nir": [
        tr("Ne transmettez votre n° de sécurité sociale qu'aux organismes officiels (ameli.fr, employeur, mutuelle)."),
        tr("En cas d'usurpation : déposez plainte et signalez-la à votre CPAM ; la CNIL et "
        "cybermalveillance.gouv.fr détaillent la procédure."),
        tr("Méfiez-vous des faux SMS « carte Vitale à renouveler » : c'est une arnaque très répandue."),
    ],
    "username": [
        tr("Aucune base publique fiable ne permet de rechercher un pseudo dans les fuites."),
        tr("Vérifiez plutôt l'adresse e-mail associée à ce pseudo (onglet E-mail)."),
        tr("Utilisez un pseudo différent pour les services sensibles afin de limiter le recoupement."),
    ],
    "phone": [
        tr("Aucune base publique fiable ne permet de vérifier un numéro sans l'exposer."),
        tr("Inscrivez-vous gratuitement sur bloctel.gouv.fr contre le démarchage téléphonique."),
        tr("Transférez les SMS frauduleux au 33700 (service officiel de signalement)."),
        tr("Activez la protection contre le transfert de ligne (SIM swap) auprès de votre opérateur."),
    ],
    "address": [
        tr("Une adresse postale ne peut pas être vérifiée dans les fuites sans être transmise."),
        tr("Réduisez son exposition : annuaires (opposition auprès de l'opérateur), réseaux sociaux, "
        "liste « Bloctel » et liste Robinson pour le courrier publicitaire."),
    ],
}


def check(kind: str, value: str) -> IdentityReport:
    value = value.strip()
    if not value:
        raise IdentityError("Valeur vide.")
    if kind == "email":
        breaches, used = email_breaches(value)
        if breaches:
            return IdentityReport(kind, "danger", tr('Cette adresse apparaît dans {n} fuite(s) de données.', n=len(breaches)),
                                  breaches, [tr("Changez le mot de passe des services concernés et de tout site "
                                             "où il était réutilisé."), tr("Activez la double authentification (2FA)."),
                                             tr("Méfiez-vous des e-mails de phishing personnalisés qui exploitent ces fuites.")],
                                  used)
        return IdentityReport(kind, "ok", tr("Aucune fuite connue pour cette adresse."), [], [], used)
    if kind == "card":
        if not luhn_valid(value):
            return IdentityReport(kind, "warn", tr("Numéro de carte invalide (contrôle de Luhn)."), advice=ADVICE["card"])
        return IdentityReport(kind, "info", tr("Carte {v} {v2} valide. Ce numéro n'a été envoyé à aucun service : il ne peut pas être vérifié en ligne sans s'exposer à un risque.", v=card_network(value), v2=_mask(value)), advice=ADVICE["card"])
    if kind == "nir":
        if not nir_valid(value):
            return IdentityReport(kind, "warn", tr("Numéro de sécurité sociale invalide (clé de contrôle incorrecte)."),
                                  advice=ADVICE["nir"])
        return IdentityReport(kind, "info", tr("N° {v} valide. Il n'a été envoyé à aucun service.", v=_mask(value)),
                              advice=ADVICE["nir"])
    if kind in ("username", "phone", "address"):
        return IdentityReport(kind, "info", tr("Vérification en ligne impossible sans exposer cette donnée."),
                              advice=ADVICE[kind])
    raise IdentityError(tr('Type inconnu : {kind}', kind=kind))
