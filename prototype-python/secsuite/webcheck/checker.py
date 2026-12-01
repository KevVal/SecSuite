"""Évaluation de la fiabilité d'un site (clearweb ou .onion) : listes + signaux heuristiques."""

from __future__ import annotations

from dataclasses import dataclass, field

from . import domains as D
from .lists import (BRANDS, SHORTENERS, SUSPICIOUS_TLDS, TRUSTED_BUILTIN, TRUSTED_SUFFIXES, USER_CONTENT,
                    USER_CONTENT_HOSTS, SiteLists)
from ..i18n import tr

LEVELS = {
    "trusted": tr("Site fiable"),
    "known": tr("Site reconnu"),
    "safe": tr("Aucun signal d'alerte"),
    "suspicious": tr("Site suspect"),
    "scam": tr("Arnaque / site dangereux"),
}
PHISHING_WORDS = ("login", "signin", "verify", "verification", "secure", "update", "account", "wallet",
                  "confirm", "unlock", "gift", "bonus", "remboursement", "colis", "amende", "suspendu")


@dataclass
class Signal:
    severity: str   # ok | info | warn | danger
    text: str
    weight: int = 0


@dataclass
class WebVerdict:
    address: D.ParsedAddress
    level: str
    score: int
    signals: list[Signal] = field(default_factory=list)

    @property
    def label(self) -> str:
        return LEVELS[self.level]


def _level(score: int) -> str:
    return "scam" if score >= 60 else "suspicious" if score >= 25 else "safe"


def _is_trusted(host: str, registered: str, lists: SiteLists) -> bool:
    user = lists.user["trusted_domains"]
    if host in user:
        return True
    if host in USER_CONTENT_HOSTS:  # contenu publié par n'importe qui, même sur un domaine de confiance
        return False
    return (registered in TRUSTED_BUILTIN or registered in user
            or any(host.endswith(s) for s in TRUSTED_SUFFIXES))


CATEGORY_TEXT = {
    "malware": "Domaine connu pour distribuer des logiciels malveillants ou piloter des machines infectées ({src}).",
    "phishing": "Domaine répertorié dans les bases publiques de phishing ({src}).",
    "scam": "Faux site marchand ou escroquerie répertorié ({src}).",
}


def check(address: str, lists: SiteLists) -> WebVerdict:
    a = D.parse(address)
    return _check_onion(a, lists) if a.is_onion else _check_clearweb(a, lists)


def _check_onion(a: D.ParsedAddress, lists: SiteLists) -> WebVerdict:
    sig: list[Signal] = []
    host = D.onion_label(a.host) + ".onion"
    trusted, scam = lists.user["trusted_onions"], lists.user["scam_onions"]
    if host in scam:
        return WebVerdict(a, "scam", 100, [Signal("danger", tr("Adresse présente dans votre liste d'arnaques .onion."), 100)])
    version = D.onion_version(a.host)
    if version == 2:
        sig.append(Signal("danger", tr("Adresse .onion v2 : ce format est abandonné par Tor depuis 2021, "
                                    "elle ne peut plus fonctionner. Probable faux lien."), 70))
    elif version is None:
        sig.append(Signal("danger", "Format d'adresse .onion invalide.", 70))
    elif not D.onion_v3_valid(a.host):
        sig.append(Signal("danger", tr("Somme de contrôle invalide : adresse altérée ou mal recopiée."), 80))
    else:
        sig.append(Signal("ok", "Adresse .onion v3 cryptographiquement valide."))

    if host in trusted:
        sig.append(Signal("ok", tr("Adresse officielle enregistrée dans votre base de confiance.")))
        return WebVerdict(a, "trusted", 0, sig)

    imitated = D.onion_lookalike(host, trusted)
    if imitated:
        sig.append(Signal("danger", tr('Ressemble à une adresse de confiance ({v}…{v2}) sans être identique : clone de phishing typique du dark web.', v=imitated[:10], v2=imitated[-12:]), 90))
    else:
        sig.append(Signal("info", tr("Adresse inconnue de votre base : vérifiez-la auprès de la source officielle "
                                  "(en-tête Onion-Location du site clearweb, annonce signée…)."), 10))
    score = min(sum(s.weight for s in sig), 100)
    return WebVerdict(a, _level(score), score, sig)


def _check_clearweb(a: D.ParsedAddress, lists: SiteLists) -> WebVerdict:
    sig: list[Signal] = []
    host, reg = a.host, a.registered
    url_key = (a.raw if "://" in a.raw else f"http://{a.raw}").lower().rstrip("/")

    # 1. Listes noires (prioritaires, y compris sur des plateformes légitimes)
    if host in lists.user["scam_domains"] or reg in lists.user["scam_domains"]:
        return WebVerdict(a, "scam", 100, [Signal("danger", tr("Présent dans votre liste personnelle d'arnaques."), 100)])
    if url_key in lists.feed_urls or url_key.replace("http://", "https://") in lists.feed_urls:
        return WebVerdict(a, "scam", 100, [Signal("danger", "URL signalée comme phishing actif (OpenPhish).", 100)])
    trusted = _is_trusted(host, reg, lists)
    # Plateforme de contenu (sites.google.com, *.github.io…) : une entrée « plateforme entière » dans une liste
    # signalerait toutes ses pages légitimes ; seule l'URL exacte (OpenPhish) ou le sous-domaine précis comptent.
    platform_host = host in USER_CONTENT_HOSTS or host in USER_CONTENT
    platform_reg = reg in USER_CONTENT or reg in TRUSTED_BUILTIN
    cats = [] if trusted else lists.categories_of(None if platform_host else host, None if platform_reg else reg)
    if cats:
        return WebVerdict(a, "scam", 100, [Signal("danger", tr(CATEGORY_TEXT[c], src=", ".join(lists.feed_labels(c))), 100)
                                           for c in cats])

    # 2. Liste blanche
    if trusted:
        sig.append(Signal("ok", tr('« {reg} » fait partie des sites de confiance.', reg=reg)))
        if a.scheme == "http":
            sig.append(Signal("warn", tr("Connexion non chiffrée (http) : préférez https://.")))
        return WebVerdict(a, "trusted", 0, sig)

    # 3. Signaux heuristiques
    labels = host.split(".")
    tokens = set(t for part in labels for t in part.split("-"))
    if a.is_ip:
        sig.append(Signal("danger", tr("Adresse IP au lieu d'un nom de domaine."), 35))
    if a.has_userinfo:
        sig.append(Signal("danger", tr("Contient « @ » : la vraie destination est masquée après ce symbole."), 40))
    if "xn--" in host:
        sig.append(Signal("danger", tr("Nom de domaine en punycode (xn--) : possibles caractères imitant d'autres lettres."), 30))
    elif any(ord(c) > 127 for c in host):
        sig.append(Signal("danger", tr("Caractères non latins dans le domaine (homoglyphes)."), 30))
    if a.scheme == "http":
        sig.append(Signal("warn", tr("Connexion non chiffrée (http)."), 10))
    if labels[-1] in SUSPICIOUS_TLDS:
        sig.append(Signal("warn", tr('Extension .{v} très utilisée par les sites frauduleux.', v=labels[-1]), 15))
    if reg in SHORTENERS:
        sig.append(Signal("warn", tr("Lien raccourci : la destination réelle est cachée."), 15))
    if len(labels) - len(reg.split(".")) >= 3:
        sig.append(Signal("warn", tr("Nombreux sous-domaines (technique pour faire apparaître un nom connu)."), 10))
    if host.count("-") >= 3:
        sig.append(Signal("warn", tr("Nombreux tirets dans le domaine."), 10))

    reg_label = reg.split(".")[0]
    for brand, legit in BRANDS.items():
        if reg in legit:
            continue
        in_host = brand in tokens or (len(brand) >= 5 and brand in host.replace("-", ""))
        if in_host:
            sig.append(Signal("danger", tr('Utilise le nom « {brand} » alors que le site officiel est {v}.', brand=brand, v=', '.join(sorted(legit)[:2])), 45))
            break
        if len(brand) >= 5 and 0 < D.levenshtein(reg_label, brand, 2) <= 2:
            sig.append(Signal("danger", tr('Domaine très proche de « {brand} » (typosquatting).', brand=brand), 45))
            break

    words = [w for w in PHISHING_WORDS if w in (host + a.path).lower()]
    if words:
        sig.append(Signal("warn", tr("Mots fréquents dans le phishing : ") + ", ".join(words[:4]) + ".", min(5 * len(words), 15)))

    score = min(sum(s.weight for s in sig), 100)
    # Popularité (Tranco) : signal positif, jamais pour les hébergeurs de contenu utilisateur
    user_content = host in USER_CONTENT_HOSTS or (reg in USER_CONTENT and host != reg)
    rank = None if user_content else lists.rank(reg)
    if user_content:
        sig.append(Signal("warn", tr("Page hébergée sur une plateforme où n'importe qui peut publier ({reg}) : le nom "
                                     "de la plateforme ne garantit rien sur le contenu.", reg=reg), 10))
        score = min(score + 10, 100)
    elif rank:
        sig.insert(0, Signal("ok", tr("Site très fréquenté : n° {rank} mondial (classement Tranco). Popularité ne veut "
                                      "pas dire sécurité, mais les sites d'arnaque y figurent rarement.",
                                      rank=f"{rank:,}".replace(",", " "))))
        score = max(score - 30, 0)
        if score < 25:
            return WebVerdict(a, "known", score, sig)
    if not sig:
        sig.append(Signal("info", tr("Aucun signal d'alerte, mais ce site n'est pas dans la base de confiance.")))
    return WebVerdict(a, _level(score), score, sig)
