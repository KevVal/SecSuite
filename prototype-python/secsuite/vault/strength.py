"""Audit de robustesse des mots de passe (estimation d'entropie + réutilisation)."""

from __future__ import annotations

import math
import string
from collections import Counter
from dataclasses import dataclass

from ..i18n import tr

LEVELS = (tr("Très faible"), tr("Faible"), tr("Moyen"), tr("Bon"), tr("Excellent"))


@dataclass
class Strength:
    score: int          # 0..4
    label: str
    entropy_bits: float


def estimate(password: str) -> Strength:
    if not password:
        return Strength(0, LEVELS[0], 0.0)
    pool = 0
    if any(c in string.ascii_lowercase for c in password):
        pool += 26
    if any(c in string.ascii_uppercase for c in password):
        pool += 26
    if any(c in string.digits for c in password):
        pool += 10
    if any(not c.isalnum() for c in password):
        pool += 33
    # Pénalise les répétitions : on compte les caractères distincts, pas la longueur brute
    effective_len = min(len(password), len(set(password)) * 2)
    bits = effective_len * math.log2(max(pool, 2))
    score = 0 if bits < 28 else 1 if bits < 40 else 2 if bits < 60 else 3 if bits < 80 else 4
    return Strength(score, LEVELS[score], round(bits, 1))


# --- Estimation du temps de cassage (force brute) ---------------------------------
# Vitesses d'attaque de référence (essais par seconde), en ordres de grandeur :
ATTACK_SCENARIOS = [
    (tr("Attaque en ligne (site qui limite les essais)"), 1e2),
    (tr("Hors ligne, hachage lent (bcrypt / Argon2)"), 1e4),
    (tr("Hors ligne, hachage rapide, 1 carte graphique"), 1e11),
    (tr("Hors ligne, hachage rapide, 1 000 cartes graphiques"), 1e14),
]


def random_entropy(length: int, pool: int) -> float:
    """Entropie d'un mot de passe tiré au hasard (générateur) : longueur × log2(taille de l'alphabet)."""
    return length * math.log2(pool) if pool > 1 and length > 0 else 0.0


def crack_seconds(bits: float, rate: float) -> float:
    """Temps moyen pour trouver le mot de passe : la moitié de l'espace des possibilités."""
    return (2 ** bits) / 2 / rate if bits < 1024 else float("inf")


def format_duration(seconds: float) -> str:
    if seconds < 1:
        return tr("instantané")
    # Singulier / pluriel en phrases complètes : chaque langue a ses propres règles d'accord
    plural = lambda n, one, many: tr(one, n=n) if n < 2 else tr(many, n=n)
    value = seconds
    for one, many, size in (("{n} seconde", "{n} secondes", 60), ("{n} minute", "{n} minutes", 60),
                            ("{n} heure", "{n} heures", 24), ("{n} jour", "{n} jours", 365.25)):
        if value < size:
            return plural(int(value), one, many)
        value /= size
    years = value
    if years < 1e3:
        return plural(int(years), "{n} an", "{n} ans")
    if years < 1e6:
        return tr("{n} mille ans", n=f"{years / 1e3:.0f}")
    if years < 1e9:
        return plural(round(years / 1e6), "{n} million d'années", "{n} millions d'années")
    if years < 1.4e10:
        return plural(round(years / 1e9), "{n} milliard d'années", "{n} milliards d'années")
    return tr("plus que l'âge de l'Univers")


def crack_report(bits: float) -> list[tuple[str, str]]:
    return [(name, format_duration(crack_seconds(bits, rate))) for name, rate in ATTACK_SCENARIOS]


def reused(passwords: dict[str, str]) -> dict[str, list[str]]:
    """Retourne {site: [autres sites partageant le même mot de passe]}."""
    counts = Counter(passwords.values())
    by_pwd: dict[str, list[str]] = {}
    for site, pwd in passwords.items():
        if counts[pwd] > 1:
            by_pwd.setdefault(pwd, []).append(site)
    return {site: [s for s in sites if s != site] for sites in by_pwd.values() for site in sites}
