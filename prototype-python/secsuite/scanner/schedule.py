"""Planification des analyses : configuration (fréquence, heure, mode « détection d'inactivité »,
redémarrage) et LOGIQUE DE DÉCLENCHEMENT, le tout PUR (sans Tkinter ni appel Windows).

L'heure courante et l'état d'inactivité sont INJECTÉS → entièrement testable. L'UI relie `ScanScheduler` à
l'horloge réelle (`datetime.now`) et à la détection d'inactivité (`system/idle.py`).

Interprétation des fréquences : une analyse devient « due » à l'heure configurée (HH:MM) dès qu'il s'est
écoulé au moins l'intervalle de la fréquence depuis la dernière analyse (en jours calendaires). Sans jour de
semaine / de mois imposé par le cahier des charges, l'intervalle est le seul critère.
"""

from __future__ import annotations

import calendar
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta

FREQUENCIES = ("daily", "weekly", "monthly", "quarterly", "semiannual", "annual")
INTERVAL_DAYS = {"daily": 1, "weekly": 7, "monthly": 30, "quarterly": 91, "semiannual": 182, "annual": 365}
# Fréquences qui se calent sur un JOUR DU MOIS (les autres : quotidien = tous les jours, hebdo = jour de semaine).
MONTHLY_LIKE = ("monthly", "quarterly", "semiannual", "annual")
WEEKDAYS = ("Lundi", "Mardi", "Mercredi", "Jeudi", "Vendredi", "Samedi", "Dimanche")
_SLACK_DAYS = 4   # tolérance d'intervalle (mois de 28–31 j, décalage d'heure)

# États renvoyés par ScanScheduler.evaluate (pour l'UI et le pilotage) :
OFF = "off"              # planification désactivée
SCHEDULED = "scheduled"  # activée, en attente de la prochaine échéance
WAITING = "waiting"      # échéance atteinte, mode inactivité : en attente que le PC devienne inactif
COUNTING = "counting"    # échéance atteinte, le compteur d'inactivité tourne
RUN = "run"              # il faut lancer l'analyse MAINTENANT


@dataclass
class Schedule:
    enabled: bool = False
    frequency: str = "weekly"
    time: str = "18:00"           # "HH:MM"
    idle_mode: bool = False
    idle_hours: float = 3.0
    reboot_after: bool = False
    disks: list[str] | None = None   # None = tous les disques fixes
    weekday: int = 0                 # jour de semaine (0 = lundi) — fréquence « hebdomadaire »
    day_of_month: int = 1            # jour du mois (1–31, borné à la fin du mois) — fréquences mensuelle et +

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict | None) -> "Schedule":
        d = d or {}
        freq = d.get("frequency", "weekly")
        if freq not in FREQUENCIES:
            freq = "weekly"
        disks = d.get("disks")
        return cls(
            enabled=bool(d.get("enabled", False)),
            frequency=freq,
            time=parse_time_str(d.get("time", "18:00")),
            idle_mode=bool(d.get("idle_mode", False)),
            idle_hours=max(0.0, float(d.get("idle_hours", 3.0) or 0.0)),
            reboot_after=bool(d.get("reboot_after", False)),
            disks=[str(x) for x in disks] if disks else None,
            weekday=min(6, max(0, int(d.get("weekday", 0) or 0))),
            day_of_month=min(31, max(1, int(d.get("day_of_month", 1) or 1))),
        )


def parse_time(s: str) -> tuple[int, int]:
    """« HH:MM » → (heure, minute). Lève ValueError si invalide."""
    h_str, m_str = str(s).split(":")
    h, m = int(h_str), int(m_str)
    if not (0 <= h < 24 and 0 <= m < 60):
        raise ValueError("heure hors bornes")
    return h, m


def parse_time_str(s: str) -> str:
    """Normalise « H:M » en « HH:MM » ; repli « 18:00 » si invalide."""
    try:
        h, m = parse_time(s)
        return f"{h:02d}:{m:02d}"
    except (ValueError, AttributeError, TypeError):
        return "18:00"


def scheduled_day(sched: Schedule, now: datetime) -> int:
    """Jour du mois effectif pour les fréquences mensuelles et plus (borné à la longueur du mois courant)."""
    last_day = calendar.monthrange(now.year, now.month)[1]
    return min(sched.day_of_month, last_day)


def day_matches(sched: Schedule, now: datetime) -> bool:
    """Le jour courant est-il le jour programmé (semaine pour l'hebdo, jour du mois pour mensuel et +) ?"""
    if sched.frequency == "daily":
        return True
    if sched.frequency == "weekly":
        return now.weekday() == (sched.weekday % 7)
    return now.day == scheduled_day(sched, now)      # mensuel, trimestriel, semestriel, annuel


def due(sched: Schedule, last_run: datetime | None, now: datetime) -> bool:
    """L'échéance est-elle atteinte : bon JOUR, heure du jour passée, ET intervalle écoulé depuis la dernière ?"""
    if not sched.enabled:
        return False
    try:
        h, m = parse_time(sched.time)
    except ValueError:
        return False
    trigger = now.replace(hour=h, minute=m, second=0, microsecond=0)
    if now < trigger:                    # pas encore l'heure aujourd'hui
        return False
    if not day_matches(sched, now):      # pas le bon jour
        return False
    if last_run is None:
        return True
    threshold = INTERVAL_DAYS[sched.frequency]
    if sched.frequency in MONTHLY_LIKE:     # mois de 28–31 j : petite tolérance (le jour du mois borne déjà)
        threshold -= _SLACK_DAYS
    return (now.date() - last_run.date()).days >= threshold


class ScanScheduler:
    """Fait avancer le planificateur à chaque « tick ».

    Une fois l'échéance atteinte (`due`), le planificateur s'ARME et le reste jusqu'au lancement de l'analyse —
    même si le décompte d'inactivité déborde après minuit (sans quoi `due`, lié au déclenchement du jour, se
    refermerait). `idle_since` exige une inactivité CONTINUE : toute activité remet le compteur à zéro.
    L'appelant appelle `reset()` juste avant de lancer l'analyse (RUN) pour désarmer."""

    def __init__(self) -> None:
        self.idle_since: datetime | None = None
        self.armed: bool = False

    def reset(self) -> None:
        self.idle_since = None
        self.armed = False

    def evaluate(self, sched: Schedule, last_run: datetime | None, now: datetime, idle: bool) -> str:
        """Renvoie l'état courant (OFF/SCHEDULED/WAITING/COUNTING/RUN). RUN = lancer l'analyse maintenant."""
        if not sched.enabled:
            self.reset()
            return OFF
        if not self.armed:                       # pas encore armé : on attend l'échéance
            if due(sched, last_run, now):
                self.armed = True
                self.idle_since = None
            else:
                self.idle_since = None
                return SCHEDULED
        if not sched.idle_mode:                  # armé, pas de mode inactivité : on lance
            return RUN
        if not idle:                             # toute activité remet le compteur à zéro (reste armé)
            self.idle_since = None
            return WAITING
        if self.idle_since is None:
            self.idle_since = now
        if now - self.idle_since >= timedelta(hours=sched.idle_hours):
            return RUN
        return COUNTING

    def idle_remaining(self, sched: Schedule, now: datetime) -> float:
        """Secondes d'inactivité restantes avant le lancement (mode inactivité)."""
        target = sched.idle_hours * 3600
        if self.idle_since is None:
            return target
        return max(0.0, target - (now - self.idle_since).total_seconds())
