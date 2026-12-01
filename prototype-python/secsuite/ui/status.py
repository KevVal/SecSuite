"""État de protection global (sans Tk) : une seule source pour la barre latérale et l'icône de notification.

Avant : l'icône près de l'horloge restait verte en toutes circonstances, même kill switch déclenché ou
attaque en cours. Ici, chaque fait produit une ligne lisible et un niveau ; le niveau global est le pire.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..i18n import tr

LEVELS = ("ok", "info", "warn", "danger")


@dataclass
class Facts:
    killswitch: str = "off"          # Firewall.killswitch_state() : off | activating | deactivating | active…
    killswitch_mode: str = ""
    guard: str = "off"               # off | waiting | armed | tripped
    vpn: str | None = None           # nom du tunnel connecté
    tor: bool = False
    threats: int = 0                 # attaques actives (Menaces actives)
    threat_monitor: bool = True
    public_network: bool = False
    unread_danger: int = 0


@dataclass
class Status:
    level: str
    title: str
    lines: list[tuple[str, str]] = field(default_factory=list)   # (niveau, texte)

    @property
    def tooltip(self) -> str:
        """Info-bulle de l'icône (Windows la tronque vers 127 caractères)."""
        text = "Security Suite AIO — " + self.title
        for _, line in self.lines[:3]:
            if len(text) + len(line) + 3 > 120:
                break
            text += "\n" + line
        return text


def _worse(a: str, b: str) -> str:
    return a if LEVELS.index(a) >= LEVELS.index(b) else b


def evaluate(f: Facts) -> Status:
    lines: list[tuple[str, str]] = []
    if f.threats:
        lines.append(("danger", tr("{n} attaque(s) en cours", n=f.threats)))
    if f.guard == "tripped":
        lines.append(("danger", tr("Kill switch déclenché : Internet bloqué")))
    elif f.killswitch in ("activating", "deactivating"):
        lines.append(("info", tr("Kill switch : opération en cours…")))
    elif f.killswitch in ("interrupted", "outdated"):
        lines.append(("warn", tr("Kill switch à vérifier (page Réseau)")))
    elif f.killswitch == "active":
        lines.append(("ok", tr("Kill switch actif ({m})", m=f.killswitch_mode.upper() or "VPN")))
    if f.vpn:
        lines.append(("ok", tr("VPN connecté : {name}", name=f.vpn)))
    elif f.public_network:
        lines.append(("warn", tr("Réseau public sans VPN")))
    elif f.guard == "waiting":
        lines.append(("info", tr("Kill switch automatique : en attente du VPN")))
    if f.tor:
        lines.append(("ok", tr("Tor actif")))
    if not f.threat_monitor:
        lines.append(("warn", tr("Surveillance des menaces désactivée")))
    if f.unread_danger:
        lines.append(("danger", tr("{n} alerte(s) non lue(s)", n=f.unread_danger)))

    level = "ok"
    for lv, _ in lines:
        level = _worse(lv, level)
    title = {"ok": tr("Protégé"), "info": tr("Protégé"), "warn": tr("Attention requise"),
             "danger": tr("Action requise")}[level]
    if not lines:
        lines.append(("ok", tr("Aucun problème détecté")))
    lines.sort(key=lambda x: -LEVELS.index(x[0]))
    return Status(level, title, lines)
