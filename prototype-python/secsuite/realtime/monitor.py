"""Cœur (sans Tk, sans Windows) de la protection temps réel : classer un nouveau processus et faire tourner la
boucle de surveillance sur une source d'évènements injectable.

`classify()` prend des fonctions INJECTÉES (`scan_image`, `capabilities`) → entièrement testable. L'analyse
réelle réutilise le moteur existant (scanner.engine) et les heuristiques PE (scanner.pe) côté intégration.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Callable, Iterable

from ..scanner.engine import ScanResult, Verdict

# Verdict du moteur → (gravité, alerte ?). « alerte » = on prévient l'utilisateur.
_SEVERITY = {
    Verdict.MALICIOUS: ("high", True),
    Verdict.SUSPICIOUS: ("medium", True),
    Verdict.UNKNOWN: ("low", False),
    Verdict.CLEAN: ("info", False),
    Verdict.WHITELISTED: ("info", False),
    Verdict.LOCKED: ("info", False),
    Verdict.ERROR: ("info", False),
}


@dataclass
class ProcEvent:
    pid: int
    ppid: int = 0
    image: str = ""           # chemin de l'exécutable
    command_line: str = ""
    name: str = ""
    create_time: float = 0.0  # pour cibler le bon processus (le PID est réutilisé)


@dataclass
class RealtimeVerdict:
    event: ProcEvent
    verdict: str                             # valeur de Verdict
    severity: str = "info"
    reasons: list[str] = field(default_factory=list)
    denied: bool = False                     # refusé par le mode Default-Deny (« Zéro Confiance »)

    @property
    def alerting(self) -> bool:
        if self.denied:
            return True
        return _SEVERITY.get(Verdict(self.verdict), ("info", False))[1]


# scan_image(path) -> ScanResult ; capabilities(path) -> liste de raisons (heuristiques PE), peut être None
ScanFn = Callable[[str], ScanResult]
CapFn = Callable[[str], "list[str]"]
# policy_check(event) -> objet à attribut `.allowed` (et `.reason`), ou None si le mode est inactif.
PolicyFn = Callable[[ProcEvent], object]


def _malware_verdict(event: ProcEvent, scan_image: ScanFn, capabilities: CapFn | None) -> RealtimeVerdict:
    if not event.image:
        return RealtimeVerdict(event, Verdict.UNKNOWN.value, "low", ["chemin du processus inconnu"])
    try:
        res = scan_image(event.image)
    except Exception as exc:  # noqa: BLE001 — un plantage d'analyse ne doit pas arrêter la surveillance
        return RealtimeVerdict(event, Verdict.ERROR.value, "info", [f"{type(exc).__name__}: {exc}"])
    sev, _alert = _SEVERITY.get(res.verdict, ("info", False))
    reasons = list(res.details)
    if res.source and res.source not in reasons:
        reasons.append(res.source)
    # Capacités PE (injection, keylogger…) : informatives, et peuvent élever un « inconnu » en « suspect ».
    if capabilities is not None and res.verdict in (Verdict.UNKNOWN, Verdict.CLEAN):
        caps = capabilities(event.image) or []
        reasons += caps
        if len(caps) >= 2:                   # faisceau de capacités à risque → suspect
            return RealtimeVerdict(event, Verdict.SUSPICIOUS.value, "medium", reasons)
    return RealtimeVerdict(event, res.verdict.value, sev, reasons)


def classify(event: ProcEvent, scan_image: ScanFn, capabilities: CapFn | None = None,
             policy_check: PolicyFn | None = None) -> RealtimeVerdict:
    """Analyse l'image d'un nouveau processus → verdict + raisons. Si `policy_check` est fourni et refuse le
    binaire (mode Zéro Confiance), le verdict est marqué `denied` (alerte), sans changer le verdict antivirus."""
    rv = _malware_verdict(event, scan_image, capabilities)
    if policy_check is not None:
        try:
            decision = policy_check(event)
        except Exception:  # noqa: BLE001 — une erreur de politique ne doit jamais tuer la surveillance
            decision = None
        if decision is not None and not getattr(decision, "allowed", True):
            rv.denied = True
            reason = getattr(decision, "reason", "") or "non autorisé"
            rv.reasons = [f"Zéro Confiance : {reason}"] + rv.reasons
            if rv.severity in ("info", "low"):
                rv.severity = "medium"
    return rv


class RealtimeMonitor:
    """Consomme une source d'évènements (itérable bloquant de ProcEvent) et classe chaque nouveau processus.

    `on_verdict(verdict)` est appelé pour CHAQUE processus (l'UI décide d'alerter selon `verdict.alerting`).
    La boucle tourne dans un thread ; `stop()` l'interrompt (la source doit respecter `stop_flag`)."""

    def __init__(self, source: Iterable[ProcEvent], classify_fn: Callable[[ProcEvent], RealtimeVerdict],
                 on_verdict: Callable[[RealtimeVerdict], None]):
        self._source = source
        self._classify = classify_fn
        self._on_verdict = on_verdict
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self.run, name="realtime-monitor", daemon=True)
        self._thread.start()

    def run(self) -> None:
        for event in self._source:
            if self._stop.is_set():
                break
            try:
                verdict = self._classify(event)
            except Exception:  # noqa: BLE001 — on ne laisse jamais la boucle mourir sur un évènement
                continue
            self._on_verdict(verdict)

    def stop(self) -> None:
        self._stop.set()
        closer = getattr(self._source, "stop", None)
        if callable(closer):
            closer()

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()
