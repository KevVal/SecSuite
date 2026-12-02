"""Service de protection temps réel : relie une source d'évènements au moteur d'analyse et au moniteur.

Construit un Scanner (whitelist + YARA + cache) une seule fois, puis classe chaque nouveau processus via
`monitor.classify`. Choisit ETW (admin) ou le sondage, avec repli automatique.
"""

from __future__ import annotations

from typing import Callable

from .. import config
from ..scanner import ScanCache, Scanner, Whitelist, load_yara_rules, rules_fingerprint
from ..scanner.engine import sha256_file
from ..scanner.pe import verify_signature
from ..scanner.policy import Policy, evaluate
from .monitor import ProcEvent, RealtimeMonitor, RealtimeVerdict, classify
from .sources import make_source, pe_capabilities


def _build_scanner() -> Scanner:
    rules_dir = config.rules_dir()
    try:
        cache = ScanCache.load(config.scan_cache_path())
    except Exception:  # noqa: BLE001
        cache = None
    return Scanner(
        whitelist=Whitelist.load(config.whitelist_path()),
        yara_rules=load_yara_rules(rules_dir),
        cache=cache,
        yara_fp=rules_fingerprint(rules_dir),
    )


class RealtimeService:
    """Surveillance des nouveaux processus. `on_verdict(verdict)` est appelé pour chaque processus analysé."""

    def __init__(self, on_verdict: Callable[[RealtimeVerdict], None], *, prefer_etw: bool = False,
                 is_admin: bool = False, interval: float = 0.6, policy: Policy | None = None):
        self._scanner = _build_scanner()
        self.policy = policy or Policy()
        self._source, self.mode = make_source(prefer_etw, is_admin, interval)
        self._monitor = RealtimeMonitor(self._source, self._classify, on_verdict)

    def set_policy(self, policy: Policy) -> None:
        """Met à jour la politique Zéro Confiance à chaud (prend effet au prochain processus)."""
        self.policy = policy

    def _scan_image(self, path: str):
        return self._scanner.scan_file(path)

    def _policy_check(self, event: ProcEvent):
        """Évalue la politique si active (lue à chaque appel → le basculement prend effet immédiatement)."""
        if not self.policy.enabled:
            return None
        return evaluate(event.image, self._scanner.whitelist, self.policy,
                        hash_of=sha256_file, signed_status=verify_signature)

    def _classify(self, event: ProcEvent) -> RealtimeVerdict:
        return classify(event, self._scan_image, pe_capabilities, self._policy_check)

    def start(self) -> None:
        self._monitor.start()

    def stop(self) -> None:
        self._monitor.stop()

    @property
    def running(self) -> bool:
        return self._monitor.running
