"""Service de protection temps réel : relie une source d'évènements au moteur d'analyse et au moniteur.

Construit un Scanner (whitelist + YARA + cache) une seule fois, puis classe chaque nouveau processus via
`monitor.classify`. Choisit ETW (admin) ou le sondage, avec repli automatique.
"""

from __future__ import annotations

from typing import Callable

from .. import config
from ..scanner import ScanCache, Scanner, Whitelist, load_yara_rules, rules_fingerprint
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
                 is_admin: bool = False, interval: float = 0.6):
        self._scanner = _build_scanner()
        self._source, self.mode = make_source(prefer_etw, is_admin, interval)
        self._monitor = RealtimeMonitor(self._source, self._classify, on_verdict)

    def _scan_image(self, path: str):
        return self._scanner.scan_file(path)

    def _classify(self, event: ProcEvent) -> RealtimeVerdict:
        return classify(event, self._scan_image, pe_capabilities)

    def start(self) -> None:
        self._monitor.start()

    def stop(self) -> None:
        self._monitor.stop()

    @property
    def running(self) -> bool:
        return self._monitor.running
