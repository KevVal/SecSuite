"""État partagé entre les pages de l'interface (coffre déverrouillé, dernier scan, capacités)."""

from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .. import config
from ..scanner import engine
from ..vault import Vault
from ..i18n import tr

RULES_DIR = config.rules_dir()


@dataclass
class LastScan:
    timestamp: float = 0.0
    kind: str = ""
    scanned: int = 0
    threats: int = 0


@dataclass
class AppState:
    vault: Vault | None = None
    last_scan: LastScan = field(default_factory=LastScan)
    leaked_count: int | None = None  # résultat du dernier audit Dark Web du coffre
    prefs: dict = field(default_factory=dict)  # préférences non sensibles (ex. vault_logos)

    # --- Capacités disponibles ---------------------------------------------
    @staticmethod
    def vt_configured() -> bool:
        return bool(config.get_secret("VT_API_KEY"))

    @staticmethod
    def yara_available() -> bool:
        return engine.yara is not None

    @staticmethod
    def yara_rule_count() -> int:
        return len(list(RULES_DIR.glob("*.yar*"))) if RULES_DIR.is_dir() else 0

    def detection_layers(self) -> list[str]:
        layers = ["Whitelist", "Signatures SHA-256"]
        if self.yara_available() and self.yara_rule_count():
            layers.append("YARA")
        if self.vt_configured():
            layers.append("VirusTotal")
        return layers

    def protection_state(self) -> tuple[str, str, str]:
        """(état, titre, sous-titre) pour le tableau de bord."""
        if self.last_scan.threats:
            return ("danger", tr("Menaces détectées"),
                    tr('{threats} élément(s) malveillant(s) lors de la dernière analyse.', threats=self.last_scan.threats))
        if not ({"YARA", "VirusTotal"} & set(self.detection_layers())):
            return ("warn", tr("Protection partielle"),
                    tr("Aucun moteur d'analyse actif : installez yara-python ou configurez VirusTotal."))
        if not self.last_scan.timestamp:
            return ("warn", tr("Aucune analyse effectuée"), tr("Lancez une première analyse de votre appareil."))
        return ("ok", tr("Aucune menace détectée"),
                tr("La dernière analyse n'a rien trouvé. Protection en temps réel : prévue en phase 4."))

    # --- Persistance légère --------------------------------------------------
    @staticmethod
    def _state_file() -> Path:
        return config.data_dir() / "ui_state.json"

    @classmethod
    def load(cls) -> "AppState":
        st = cls()
        try:
            data = json.loads(cls._state_file().read_text(encoding="utf-8"))
            st.last_scan = LastScan(**data.get("last_scan", {}))
            st.prefs = dict(data.get("prefs", {}))
        except (OSError, ValueError, TypeError):
            pass
        return st

    def record_scan(self, kind: str, scanned: int, threats: int) -> None:
        self.last_scan = LastScan(time.time(), kind, scanned, threats)
        self._persist()

    def set_pref(self, key: str, value) -> None:
        self.prefs[key] = value
        self._persist()

    def _persist(self) -> None:
        try:
            self._state_file().write_text(json.dumps({"last_scan": asdict(self.last_scan), "prefs": self.prefs}),
                                          encoding="utf-8")
        except OSError:
            pass
