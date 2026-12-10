"""Support & Assistance IT (jalon 1 : rapport de diagnostic anonymisé, local et hors-ligne).

Voir docs/support-remote-access.md. La logique est pure et testable ; l'UI (ui/pages/support_page.py)
ne fait qu'afficher le rapport et proposer un envoi MANUEL (aucune transmission automatique).
"""

from .diagnostic import (
    REPORT_VERSION,
    Anomaly,
    build_report,
    collect_os,
    render_text,
    to_json,
)

__all__ = [
    "REPORT_VERSION",
    "Anomaly",
    "build_report",
    "collect_os",
    "render_text",
    "to_json",
]
