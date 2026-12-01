"""Protection en temps réel : surveillance des nouveaux processus et analyse à la volée.

Avant le pilote minifilter (Phase 4), on ne peut pas BLOQUER l'exécution au niveau noyau ; on DÉTECTE donc à la
volée (scan de l'image du processus, réutilisant le moteur existant) et on propose la réaction (terminer +
quarantaine). La source d'évènements est :
  - ETW (Event Tracing for Windows) en temps réel si l'application est administrateur — capte tout, même les
    processus très brefs ;
  - sinon un sondage haute fréquence (psutil, sans admin) en REPLI automatique.

Le cœur (`monitor.py`) est PUR et testable ; les sources Windows sont isolées dans `sources.py`.
"""

from .monitor import ProcEvent, RealtimeMonitor, RealtimeVerdict, classify

__all__ = ["ProcEvent", "RealtimeMonitor", "RealtimeVerdict", "classify"]
