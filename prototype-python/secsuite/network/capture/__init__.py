"""Analyseur de trafic (style Wireshark) : capture, dissection, filtres d'affichage, pcapng.

Toute la logique est ici, sans Tk : la page secsuite/ui/pages/traffic_page.py ne fait qu'afficher.
Les captures restent locales : rien n'est envoyé à un service externe.
"""

from .dfilter import FilterError, compile_filter
from .dissect import dissect, hexdump
from .pcapfile import Frame, read_capture, write_pcapng
from .session import CaptureSession, Packet, follow_stream
from .sources import available_interfaces, make_source

__all__ = ["CaptureSession", "FilterError", "Frame", "Packet", "available_interfaces", "compile_filter", "dissect",
           "follow_stream", "hexdump", "make_source", "read_capture", "write_pcapng"]
