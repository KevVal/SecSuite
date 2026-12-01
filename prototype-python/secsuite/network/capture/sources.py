"""Moteurs de capture : d'où viennent les paquets.

1. Npcap (pilote de Wireshark, npcap.com) — si installé : trames Ethernet complètes (ARP, IPv6, VLAN…),
   boucle locale, indépendant du pare-feu. Chargé via ctypes (wpcap.dll), aucune dépendance Python.
2. Sockets bruts Windows (SIO_RCVALL) — intégré à Windows, droits administrateur requis : paquets IP
   (sans en-tête Ethernet) émis ET reçus par une adresse locale. Le Pare-feu Windows peut filtrer la
   RÉCEPTION pour un programme sans règle entrante : la page Capture le détecte et propose la règle.

Chaque source tourne dans son propre thread et appelle emit(Frame) ; elle ne touche jamais à Tk.
"""

from __future__ import annotations

import ctypes
import ipaddress
import os
import socket
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .dissect import LINKTYPE_RAW, file_linktype
from .pcapfile import Frame

Emit = Callable[[Frame], None]


@dataclass
class Interface:
    name: str                       # nom lisible (« Wi-Fi », « wg-US-FREE-54 »)
    addresses: list[str] = field(default_factory=list)
    up: bool = True
    device: str = ""                # identifiant Npcap (\Device\NPF_{GUID}) le cas échéant
    description: str = ""

    def label(self) -> str:
        v4 = [a for a in self.addresses if ":" not in a]
        return f"{self.name}  —  {', '.join(v4 or self.addresses[:1]) or '?'}"


def local_interfaces() -> list[Interface]:
    """Cartes réseau actives et leurs adresses (via psutil)."""
    import psutil
    stats = psutil.net_if_stats()
    out = []
    for name, addrs in psutil.net_if_addrs().items():
        st = stats.get(name)
        ips = [a.address.split("%")[0] for a in addrs if a.family in (socket.AF_INET, socket.AF_INET6)]
        if not ips or not st or not st.isup:
            continue
        out.append(Interface(name, ips, True))
    return sorted(out, key=lambda i: (i.name.lower().startswith("loopback"), i.name.lower()))


def local_addresses() -> set[str]:
    import psutil
    out = set()
    for addrs in psutil.net_if_addrs().values():
        for a in addrs:
            if a.family in (socket.AF_INET, socket.AF_INET6):
                out.add(a.address.split("%")[0])
    return out


class Source:
    kind = "?"

    def __init__(self, iface: Interface):
        self.iface = iface
        self.error: str = ""
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []

    def start(self, emit: Emit) -> None:
        raise NotImplementedError

    def stop(self) -> None:
        self._stop.set()
        for t in self._threads:
            t.join(timeout=2)


# ------------------------------------------------------------------------------- sockets bruts
class RawSocketSource(Source):
    kind = "raw"

    def start(self, emit: Emit) -> None:
        if os.name != "nt" or not hasattr(socket, "SIO_RCVALL"):
            raise OSError("SIO_RCVALL indisponible (Windows uniquement)")
        socks = []
        errors = []
        for ip in self.iface.addresses:
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                continue
            try:
                if addr.version == 4:
                    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
                    s.bind((ip, 0))
                    s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
                else:
                    if addr.is_link_local:
                        continue
                    s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_IPV6)
                    s.bind((ip, 0, 0, 0))
                try:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16 * 1024 * 1024)
                except OSError:
                    pass
                s.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
                s.settimeout(0.4)
                socks.append(s)
            except OSError as exc:
                errors.append(f"{ip}: {exc}")
        if not socks:
            raise OSError("; ".join(errors) or "aucune adresse IP sur cette interface")
        for s in socks:
            t = threading.Thread(target=self._loop, args=(s, emit), daemon=True)
            t.start()
            self._threads.append(t)

    def _loop(self, s: socket.socket, emit: Emit) -> None:
        try:
            while not self._stop.is_set():
                try:
                    data = s.recv(65535)
                except socket.timeout:
                    continue
                except OSError as exc:
                    self.error = str(exc)
                    return
                if data and data[0] >> 4 in (4, 6):
                    emit(Frame(time.time(), data, LINKTYPE_RAW, len(data), self.iface.name))
        finally:
            try:
                s.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
            except OSError:
                pass
            s.close()


# ----------------------------------------------------------------------------------- Npcap
class _sockaddr(ctypes.Structure):
    _fields_ = [("family", ctypes.c_ushort), ("data", ctypes.c_ubyte * 26)]


class _pcap_addr(ctypes.Structure):
    pass


_pcap_addr._fields_ = [("next", ctypes.POINTER(_pcap_addr)), ("addr", ctypes.POINTER(_sockaddr)),
                       ("netmask", ctypes.POINTER(_sockaddr)), ("broadaddr", ctypes.POINTER(_sockaddr)),
                       ("dstaddr", ctypes.POINTER(_sockaddr))]


class _pcap_if(ctypes.Structure):
    pass


_pcap_if._fields_ = [("next", ctypes.POINTER(_pcap_if)), ("name", ctypes.c_char_p), ("description", ctypes.c_char_p),
                     ("addresses", ctypes.POINTER(_pcap_addr)), ("flags", ctypes.c_uint)]


class _timeval(ctypes.Structure):
    _fields_ = [("sec", ctypes.c_long), ("usec", ctypes.c_long)]


class _pkthdr(ctypes.Structure):
    _fields_ = [("ts", _timeval), ("caplen", ctypes.c_uint32), ("len", ctypes.c_uint32)]


_WPCAP = None


def npcap_dll():
    """wpcap.dll de Npcap, ou None s'il n'est pas installé."""
    global _WPCAP
    if _WPCAP is not None or os.name != "nt":
        return _WPCAP or None
    sysdir = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    for d in (sysdir / "Npcap", sysdir):
        dll = d / "wpcap.dll"
        if dll.is_file():
            try:
                os.add_dll_directory(str(d))  # Packet.dll est à côté
                lib = ctypes.WinDLL(str(dll))
            except OSError:
                continue
            lib.pcap_findalldevs.argtypes = [ctypes.POINTER(ctypes.POINTER(_pcap_if)), ctypes.c_char_p]
            lib.pcap_freealldevs.argtypes = [ctypes.POINTER(_pcap_if)]
            lib.pcap_open_live.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_char_p]
            lib.pcap_open_live.restype = ctypes.c_void_p
            lib.pcap_next_ex.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.POINTER(_pkthdr)),
                                         ctypes.POINTER(ctypes.POINTER(ctypes.c_ubyte))]
            lib.pcap_datalink.argtypes = [ctypes.c_void_p]
            lib.pcap_close.argtypes = [ctypes.c_void_p]
            lib.pcap_geterr.argtypes = [ctypes.c_void_p]
            lib.pcap_geterr.restype = ctypes.c_char_p
            _WPCAP = lib
            return lib
    _WPCAP = False
    return None


def reset_npcap() -> None:
    """Oublie le résultat de la détection (Npcap installé pendant que l'application tourne)."""
    global _WPCAP
    if _WPCAP is False:
        _WPCAP = None


def npcap_version() -> str | None:
    """« Npcap version 1.90, based on libpcap… » → « 1.90 », ou None si Npcap n'est pas installé."""
    lib = npcap_dll()
    if not lib:
        return None
    try:
        lib.pcap_lib_version.restype = ctypes.c_char_p
        text = (lib.pcap_lib_version() or b"").decode(errors="replace")
    except (OSError, AttributeError):
        return "?"
    if text.lower().startswith("npcap version "):
        return text.split()[2].rstrip(",")
    return text.split(",")[0] or "?"


def _sockaddr_ip(sa) -> str | None:
    if not sa:
        return None
    fam = sa.contents.family
    addr = ctypes.addressof(sa.contents)
    if fam == 2:      # sockaddr_in (16 o) : famille(2) port(2) adresse(4)
        return socket.inet_ntop(socket.AF_INET, ctypes.string_at(addr, 16)[4:8])
    if fam == 23:     # sockaddr_in6 (28 o, AF_INET6 = 23 sous Windows) : … flowinfo(4) adresse(16)
        return socket.inet_ntop(socket.AF_INET6, ctypes.string_at(addr, 28)[8:24])
    return None


def npcap_interfaces() -> list[Interface]:
    lib = npcap_dll()
    if not lib:
        return []
    alldevs = ctypes.POINTER(_pcap_if)()
    err = ctypes.create_string_buffer(256)
    if lib.pcap_findalldevs(ctypes.byref(alldevs), err) != 0:
        raise OSError(err.value.decode(errors="replace"))
    # Nom convivial : on rapproche les adresses IP de celles vues par psutil
    by_ip = {}
    try:
        for i in local_interfaces():
            for a in i.addresses:
                by_ip[a] = i.name
    except Exception:
        pass
    out, dev = [], alldevs
    while dev:
        d = dev.contents
        ips, a = [], d.addresses
        while a:
            ip = _sockaddr_ip(a.contents.addr)
            if ip:
                ips.append(ip)
            a = a.contents.next
        desc = (d.description or b"").decode(errors="replace")
        name = next((by_ip[ip] for ip in ips if ip in by_ip), "") or desc or d.name.decode()
        if b"Loopback" in (d.name or b"") or "loopback" in desc.lower():
            name = "Loopback (Npcap)"
        out.append(Interface(name, ips, True, d.name.decode(), desc))
        dev = d.next
    lib.pcap_freealldevs(alldevs)
    return out


class NpcapSource(Source):
    kind = "npcap"

    def __init__(self, iface: Interface, snaplen: int = 262144):
        super().__init__(iface)
        self.snaplen = snaplen

    def start(self, emit: Emit) -> None:
        lib = npcap_dll()
        if not lib:
            raise OSError("Npcap n'est pas installé")
        err = ctypes.create_string_buffer(256)
        handle = lib.pcap_open_live(self.iface.device.encode(), self.snaplen, 1, 250, err)
        if not handle:
            raise OSError(err.value.decode(errors="replace"))
        linktype = file_linktype(lib.pcap_datalink(handle))  # DLT_RAW (12, tunnels) → LINKTYPE_RAW (101)
        t = threading.Thread(target=self._loop, args=(lib, handle, linktype, emit), daemon=True)
        t.start()
        self._threads.append(t)

    def _loop(self, lib, handle, linktype: int, emit: Emit) -> None:
        hdr = ctypes.POINTER(_pkthdr)()
        data = ctypes.POINTER(ctypes.c_ubyte)()
        try:
            while not self._stop.is_set():
                r = lib.pcap_next_ex(handle, ctypes.byref(hdr), ctypes.byref(data))
                if r == 0:
                    continue
                if r < 0:
                    self.error = (lib.pcap_geterr(handle) or b"").decode(errors="replace")
                    return
                h = hdr.contents
                raw = ctypes.string_at(data, h.caplen)
                emit(Frame(h.ts.sec + h.ts.usec / 1e6, raw, linktype, h.len, self.iface.name))
        finally:
            lib.pcap_close(handle)


def available_interfaces() -> tuple[str, list[Interface]]:
    """(moteur, interfaces) : Npcap s'il est installé, sinon sockets bruts."""
    try:
        devs = npcap_interfaces()
    except OSError:
        devs = []
    if devs:
        return "npcap", devs
    return "raw", local_interfaces()


def make_source(engine: str, iface: Interface, snaplen: int = 262144) -> Source:
    """snaplen : octets conservés par paquet (Npcap) — 128 suffit pour les en-têtes (surveillance des menaces)."""
    return NpcapSource(iface, snaplen) if engine == "npcap" else RawSocketSource(iface)
