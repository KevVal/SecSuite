"""Lecture / écriture de fichiers de capture compatibles Wireshark.

  - écriture : pcapng (une interface par type de lien : Ethernet via Npcap, IP brut via sockets bruts) ;
  - lecture  : pcap classique (µs et ns, deux boutismes) et pcapng (EPB, SPB, ancien PB).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Iterable, Iterator

SHB, IDB, PB_OLD, SPB, EPB = 0x0A0D0D0A, 0x00000001, 0x00000002, 0x00000003, 0x00000006
BYTE_ORDER_MAGIC = 0x1A2B3C4D


@dataclass
class Frame:
    ts: float          # secondes epoch
    data: bytes
    linktype: int
    orig_len: int = 0
    iface: str = ""


def _pad(n: int) -> int:
    return (4 - n % 4) % 4


def _option(code: int, value: bytes) -> bytes:
    return struct.pack("<HH", code, len(value)) + value + b"\x00" * _pad(len(value))


def _block(btype: int, body: bytes) -> bytes:
    total = 12 + len(body)
    return struct.pack("<II", btype, total) + body + struct.pack("<I", total)


def write_pcapng(path: Path | str, frames: Iterable[Frame], app: str = "Security Suite AIO") -> int:
    ifaces: dict[tuple[int, str], int] = {}
    count = 0
    with open(path, "wb") as f:
        shb = struct.pack("<IHHq", BYTE_ORDER_MAGIC, 1, 0, -1) + _option(4, app.encode()) + _option(0, b"")
        f.write(_block(SHB, shb))
        for fr in frames:
            key = (fr.linktype, fr.iface)
            if key not in ifaces:
                opts = (_option(2, fr.iface.encode("utf-8")) if fr.iface else b"") + _option(9, b"\x06") + _option(0, b"")
                f.write(_block(IDB, struct.pack("<HHI", fr.linktype, 0, 262144) + opts))
                ifaces[key] = len(ifaces)
            us = int(round(fr.ts * 1_000_000))
            body = struct.pack("<IIIII", ifaces[key], us >> 32, us & 0xFFFFFFFF, len(fr.data),
                               fr.orig_len or len(fr.data)) + fr.data + b"\x00" * _pad(len(fr.data))
            f.write(_block(EPB, body))
            count += 1
    return count


def read_capture(path: Path | str) -> list[Frame]:
    with open(path, "rb") as f:
        head = f.read(4)
        f.seek(0)
        if head == struct.pack("<I", SHB):
            return list(_read_pcapng(f))
        return list(_read_pcap(f))


def _read_pcap(f: BinaryIO) -> Iterator[Frame]:
    gh = f.read(24)
    if len(gh) < 24:
        raise ValueError("Fichier pcap trop court")
    magic = gh[:4]
    table = {b"\xd4\xc3\xb2\xa1": ("<", 1e-6), b"\xa1\xb2\xc3\xd4": (">", 1e-6),
             b"\x4d\x3c\xb2\xa1": ("<", 1e-9), b"\xa1\xb2\x3c\x4d": (">", 1e-9)}
    if magic not in table:
        raise ValueError("Format de capture inconnu (ni pcap ni pcapng)")
    e, scale = table[magic]
    linktype = struct.unpack(e + "I", gh[20:24])[0] & 0x0FFFFFFF
    while True:
        rh = f.read(16)
        if len(rh) < 16:
            return
        sec, frac, incl, orig = struct.unpack(e + "IIII", rh)
        data = f.read(incl)
        if len(data) < incl:
            return
        yield Frame(sec + frac * scale, data, linktype, orig)


def _read_pcapng(f: BinaryIO) -> Iterator[Frame]:
    e = "<"
    ifaces: list[tuple[int, float, str]] = []  # (linktype, résolution, nom)
    while True:
        head = f.read(8)
        if len(head) < 8:
            return
        btype = struct.unpack("<I", head[:4])[0]
        if btype == SHB:
            bom = f.read(4)
            e = "<" if struct.unpack("<I", bom)[0] == BYTE_ORDER_MAGIC else ">"
            total = struct.unpack(e + "I", head[4:])[0]
            f.read(total - 12)
            ifaces = []
            continue
        btype, total = struct.unpack(e + "II", head)
        if total < 12:
            return
        body = f.read(total - 12)
        f.read(4)
        if btype == IDB:
            lt = struct.unpack(e + "H", body[:2])[0]
            res, name = 1e-6, ""
            off = 8
            while off + 4 <= len(body):
                code, ln = struct.unpack(e + "HH", body[off:off + 4])
                val = body[off + 4:off + 4 + ln]
                if code == 0:
                    break
                if code == 9 and val:
                    r = val[0]
                    res = 2.0 ** -(r & 0x7F) if r & 0x80 else 10.0 ** -r
                elif code == 2:
                    name = val.decode("utf-8", "replace")
                off += 4 + ln + _pad(ln)
            ifaces.append((lt, res, name))
        elif btype == EPB and len(body) >= 20:
            iid, hi, lo, cap, orig = struct.unpack(e + "IIIII", body[:20])
            lt, res, name = ifaces[iid] if iid < len(ifaces) else (1, 1e-6, "")
            yield Frame(((hi << 32) | lo) * res, body[20:20 + cap], lt, orig, name)
        elif btype == SPB and ifaces:
            orig = struct.unpack(e + "I", body[:4])[0]
            lt, _, name = ifaces[0]
            yield Frame(0.0, body[4:4 + orig], lt, orig, name)
        elif btype == PB_OLD and len(body) >= 20:
            iid = struct.unpack(e + "H", body[:2])[0]
            hi, lo, cap, orig = struct.unpack(e + "IIII", body[4:20])
            lt, res, name = ifaces[iid] if iid < len(ifaces) else (1, 1e-6, "")
            yield Frame(((hi << 32) | lo) * res, body[20:20 + cap], lt, orig, name)
