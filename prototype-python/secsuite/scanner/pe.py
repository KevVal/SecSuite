"""Lecture d'en-têtes PE (exécutables Windows) sans dépendance : sections, entropie, imports, .NET,
signature Authenticode intégrée et vérification WinVerifyTrust (sans accès réseau).

Utilisé par l'analyse approfondie (scanner/deep.py). Toutes les lectures sont bornées : un fichier
volontairement corrompu ne peut ni planter ni bloquer l'analyse.
"""

from __future__ import annotations

import math
import os
import struct
from collections import Counter
from dataclasses import dataclass, field


@dataclass
class Section:
    name: str
    vaddr: int
    vsize: int
    raw_ptr: int
    raw_size: int
    entropy: float


@dataclass
class PEInfo:
    is_64: bool
    is_dll: bool
    sections: list[Section] = field(default_factory=list)
    imports: dict[str, set] = field(default_factory=dict)     # dll (minuscules) → fonctions
    dotnet: bool = False
    has_signature: bool = False      # certificat Authenticode intégré (non vérifié)
    overlay: int = 0                 # octets ajoutés après la dernière section

    def imported(self, *names: str) -> set[str]:
        wanted = {n.lower() for n in names}
        found = set()
        for funcs in self.imports.values():
            found |= {f for f in funcs if f.lower() in wanted}
        return found


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def parse_pe(data: bytes) -> PEInfo | None:
    try:
        return _parse(data)
    except (struct.error, IndexError, ValueError):
        return None


def _parse(data: bytes) -> PEInfo | None:
    if data[:2] != b"MZ" or len(data) < 0x40:
        return None
    e = struct.unpack_from("<I", data, 0x3C)[0]
    if data[e:e + 4] != b"PE\0\0":
        return None
    coff = e + 4
    _machine, nsec, _ts, _sym, _nsym, opt_size, chars = struct.unpack_from("<HHIIIHH", data, coff)
    opt = coff + 20
    magic = struct.unpack_from("<H", data, opt)[0]
    plus = magic == 0x20B
    info = PEInfo(is_64=plus, is_dll=bool(chars & 0x2000))
    nrva = struct.unpack_from("<I", data, opt + (108 if plus else 92))[0]
    dirs_off = opt + (112 if plus else 96)
    dirs = [struct.unpack_from("<II", data, dirs_off + 8 * i) for i in range(min(nrva, 16))]
    sec_off = opt + opt_size
    end_of_sections = 0
    for i in range(min(nsec, 96)):
        o = sec_off + 40 * i
        name = data[o:o + 8].rstrip(b"\0").decode("latin-1")
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, o + 8)
        chunk = data[raw_ptr:raw_ptr + min(raw_size, 32 * 1024 * 1024)]
        info.sections.append(Section(name, vaddr, vsize, raw_ptr, raw_size, round(entropy(chunk), 2)))
        end_of_sections = max(end_of_sections, raw_ptr + raw_size)

    def rva2off(rva: int) -> int | None:
        for s in info.sections:
            if s.vaddr <= rva < s.vaddr + max(s.vsize, s.raw_size):
                return s.raw_ptr + rva - s.vaddr
        return None

    def cstr(off: int, limit: int = 256) -> str:
        endp = data.find(b"\0", off, off + limit)
        return data[off:endp if endp >= 0 else off + limit].decode("latin-1", "replace")

    # Imports (répertoire 1)
    if len(dirs) > 1 and dirs[1][0]:
        off = rva2off(dirs[1][0])
        for _ in range(512):
            if off is None or off + 20 > len(data):
                break
            oft, _t, _f, name_rva, ft = struct.unpack_from("<IIIII", data, off)
            if not (oft or name_rva or ft):
                break
            name_off = rva2off(name_rva)
            dll = cstr(name_off).lower() if name_off is not None else "?"
            funcs = info.imports.setdefault(dll, set())
            toff = rva2off(oft or ft)
            size = 8 if plus else 4
            for _ in range(4096):
                if toff is None or toff + size > len(data):
                    break
                entry = struct.unpack_from("<Q" if plus else "<I", data, toff)[0]
                if not entry:
                    break
                if not entry >> (63 if plus else 31):  # import par nom (pas par ordinal)
                    hint = rva2off(entry & 0x7FFFFFFF)
                    if hint is not None:
                        funcs.add(cstr(hint + 2, 128))
                toff += size
            off += 20
    if len(dirs) > 4 and dirs[4][0] and dirs[4][1]:  # répertoire « sécurité » : offset FICHIER du certificat
        info.has_signature = True
        end_of_sections = max(end_of_sections, 0)
        cert_start = dirs[4][0]
        info.overlay = max(0, cert_start - end_of_sections)
    else:
        info.overlay = max(0, len(data) - end_of_sections) if end_of_sections else 0
    if len(dirs) > 14 and dirs[14][0]:
        info.dotnet = True
    return info


def verify_signature(path: str | os.PathLike) -> str:
    """« valid », « invalid », « unsigned » ou « unknown » — WinVerifyTrust, SANS vérification de révocation
    en ligne (aucun accès réseau pendant une analyse)."""
    if os.name != "nt":
        return "unknown"
    import ctypes
    from ctypes import wintypes

    class GUID(ctypes.Structure):
        _fields_ = [("d1", wintypes.DWORD), ("d2", wintypes.WORD), ("d3", wintypes.WORD), ("d4", ctypes.c_ubyte * 8)]

    class WINTRUST_FILE_INFO(ctypes.Structure):
        _fields_ = [("cbStruct", wintypes.DWORD), ("pcwszFilePath", wintypes.LPCWSTR), ("hFile", wintypes.HANDLE),
                    ("pgKnownSubject", ctypes.c_void_p)]

    class WINTRUST_DATA(ctypes.Structure):
        _fields_ = [("cbStruct", wintypes.DWORD), ("pPolicyCallbackData", ctypes.c_void_p),
                    ("pSIPClientData", ctypes.c_void_p), ("dwUIChoice", wintypes.DWORD),
                    ("fdwRevocationChecks", wintypes.DWORD), ("dwUnionChoice", wintypes.DWORD),
                    ("pFile", ctypes.POINTER(WINTRUST_FILE_INFO)), ("dwStateAction", wintypes.DWORD),
                    ("hWVTStateData", wintypes.HANDLE), ("pwszURLReference", wintypes.LPCWSTR),
                    ("dwProvFlags", wintypes.DWORD), ("dwUIContext", wintypes.DWORD),
                    ("pSignatureSettings", ctypes.c_void_p)]

    action = GUID(0x00AAC56B, 0xCD44, 0x11D0, (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE))
    fi = WINTRUST_FILE_INFO(ctypes.sizeof(WINTRUST_FILE_INFO), str(path), None, None)
    wd = WINTRUST_DATA()
    wd.cbStruct = ctypes.sizeof(WINTRUST_DATA)
    wd.dwUIChoice = 2            # WTD_UI_NONE
    wd.fdwRevocationChecks = 0   # WTD_REVOKE_NONE
    wd.dwUnionChoice = 1         # WTD_CHOICE_FILE
    wd.pFile = ctypes.pointer(fi)
    wd.dwProvFlags = 0x10 | 0x1000   # WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL
    wintrust = ctypes.WinDLL("wintrust")
    wintrust.WinVerifyTrust.restype = ctypes.c_long
    rc = wintrust.WinVerifyTrust(None, ctypes.byref(action), ctypes.byref(wd)) & 0xFFFFFFFF
    wd.dwStateAction = 2  # WTD_STATEACTION_CLOSE
    wintrust.WinVerifyTrust(None, ctypes.byref(action), ctypes.byref(wd))
    if rc == 0:
        return "valid"
    if rc == 0x800B0100:  # TRUST_E_NOSIGNATURE
        return "unsigned"
    return "invalid"
