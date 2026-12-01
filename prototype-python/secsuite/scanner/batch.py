"""Analyse par lots, sans interface : parcours (exclusions élaguées), cibles de l'analyse rapide,
exécution parallèle bornée et calcul de la progression.

Parallélisme : la lecture + SHA-256 (hashlib) et YARA relâchent le GIL ; au-delà de 4 fils, le disque
sature et la mémoire grimpe (jusqu'à YARA_IN_MEMORY_LIMIT par fichier en cours). La file de travail est
bornée (workers × 2) : on ne soumet jamais tout un disque d'un coup, et « Arrêter » est pris en compte
au fichier près. VirusTotal reste sérialisé dans le Scanner (quota de l'API).
"""

from __future__ import annotations

import os
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Iterator

from .engine import ScanResult, Scanner, Verdict

QUICK_EXTENSIONS = {".exe", ".dll", ".msi", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".js",
                    ".jse", ".wsf", ".hta", ".jar", ".lnk", ".zip", ".rar", ".7z", ".iso",
                    ".docm", ".xlsm", ".pptm"}
QUICK_MAX_SIZE = 200 * 1024 * 1024
MAX_WORKERS = 4

# Dossiers « connus » de Windows : suivent les redirections (Bureau dans OneDrive, Téléchargements sur D:…)
FOLDERID = {"Downloads": "{374DE290-123F-4565-9164-39C4925E467B}",
            "Desktop": "{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}"}


def known_folder(name: str) -> Path | None:
    if os.name != "nt":
        return None
    import ctypes
    import uuid
    from ctypes import wintypes

    class GUID(ctypes.Structure):
        _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD), ("Data3", wintypes.WORD),
                    ("Data4", ctypes.c_ubyte * 8)]
    u = uuid.UUID(FOLDERID[name])
    g = GUID(u.time_low, u.time_mid, u.time_hi_version, (ctypes.c_ubyte * 8)(*u.bytes[8:]))
    out = ctypes.c_wchar_p()
    shell32, ole32 = ctypes.windll.shell32, ctypes.windll.ole32
    try:
        if shell32.SHGetKnownFolderPath(ctypes.byref(g), 0, None, ctypes.byref(out)) != 0:
            return None
        return Path(out.value) if out.value else None
    except OSError:
        return None
    finally:
        if out:
            ole32.CoTaskMemFree(out)


def quick_roots(env: dict | None = None, known: Callable[[str], Path | None] = known_folder) -> list[Path]:
    """Téléchargements, Bureau (emplacements RÉELS) et dossier temporaire, sans doublon."""
    env = os.environ if env is None else env
    home = Path.home()
    cands = [known("Downloads"), known("Desktop"), home / "Downloads", home / "Desktop",
             home / "Téléchargements", home / "Bureau"]
    if env.get("TEMP"):     # nom de VARIABLE d'environnement : jamais traduit
        cands.append(Path(env["TEMP"]))
    out, seen = [], set()
    for c in cands:
        if c is None:
            continue
        key = os.path.normcase(os.path.abspath(c))
        if key not in seen and c.is_dir():
            seen.add(key)
            out.append(c)
    return out


def quick_filter(path: Path, size: int) -> bool:
    return path.suffix.lower() in QUICK_EXTENSIONS and size <= QUICK_MAX_SIZE


def iter_files(roots: Iterable[Path], exclusions=None, accept: Callable[[Path, int], bool] | None = None,
               stop: Callable[[], bool] = lambda: False) -> Iterator[tuple[Path, int]]:
    """(chemin, taille) de chaque fichier, dossiers exclus élagués (jamais parcourus), sans liens / jonctions."""
    seen: set[str] = set()
    for root in roots:
        root = Path(root)
        if root.is_file():
            try:
                size = root.stat().st_size
            except OSError:
                size = 0
            if not (exclusions and exclusions.excludes_file(root)) and (accept is None or accept(root, size)):
                yield root, size
            continue
        if exclusions and exclusions.excludes_dir(root):
            continue
        stack = [str(root)]
        while stack:
            if stop():
                return
            d = stack.pop()
            key = os.path.normcase(d)
            if key in seen:          # racines imbriquées (TEMP dans Téléchargements…) : une seule fois
                continue
            seen.add(key)
            try:
                with os.scandir(d) as it:
                    entries = list(it)
            except OSError:
                continue
            for e in entries:
                try:
                    if e.is_symlink() or (hasattr(e, "is_junction") and e.is_junction()):
                        continue
                    if e.is_dir(follow_symlinks=False):
                        if not (exclusions and exclusions.excludes_dir(e.path)):
                            stack.append(e.path)
                    elif e.is_file(follow_symlinks=False):
                        p = Path(e.path)
                        if exclusions and exclusions.excludes_file(p):
                            continue
                        size = e.stat(follow_symlinks=False).st_size
                        if accept is None or accept(p, size):
                            yield p, size
                except OSError:
                    continue


@dataclass
class Progress:
    files_total: int = 0
    bytes_total: int = 0
    files_done: int = 0
    bytes_done: int = 0
    cached: int = 0
    threats: int = 0
    unknown: int = 0
    locked: int = 0
    started: float = field(default_factory=time.monotonic)
    clock: Callable[[], float] = field(default=time.monotonic, repr=False)

    def add(self, res: ScanResult, size: int) -> None:
        self.files_done += 1
        self.bytes_done += size
        self.cached += bool(res.cached)
        if res.verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS):
            self.threats += 1
        elif res.verdict in (Verdict.UNKNOWN, Verdict.ERROR):
            self.unknown += 1
        elif res.verdict == Verdict.LOCKED:
            self.locked += 1

    @property
    def fraction(self) -> float:
        """Avancement pondéré par la taille (un fichier de 2 Go compte plus qu'un raccourci)."""
        if self.bytes_total > 0:
            return min(1.0, (self.bytes_done + self.files_done) / (self.bytes_total + self.files_total))
        return min(1.0, self.files_done / self.files_total) if self.files_total else 0.0

    def rate(self) -> float:
        """Octets / s depuis le début."""
        el = self.clock() - self.started
        return self.bytes_done / el if el > 0.5 else 0.0

    def eta(self) -> float | None:
        """Secondes restantes estimées ; None tant que l'estimation n'est pas fiable."""
        el = self.clock() - self.started
        f = self.fraction
        if el < 2 or f < 0.02:
            return None
        return max(0.0, el * (1 - f) / f)


def default_workers(scanner: Scanner) -> int:
    return 1 if scanner.vt is not None else max(1, min(MAX_WORKERS, (os.cpu_count() or 2) - 1))


def scan_many(scanner: Scanner, items: Iterable[tuple[Path, int]], on_result: Callable[[ScanResult, int], None],
              stop: Callable[[], bool] = lambda: False, workers: int | None = None) -> None:
    """Analyse en parallèle borné ; on_result(résultat, taille) dans l'ordre de fin d'analyse."""
    workers = workers or default_workers(scanner)
    it = iter(items)
    if workers <= 1:
        for p, size in it:
            if stop():
                return
            on_result(scanner.scan_file(p), size)
        return
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="scan") as pool:
        pending: dict = {}
        exhausted = False
        while True:
            while not exhausted and not stop() and len(pending) < workers * 2:
                try:
                    p, size = next(it)
                except StopIteration:
                    exhausted = True
                    break
                pending[pool.submit(scanner.scan_file, p)] = (p, size)
            if not pending:
                return
            done, _ = wait(pending, return_when=FIRST_COMPLETED)
            for fut in done:
                p, size = pending.pop(fut)
                if fut.cancelled():
                    continue
                try:
                    res = fut.result()
                except Exception as exc:   # bogue inattendu sur UN fichier : il ne doit pas arrêter l'analyse
                    res = ScanResult(Path(p), Verdict.ERROR, details=[f"{exc.__class__.__name__}: {exc}"])
                on_result(res, size)
            if stop():
                for fut in pending:
                    fut.cancel()
                exhausted = True
