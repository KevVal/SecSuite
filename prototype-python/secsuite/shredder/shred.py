"""Effacement sécurisé d'un fichier : réécriture de son contenu (une ou plusieurs passes), destruction de son
nom (renommages), troncature à zéro, puis suppression.

Tourne dans le processus de l'interface avec les droits de l'utilisateur (PAS de tâche élevée : un effaceur de
chemin arbitraire tournant en administrateur serait une primitive de destruction trop dangereuse). Un fichier
protégé par le système (ERROR_SHARING_VIOLATION) est signalé, jamais forcé en mode utilisateur.

Garde-fous : `protected_reason` refuse par défaut les emplacements système critiques et les racines de lecteur.
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterator

from ..i18n import tr
from .methods import DEFAULT, METHODS, RANDOM, tile

CHUNK = 1024 * 1024
RENAME_ROUNDS = 4
_SYSTEM_DIRS_ENV = ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432")


class ShredError(Exception):
    """kind : locked (verrouillé) | denied (droits) | protected (emplacement refusé) | missing | error."""

    def __init__(self, message: str, kind: str = "error"):
        super().__init__(message)
        self.kind = kind


@dataclass
class ShredReport:
    path: str
    method: str
    passes: int = 0
    bytes: int = 0
    seconds: float = 0.0
    deleted: bool = False
    verified: bool = False

    def line(self) -> str:
        return tr("{path} — {n} passe(s), {size} octets, {s:.1f} s", path=self.path, n=self.passes, size=self.bytes,
                  s=self.seconds)


@dataclass
class BatchResult:
    done: list[ShredReport] = field(default_factory=list)
    errors: list[tuple[str, str]] = field(default_factory=list)   # (chemin, message)

    @property
    def total_bytes(self) -> int:
        return sum(r.bytes for r in self.done)


# ------------------------------------------------------------------------------ garde-fous
def _resolved(path: str | os.PathLike) -> Path:
    try:
        return Path(path).resolve()
    except OSError:
        return Path(os.path.abspath(path))


def _system_roots() -> list[Path]:
    roots = []
    for var in _SYSTEM_DIRS_ENV:
        v = os.environ.get(var)
        if v:
            roots.append(_resolved(v))
    pd = os.environ.get("ProgramData")
    if pd:
        roots.append(_resolved(Path(pd) / "Microsoft"))
    return roots


def protected_reason(path: str | os.PathLike, data_dir: Path | None = None) -> str | None:
    """Raison de refuser l'effacement de ce chemin par défaut, ou None s'il est autorisé."""
    p = _resolved(path)
    if p.parent == p:                      # racine de lecteur (C:\)
        return tr("C'est la racine d'un lecteur.")
    for root in _system_roots():
        if p == root or root in p.parents:
            return tr("Emplacement système protégé ({root}).", root=root.name)
    if data_dir is not None:
        dd = _resolved(data_dir)
        if p == dd or dd in p.parents or p in dd.parents:
            return tr("Dossier de données de l'application.")
    return None


# ------------------------------------------------------------------------------ effacement
def _overwrite(fh, size: int, pattern, verify: bool, on_chunk: Callable[[int], bool] | None) -> bool:
    """Écrit `pattern` (bytes ou RANDOM) sur `size` octets. Renvoie True si vérifié (motif fixe relu à l'identique)."""
    fixed = pattern if pattern is RANDOM else tile(pattern, min(CHUNK, size or CHUNK))
    fh.seek(0)
    written = 0
    while written < size:
        n = min(CHUNK, size - written)
        block = os.urandom(n) if pattern is RANDOM else fixed[:n]
        fh.write(block)
        written += n
        if on_chunk and not on_chunk(n):
            return False
    fh.flush()
    os.fsync(fh.fileno())
    if pattern is RANDOM or not verify:
        return False
    fh.seek(0)                              # vérification : relecture d'un motif fixe
    read = 0
    while read < size:
        n = min(CHUNK, size - read)
        if fh.read(n) != fixed[:n]:
            raise ShredError(tr("La vérification a échoué : le disque n'a pas écrit le motif attendu."), "error")
        read += n
    return True


def _scramble_name_and_delete(path: Path) -> None:
    """Détruit le nom dans le répertoire (plusieurs renommages) puis supprime l'entrée."""
    current = path
    for _ in range(RENAME_ROUNDS):
        target = current.with_name(os.urandom(12).hex())
        try:
            os.replace(current, target)
            current = target
        except OSError:
            break
    os.remove(current)


def shred_file(path: str | os.PathLike, method: str = DEFAULT, verify: bool = True,
               on_progress: Callable[[int], None] | None = None, stop: Callable[[], bool] | None = None,
               allow_protected: bool = False, data_dir: Path | None = None) -> ShredReport:
    """Efface un fichier de façon sécurisée. Lève ShredError (kind) en cas d'échec."""
    p = Path(path)
    if method not in METHODS:
        raise ShredError(tr("Méthode d'effacement inconnue."), "error")
    if not allow_protected:
        reason = protected_reason(p, data_dir)
        if reason:
            raise ShredError(reason, "protected")
    try:
        st = p.stat()
    except FileNotFoundError:
        raise ShredError(tr("Fichier introuvable."), "missing")
    except OSError as exc:
        raise ShredError(str(exc), "error")
    if not p.is_file() or p.is_symlink():   # on n'efface pas la CIBLE d'un lien par mégarde
        raise ShredError(tr("Ce n'est pas un fichier simple (lien ou dossier)."), "error")

    passes = METHODS[method].passes
    size = st.st_size
    started = time.monotonic()
    report = ShredReport(str(p), method, bytes=size)
    try:
        os.chmod(p, 0o666)                  # retire l'attribut lecture seule
    except OSError:
        pass
    done_bytes = [0]
    total = max(1, size) * len(passes)

    def on_chunk(n: int) -> bool:
        done_bytes[0] += n
        if on_progress:
            on_progress(min(100, int(done_bytes[0] * 100 / total)))
        return not (stop and stop())

    try:
        with open(p, "r+b", buffering=0) as fh:
            verified = True
            for pattern in passes:
                if stop and stop():
                    raise ShredError(tr("Effacement interrompu : le fichier est partiellement réécrit."), "error")
                ok = _overwrite(fh, size, pattern, verify, on_chunk)
                if pattern is not RANDOM:        # seules les passes à motif fixe se vérifient
                    verified = verified and ok
                report.passes += 1
            report.verified = verify and verified and any(pt is not RANDOM for pt in passes)
            fh.seek(0)
            fh.truncate(0)
            fh.flush()
            os.fsync(fh.fileno())
    except PermissionError as exc:
        raise ShredError(tr("Accès refusé.") if not _is_sharing(exc) else
                         tr("Fichier en cours d'utilisation par un autre programme : fermez-le d'abord."),
                         "locked" if _is_sharing(exc) else "denied")
    except OSError as exc:
        if _is_sharing(exc):
            raise ShredError(tr("Fichier en cours d'utilisation par un autre programme : fermez-le d'abord."), "locked")
        raise ShredError(str(exc), "error")
    _scramble_name_and_delete(p)
    report.deleted = True
    report.seconds = time.monotonic() - started
    return report


def _is_sharing(exc: OSError) -> bool:
    return getattr(exc, "winerror", None) in (32, 33)


def walk_targets(paths: list[str | os.PathLike]) -> Iterator[Path]:
    """Fichiers à effacer : les fichiers tels quels, et le contenu des dossiers (profondeur d'abord, sans suivre
    les liens)."""
    for raw in paths:
        p = Path(raw)
        if p.is_symlink():
            continue
        if p.is_dir():
            for dirpath, dirnames, filenames in os.walk(p, topdown=False):
                dirnames[:] = [d for d in dirnames if not os.path.islink(os.path.join(dirpath, d))]
                for name in filenames:
                    f = Path(dirpath) / name
                    if not f.is_symlink():
                        yield f
        elif p.is_file():
            yield p


def shred_path(paths: list[str | os.PathLike], method: str = DEFAULT, verify: bool = True,
               on_file: Callable[[Path], None] | None = None, on_progress: Callable[[int], None] | None = None,
               stop: Callable[[], bool] | None = None, allow_protected: bool = False,
               data_dir: Path | None = None) -> BatchResult:
    """Efface une liste de fichiers / dossiers. Les dossiers vidés sont supprimés à la fin."""
    result = BatchResult()
    for f in walk_targets(paths):
        if stop and stop():
            break
        if on_file:
            on_file(f)
        try:
            result.done.append(shred_file(f, method, verify, on_progress, stop, allow_protected, data_dir))
        except ShredError as exc:
            result.errors.append((str(f), str(exc)))
    # Suppression des dossiers maintenant vides (du plus profond au moins profond)
    for raw in paths:
        p = Path(raw)
        if p.is_dir() and not (stop and stop()):
            for dirpath, _, _ in os.walk(p, topdown=False):
                try:
                    os.rmdir(dirpath)
                except OSError:
                    pass
    return result


# ------------------------------------------------------------------------------ type de support (avertissement)
def media_warning(path: str | os.PathLike) -> str:
    """Avertissement honnête, adapté au type de support si on peut le détecter (sinon générique)."""
    kind = _media_type(path)
    if kind == "HDD":
        return tr("Disque dur classique détecté : la réécriture efface effectivement les données.")
    if kind == "SSD":
        return tr("SSD détecté : à cause du nivellement d'usure, la réécriture ne garantit PAS l'effacement de "
                  "toutes les copies. Pour une destruction sûre, utilisez le chiffrement du disque (BitLocker) ou "
                  "l'effacement sécurisé du fabricant.")
    return tr("La réécriture efface de façon sûre sur un disque dur classique. Sur SSD, clé USB ou système à copie "
              "sur écriture, des copies peuvent subsister (nivellement d'usure) : préférez alors le chiffrement du "
              "disque.")


def _media_type(path: str | os.PathLike) -> str:
    """'HDD' | 'SSD' | 'unknown' pour le lecteur du fichier (lecture seule, best effort)."""
    if os.name != "nt":
        return "unknown"
    drive = os.path.splitdrive(os.path.abspath(path))[0].rstrip(":")
    if not drive:
        return "unknown"
    import subprocess
    script = (f"$p=Get-Partition -DriveLetter {drive} -EA SilentlyContinue;"
              "if($p){($p|Get-Disk|Get-PhysicalDisk|Select-Object -First 1).MediaType}")
    try:
        out = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                             capture_output=True, text=True, timeout=8,
                             creationflags=0x08000000).stdout.strip().upper()
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    if "SSD" in out:
        return "SSD"
    if "HDD" in out:
        return "HDD"
    return "unknown"
