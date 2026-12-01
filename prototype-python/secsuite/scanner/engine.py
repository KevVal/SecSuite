"""Moteur de scan multi-couches (préfigure core-engine/scanner-yara).

Ordre de décision pour chaque fichier :
  1. Whitelist par chemin       (aucune lecture du fichier)
  2. Calcul SHA-256
  3. Whitelist par empreinte
  4. Liste de signatures locales (blocklist SHA-256)
  5. Règles YARA                (si yara-python est installé et des règles existent)
  6. VirusTotal                 (optionnel, si une clé API est configurée)
"""

from __future__ import annotations

import hashlib
import os
import threading
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Iterator

from ..system import FileAccessError, is_admin, open_for_read
from .virustotal import VirusTotalClient, VirusTotalError
from .whitelist import Whitelist
from ..i18n import tr

try:
    import yara  # type: ignore
except ImportError:  # dépendance optionnelle
    yara = None

CHUNK = 1024 * 1024


class Verdict(str, Enum):
    WHITELISTED = "whitelisted"
    CLEAN = "clean"
    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    UNKNOWN = "unknown"
    LOCKED = "locked"      # ouvert en exclusivité par un autre programme : illisible en mode utilisateur
    ERROR = "error"


@dataclass
class ScanResult:
    path: Path
    verdict: Verdict
    sha256: str | None = None
    source: str = ""
    details: list[str] = field(default_factory=list)
    size: int = 0          # octets (pour la progression ; 0 = inconnu)
    cached: bool = False   # empreinte reprise du cache (fichier inchangé, non relu)


def sha256_file(path: str | Path) -> str:
    return _read_and_hash(path, keep_limit=0)[0]


YARA_IN_MEMORY_LIMIT = 64 * 1024 * 1024


def _read_and_hash(path: str | Path, keep_limit: int = YARA_IN_MEMORY_LIMIT) -> tuple[str, bytes | None]:
    """SHA-256 du fichier (+ contenu si <= keep_limit, pour YARA). Lève FileAccessError."""
    h = hashlib.sha256()
    kept: list[bytes] | None = [] if keep_limit else None
    size = 0
    with open_for_read(path) as f:
        for block in iter(lambda: f.read(CHUNK), b""):
            h.update(block)
            size += len(block)
            if kept is not None:
                if size <= keep_limit:
                    kept.append(block)
                else:
                    kept = None
    return h.hexdigest(), (b"".join(kept) if kept is not None else None)


def load_yara_rules(rules_dir: Path):
    if yara is None or not Path(rules_dir).is_dir():
        return None
    files = {p.stem: str(p) for p in Path(rules_dir).glob("*.yar*")}
    return yara.compile(filepaths=files) if files else None


def rules_fingerprint(rules_dir: Path) -> str:
    """Empreinte du jeu de règles YARA (noms + contenus) : une règle ajoutée ou modifiée invalide le cache."""
    h = hashlib.sha256()
    d = Path(rules_dir)
    if d.is_dir():
        for p in sorted(d.glob("*.yar*")):
            try:
                h.update(p.name.encode() + b"\0" + p.read_bytes() + b"\0")
            except OSError:
                h.update(p.name.encode() + b"\0?\0")
    return h.hexdigest()[:32]


def _stat(path: Path) -> os.stat_result | None:
    try:
        st = os.stat(path)
    except OSError:
        return None
    return st if os.path.isfile(path) else None


class Scanner:
    def __init__(self, whitelist: Whitelist | None = None, blocklist: set[str] | None = None,
                 yara_rules=None, vt_client: VirusTotalClient | None = None, cache=None, yara_fp: str = ""):
        self.whitelist = whitelist or Whitelist()
        self.blocklist = {h.lower() for h in (blocklist or set())}
        self.yara_rules = yara_rules
        self.vt = vt_client
        self.cache = cache                    # ScanCache (facultatif)
        self.yara_fp = yara_fp or ("rules" if yara_rules is not None else "")
        self._vt_lock = threading.Lock()      # une requête VirusTotal à la fois (quota), même en scan parallèle

    def scan_file(self, path: str | Path) -> ScanResult:
        path = Path(path)
        if self.whitelist.allows_path(path):
            return ScanResult(path, Verdict.WHITELISTED, source="whitelist:path")
        st = _stat(path) if self.cache is not None else None
        hit = self.cache.lookup(path, st) if st is not None else None
        res = self._scan(path, hit)
        res.cached = hit is not None and res.sha256 == hit.sha256
        if st is not None:
            res.size = st.st_size
            if res.verdict in (Verdict.CLEAN, Verdict.WHITELISTED, Verdict.UNKNOWN) and res.sha256:
                yara_ok = self.yara_fp if (self.yara_rules is not None and res.source != "whitelist:sha256") else None
                if hit and hit.sha256 == res.sha256 and not yara_ok:
                    yara_ok = hit.yara_fp       # le fichier n'a pas été repassé à YARA (whitelist…) : on garde l'acquis
                self.cache.put(path, st, res.sha256, yara_ok)
            else:
                self.cache.forget(path)
        return res

    def _scan(self, path: Path, hit) -> ScanResult:
        data = None
        if hit is not None:
            digest = hit.sha256                 # fichier inchangé : aucune lecture pour la whitelist / blocklist
        else:
            res = self._read(path)
            if isinstance(res, ScanResult):
                return res
            digest, data = res

        if self.whitelist.allows_hash(digest):
            return ScanResult(path, Verdict.WHITELISTED, digest, "whitelist:sha256")
        if digest in self.blocklist:
            return ScanResult(path, Verdict.MALICIOUS, digest, "signature:sha256")

        if self.yara_rules is not None and not (hit is not None and hit.yara_fp == self.yara_fp):
            if hit is not None:                 # règles modifiées depuis : relecture nécessaire
                res = self._read(path)
                if isinstance(res, ScanResult):
                    return res
                digest, data = res
            try:
                matches = (self.yara_rules.match(data=data) if data is not None
                           else self.yara_rules.match(str(path)))
            except Exception as exc:  # yara.Error
                return ScanResult(path, Verdict.ERROR, digest, "yara", [str(exc)])
            if matches:
                return ScanResult(path, Verdict.MALICIOUS, digest, "yara", [m.rule for m in matches])
        return self._finish(path, digest)

    def _read(self, path: Path):
        """(empreinte, contenu) ou ScanResult d'erreur."""
        try:
            return _read_and_hash(path)
        except FileAccessError as exc:
            if exc.kind == "virus":
                return ScanResult(path, Verdict.MALICIOUS, source="système",
                                  details=[tr("Fichier bloqué par l'antivirus du système (détecté comme menace).")])
            if exc.kind == "locked":
                return ScanResult(path, Verdict.LOCKED, source="système",
                                  details=[tr("En cours d'utilisation par un autre programme (lecture impossible "
                                           "sans pilote noyau).")])
            if exc.kind == "denied":
                hint = (tr("protégé par le système") if is_admin()
                        else tr("relancez en administrateur pour l'analyser"))
                return ScanResult(path, Verdict.ERROR, details=[tr('Accès refusé : {hint}.', hint=hint)])
            return ScanResult(path, Verdict.ERROR, details=[exc.strerror or str(exc)])
        except OSError as exc:
            return ScanResult(path, Verdict.ERROR, details=[exc.strerror or str(exc)])

    def _finish(self, path: Path, digest: str) -> ScanResult:
        if self.vt is not None:
            try:
                with self._vt_lock:
                    rep = self.vt.lookup(digest)
            except VirusTotalError as exc:
                return ScanResult(path, Verdict.UNKNOWN, digest, "virustotal", [str(exc)])
            if not rep.found:
                return ScanResult(path, Verdict.UNKNOWN, digest, "virustotal",
                                  [tr("Fichier inconnu de VirusTotal (jamais analysé).")])
            detail = [tr('{malicious} moteurs malveillant, {suspicious} suspect, {undetected} non détecté', malicious=rep.malicious, suspicious=rep.suspicious, undetected=rep.undetected)]
            if rep.malicious > 0:
                return ScanResult(path, Verdict.MALICIOUS, digest, "virustotal", detail)
            if rep.suspicious > 0:
                return ScanResult(path, Verdict.SUSPICIOUS, digest, "virustotal", detail)
            return ScanResult(path, Verdict.CLEAN, digest, "virustotal", detail)

        if self.yara_rules is not None:
            return ScanResult(path, Verdict.CLEAN, digest, "yara+signatures")
        # Sans YARA ni VirusTotal, une blocklist seule ne permet pas d'affirmer "sain".
        return ScanResult(path, Verdict.UNKNOWN, digest, "signatures",
                          [tr("Aucune couche d'analyse active (installez yara-python ou configurez VT_API_KEY).")])

    def scan_tree(self, root: str | Path) -> Iterator[ScanResult]:
        root = Path(root)
        if root.is_file():
            yield self.scan_file(root)
            return
        for dirpath, _, filenames in os.walk(root):
            for name in filenames:
                yield self.scan_file(Path(dirpath) / name)
