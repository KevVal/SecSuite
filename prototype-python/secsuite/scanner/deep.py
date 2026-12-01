"""Analyse approfondie (statique) d'un fichier ou d'une archive — RIEN n'est exécuté.

Complète le scan par empreinte (signatures, VirusTotal), aveugle face à un programme modifié ou à une
archive : on ouvre les archives (zip, tar, gz, documents Office) récursivement en mémoire, puis chaque
fichier passe des règles adaptées à son type :
  - voleurs d'informations (« stealers ») : chemins des cookies / mots de passe des navigateurs, jetons
    Discord, portefeuilles crypto, sessions Telegram / Steam, DPAPI, exfiltration (webhook Discord,
    bot Telegram, sites de dépôt) — un seul indice est banal, leur COMBINAISON est caractéristique ;
  - scripts (Python, PowerShell, batch, VBS, JS, HTA) : code obfusqué exécuté (exec/base64, -enc),
    téléchargement + exécution, désactivation de Defender, code caché hors de l'écran ;
  - projets (Visual Studio, npm, setup.py) : commandes exécutées à la compilation / l'installation
    (campagnes connues de faux dépôts GitHub) ;
  - documents : macros Office, JavaScript / lancement dans les PDF, raccourcis .lnk piégés ;
  - exécutables : injection de code, enregistreur de frappe, compression (UPX), PyInstaller, .NET,
    signature, double extension / caractère RTLO.
Les indicateurs (URL, domaines, IP, webhooks) sont extraits. Protection anti « bombe zip » : tailles,
nombre de fichiers, profondeur et taux de compression bornés.

Faux positifs possibles : un navigateur ou un gestionnaire de mots de passe LÉGITIME contient lui aussi
ces chemins. Une signature Authenticode valide abaisse donc la gravité des indices « stealer ».
"""

from __future__ import annotations

import gzip
import hashlib
import io
import ipaddress
import re
import tarfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from ..i18n import tr
from .pe import parse_pe, verify_signature

SEVERITIES = ["info", "low", "medium", "high", "critical"]
SEV_LABELS = {"info": "Information", "low": "Faible", "medium": "Moyen", "high": "Élevé", "critical": "Critique"}


@dataclass
class Limits:
    max_member: int = 100 * 1024 * 1024     # taille max d'un fichier extrait (en mémoire)
    max_total: int = 400 * 1024 * 1024      # total décompressé
    max_entries: int = 5000
    max_depth: int = 4
    bomb_ratio: int = 250                   # taux de compression au-delà duquel on suspecte une bombe
    strings_scan: int = 48 * 1024 * 1024    # octets examinés pour extraire les chaînes d'un binaire


@dataclass
class Finding:
    severity: str
    rule: str
    title: str
    explanation: str
    evidence: str = ""
    path: str = ""


@dataclass
class FileEntry:
    path: str
    size: int
    sha256: str
    kind: str
    findings: list[Finding] = field(default_factory=list)


@dataclass
class DeepReport:
    target: str
    entries: list[FileEntry] = field(default_factory=list)
    iocs: dict[str, set] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    _total: int = 0

    @property
    def findings(self) -> list[Finding]:
        out = [f for e in self.entries for f in e.findings]
        return sorted(out, key=lambda f: -SEVERITIES.index(f.severity))

    @property
    def severity(self) -> str:
        f = self.findings
        return f[0].severity if f else "info"

    def verdict(self) -> tuple[str, str]:
        """(état d'affichage ok|warn|danger, phrase)."""
        sev = self.severity
        n = len([f for f in self.findings if f.severity != "info"])
        if sev in ("critical", "high"):
            return "danger", tr("Dangereux : {n} indice(s) sérieux. Ne lancez pas ce fichier hors d'un bac à sable.", n=n)
        if sev == "medium":
            return "warn", tr("Suspect : {n} indice(s) à vérifier avant toute exécution.", n=n)
        if sev == "low":
            return "warn", tr("Quelques indices faibles, probablement sans gravité.")
        return "ok", tr("Aucun indice suspect trouvé par l'analyse statique.")

    def ioc(self, kind: str, value: str) -> None:
        self.iocs.setdefault(kind, set()).add(value)

    def to_text(self) -> list[str]:
        state, msg = self.verdict()
        lines = [tr("Analyse approfondie : {t}", t=self.target), msg, ""]
        lines.append(tr("{n} fichier(s) examiné(s)", n=len(self.entries)))
        for f in self.findings:
            lines.append(f"[{tr(SEV_LABELS[f.severity])}] {f.path} — {f.title}")
            lines.append(f"    {f.explanation}")
            if f.evidence:
                lines.append(f"    » {f.evidence}")
        if self.iocs:
            lines.append("")
            lines.append(tr("Indicateurs extraits :"))
            for kind, values in sorted(self.iocs.items()):
                for v in sorted(values)[:200]:
                    lines.append(f"  {kind}: {v}")
        lines += [""] + self.notes
        return lines


# ===================================================================================== types de fichier
def detect_kind(name: str, data: bytes) -> str:
    ext = PurePosixPath(name.lower()).suffix
    if data[:2] == b"MZ":
        return "pe"
    if data[:4] == b"PK\x03\x04" or data[:4] == b"PK\x05\x06":
        return "zip"
    if data[:2] == b"\x1f\x8b":
        return "gzip"
    if len(data) > 262 and data[257:262] == b"ustar":
        return "tar"
    if data[:6] == b"7z\xbc\xaf\x27\x1c":
        return "7z"
    if data[:6] == b"Rar!\x1a\x07":
        return "rar"
    if data[:5] == b"%PDF-":
        return "pdf"
    if data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return "ole"
    if data[:20] == b"L\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00F":
        return "lnk"
    if ext in SCRIPT_EXT or ext in PROJECT_EXT or PurePosixPath(name).name.lower() in ("package.json", "setup.py"):
        return "text"
    sample = data[:4096]
    if sample and sum(32 <= b < 127 or b in (9, 10, 13) for b in sample) / len(sample) > 0.9:
        return "text"
    return "binary"


SCRIPT_EXT = {".py", ".pyw", ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".sh",
              ".mjs", ".cjs"}
PROJECT_EXT = {".vcxproj", ".csproj", ".vbproj", ".fsproj", ".props", ".targets", ".sln"}
EXEC_EXT = {".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".js", ".vbs", ".hta", ".lnk", ".msi", ".ps1", ".jar"}


# ===================================================================================== règles « stealer »
_I = re.I
STEALER = {
    "navigateurs": [r"\\User Data\\Default\\(Network\\)?Cookies", r"Login Data", r"\\Local State", r"encrypted_key",
                    r"cookies\.sqlite", r"logins\.json", r"key4\.db", r"\\Web Data", r"Mozilla\\Firefox\\Profiles"],
    "discord": [r"discord(?:canary|ptb)?\\Local Storage\\leveldb", r"dQw4w9WgXcQ:", r"discord(?:canary|ptb)?\\Local State"],
    "portefeuilles": [r"nkbihfbeogaeaoehlefnkodbefgpgknn", r"Exodus\\exodus\.wallet", r"Electrum\\wallets",
                      r"atomic\\Local Storage", r"\bwallet\.dat\b", r"bfnaelmomeimhlpmgjnjophhpkkoljpa", r"Ethereum\\keystore"],
    "sessions": [r"Telegram Desktop\\tdata", r"Steam\\config\\loginusers\.vdf", r"FileZilla\\recentservers\.xml",
                 r"\.minecraft\\launcher_profiles", r"Roblox(?:Studio)?\\.*\.ROBLOSECURITY|\.ROBLOSECURITY"],
    "dpapi": [r"CryptUnprotectData", r"win32crypt", r"ProtectedData\.Unprotect"],
}
EXFIL = [
    (r"discord(?:app)?\.com/api/webhooks/\d+/[\w-]+", "webhook Discord"),
    (r"api\.telegram\.org/bot\d+:[\w-]+", "bot Telegram"),
    (r"pastebin\.com/(?:raw|api)", "Pastebin"),
    (r"(?:transfer\.sh|gofile\.io|anonfiles\.com|file\.io|catbox\.moe|filebin\.net)", "site de dépôt de fichiers"),
    (r"(?:api\.ipify\.org|ip-api\.com|ipinfo\.io|ifconfig\.me)", "recherche de l'IP publique"),
]
DISCORD_TOKEN = re.compile(r"\b[MN][A-Za-z\d_-]{23,27}\.[\w-]{6}\.[\w-]{27,38}\b")
STEALER_RX = {cat: [re.compile(p, _I) for p in pats] for cat, pats in STEALER.items()}
EXFIL_RX = [(re.compile(p, _I), label) for p, label in EXFIL]

# ===================================================================================== règles scripts
SCRIPT_RULES = [
    ("high", "py-exec-obf", r"exec\s*\(\s*(?:__import__\(\s*['\"](?:base64|zlib|marshal|codecs)['\"]\s*\)|base64\.b64decode|"
     r"zlib\.decompress|marshal\.loads|bytes\.fromhex|codecs\.decode)",
     "Code Python obfusqué exécuté", "Le script décode puis exécute du code caché (base64 / zlib / marshal) : "
     "technique typique des faux outils GitHub et des stealers Python."),
    ("medium", "py-eval-compile", r"\beval\s*\(\s*compile\s*\(", "Code compilé puis évalué à la volée",
     "Exécution de code construit dynamiquement : rarement nécessaire dans un programme honnête."),
    ("high", "ps-encoded", r"powershell(?:\.exe)?[^\n]{0,80}\s-(?:e|en|enc|enco|encod|encode|encoded|encodedcommand)\s+[A-Za-z0-9+/=]{20,}",
     "PowerShell avec commande encodée", "Une commande PowerShell est cachée en base64 (-EncodedCommand)."),
    ("medium", "ps-hidden", r"-w(?:indowstyle)?\s+h(?:idden)?\b", "Fenêtre PowerShell cachée",
     "La commande s'exécute sans fenêtre visible."),
    ("high", "download-exec", r"(?:IEX|Invoke-Expression)[^\n]{0,200}(?:DownloadString|Invoke-WebRequest|\biwr\b|Net\.WebClient|Invoke-RestMethod|\birm\b)"
     r"|(?:DownloadString|Invoke-WebRequest|\biwr\b|Net\.WebClient|Invoke-RestMethod|\birm\b)[^\n]{0,200}(?:\bIEX\b|Invoke-Expression)",
     "Télécharge puis exécute du code", "Le script récupère du code sur Internet et l'exécute immédiatement, sans trace sur le disque."),
    ("high", "lolbin-download", r"certutil(?:\.exe)?\s+[^\n]{0,40}-(?:urlcache|decode)|bitsadmin\s+/transfer|mshta(?:\.exe)?\s+[\"']?https?://|"
     r"regsvr32[^\n]{0,60}/i:\s*https?://",
     "Outil Windows détourné pour télécharger / exécuter", "certutil, bitsadmin, mshta ou regsvr32 utilisés pour récupérer "
     "ou lancer du code : technique classique des logiciels malveillants (« LOLBins »)."),
    ("high", "defender-off", r"Add-MpPreference\s+-Exclusion|Set-MpPreference\s+-Disable(?:RealtimeMonitoring|IOAV|BehaviorMonitoring)",
     "Désactive ou contourne Microsoft Defender", "Ajoute une exclusion ou coupe la protection en temps réel."),
    ("high", "amsi-bypass", r"AmsiUtils|amsiInitFailed|AmsiScanBuffer", "Contournement de l'AMSI",
     "Neutralise l'interface d'analyse antivirus de Windows avant d'exécuter du code."),
    ("medium", "persistence", r"schtasks(?:\.exe)?\s+/create|CurrentVersion\\Run(?:Once)?\b|\\Start Menu\\Programs\\Startup",
     "Démarrage automatique (persistance)", "Le programme s'installe pour se relancer à chaque démarrage."),
    ("medium", "frombase64", r"FromBase64String|atob\s*\(|b64decode\s*\(", "Décodage base64",
     "Du contenu encodé est décodé ; à vérifier s'il est ensuite exécuté."),
    ("medium", "wscript-run", r"WScript\.Shell[\s\S]{0,200}\.Run\b|Shell\.Application[\s\S]{0,200}ShellExecute",
     "Script Windows qui lance des commandes", "Un script VBS/JS exécute des programmes."),
    ("medium", "curl-pipe", r"(?:curl|wget)\s+[^\n|]{0,200}\|\s*(?:ba)?sh\b", "Téléchargement exécuté directement",
     "Le contenu téléchargé est passé directement à un interpréteur."),
]
SCRIPT_RX = [(sev, rid, re.compile(rx, _I), title, expl) for sev, rid, rx, title, expl in SCRIPT_RULES]
HIDDEN_CODE = re.compile(r"[^\n]*\S[ \t]{150,}\S[^\n]*")
URL_RX = re.compile(r"https?://[^\s\"'<>\\)\]}]{4,200}", _I)
IPV4_RX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

# « Ce que le fichier touche » (analyse statique) : emplacements RÉFÉRENCÉS dans le binaire ou le script.
# Référencé ≠ écrit : la liste montre les cibles probables (lecture OU écriture) ; les écritures RÉELLES
# sont observées par le bac à sable (secsuite/sandbox). Un seul passage, bornes larges, dédoublonné par ioc().
REGISTRY_RX = re.compile(
    r"\b(?:HKEY_(?:LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT|USERS|CURRENT_CONFIG)|HKLM|HKCU|HKCR|HKU|HKCC)"
    r"\\[A-Za-z0-9 _.\\%{}()+\-]{3,180}", _I)
WINPATH_RX = re.compile(r"\b[A-Za-z]:\\[^\s\"'<>|?*\x00\r\n]{3,180}")
ENVPATH_RX = re.compile(r"%[A-Za-z][A-Za-z0-9_()]{1,40}%(?:\\[^\s\"'<>|?*\x00\r\n]{0,180})?")
RUN_KEY_RX = re.compile(
    r"CurrentVersion\\Run(?:Once)?|\\Image File Execution Options|\\Winlogon\b|\\Policies\\Explorer\\Run", _I)


# ===================================================================================== analyse
def analyze(path: str | Path, limits: Limits | None = None) -> DeepReport:
    path = Path(path)
    limits = limits or Limits()
    rep = DeepReport(str(path))
    data = path.read_bytes() if path.stat().st_size <= limits.max_member else _head(path, limits.max_member)
    signed = verify_signature(path) if data[:2] == b"MZ" else None
    _analyze_blob(rep, path.name, data, 0, limits, signed)
    rep.notes.append(tr("Analyse statique : le fichier n'a pas été exécuté. Un résultat propre ne garantit pas "
                        "l'innocuité : surveillez son exécution (Analyse du trafic) ou lancez-le dans Windows Sandbox."))
    return rep


def _head(path: Path, n: int) -> bytes:
    with open(path, "rb") as f:
        return f.read(n)


def _analyze_blob(rep: DeepReport, name: str, data: bytes, depth: int, lim: Limits, signed: str | None = None) -> None:
    if len(rep.entries) >= lim.max_entries:
        return
    kind = detect_kind(name, data)
    entry = FileEntry(name, len(data), hashlib.sha256(data).hexdigest(), kind)
    rep.entries.append(entry)
    add = lambda sev, rule, title, expl, ev="": entry.findings.append(Finding(sev, rule, title, expl, ev[:300], name))
    _name_checks(name, kind, add)
    if kind in ("zip", "gzip", "tar"):
        if depth >= lim.max_depth:
            add("medium", "nesting", tr("Archives imbriquées trop profondément"),
                tr("Au-delà de {n} niveaux, l'analyse s'arrête : l'imbrication sert parfois à échapper aux antivirus.",
                   n=lim.max_depth))
            return
        _walk_archive(rep, entry, name, data, kind, depth, lim, add)
        return
    if kind in ("7z", "rar"):
        add("info", "unsupported", tr("Format d'archive non ouvert ({k})", k=kind.upper()),
            tr("Extrayez-la avec 7-Zip puis analysez le dossier obtenu (Analyse d'un dossier ou analyse approfondie "
               "de chaque fichier)."))
        return
    if kind == "pe":
        _pe_checks(rep, data, add, signed, lim)
    elif kind == "pdf":
        _pdf_checks(data, add)
    elif kind == "ole":
        _ole_checks(data, add)
    elif kind == "lnk":
        _lnk_checks(data, add)
    text = _text_of(data, kind, lim)
    if kind == "text":
        _script_checks(name, text, add)
    _stealer_checks(rep, text, add, downgrade=signed == "valid")
    _extract_iocs(rep, text)
    _extract_touches(rep, text, add)


def _name_checks(name: str, kind: str, add) -> None:
    base = PurePosixPath(name.replace("\\", "/")).name
    low = base.lower()
    if "\u202e" in base:
        add("critical", "rtlo", tr("Nom de fichier piégé (caractère RTLO)"),
            tr("Le caractère invisible U+202E inverse l'affichage du nom pour déguiser l'extension réelle "
               "(ex. « facture‮fdp.exe » s'affiche « facturexe.pdf »)."), repr(base))
    parts = low.split(".")
    if len(parts) >= 3 and "." + parts[-1] in EXEC_EXT and parts[-2] in ("pdf", "doc", "docx", "xls", "xlsx", "jpg",
                                                                         "png", "txt", "mp4", "zip", "rar"):
        add("high", "double-ext", tr("Double extension trompeuse"),
            tr("« {name} » se fait passer pour un document mais c'est un fichier exécutable.", name=base))
    if kind == "pe" and PurePosixPath(low).suffix not in (".exe", ".dll", ".sys", ".scr", ".com", ".cpl", ".ocx",
                                                            ".drv", ".efi", ".mui", ".pyd", ".node", ".winmd", ""):
        add("high", "pe-disguised", tr("Exécutable déguisé"),
            tr("Le contenu est un programme Windows alors que l'extension ne l'indique pas."), base)
    if low.endswith(".suo"):
        add("medium", "vs-suo", tr("Fichier .suo dans le projet"),
            tr("Les fichiers .suo sont générés localement par Visual Studio et n'ont rien à faire dans un dépôt ; "
               "ils ont servi à exécuter du code à la simple ouverture du projet."))


def _walk_archive(rep, entry, name, data, kind, depth, lim, add) -> None:
    try:
        if kind == "zip":
            zf = zipfile.ZipFile(io.BytesIO(data))
            infos = zf.infolist()
            if any(i.filename.lower().endswith("vbaproject.bin") for i in infos):
                add("high", "office-macro", tr("Document Office avec macros VBA"),
                    tr("Les macros s'exécutent à l'ouverture si vous cliquez « Activer le contenu » : vecteur "
                       "d'infection très courant."))
            for zi in infos:
                if zi.is_dir():
                    continue
                inner = f"{name}/{zi.filename}"
                if len(rep.entries) >= lim.max_entries:
                    rep.notes.append(tr("Limite de {n} fichiers atteinte : analyse partielle.", n=lim.max_entries))
                    return
                if zi.flag_bits & 0x1:
                    add("medium", "encrypted", tr("Fichier chiffré par mot de passe dans l'archive"),
                        tr("Le chiffrement empêche toute analyse : technique fréquente pour passer les antivirus "
                           "(le mot de passe est donné dans le message ou la page de téléchargement)."), zi.filename)
                    continue
                if ".." in PurePosixPath(zi.filename).parts or zi.filename.startswith(("/", "\\")):
                    add("medium", "zip-slip", tr("Chemin d'extraction dangereux"),
                        tr("Un fichier tente de s'extraire hors du dossier choisi (« ../ »)."), zi.filename)
                ratio = zi.file_size / max(zi.compress_size, 1)
                if zi.file_size > lim.max_member or rep._total + zi.file_size > lim.max_total:
                    if ratio > lim.bomb_ratio:
                        add("high", "zip-bomb", tr("Bombe de décompression probable"),
                            tr("Taux de compression anormal ({r}:1) : conçu pour saturer la mémoire ou le disque.",
                               r=int(ratio)), zi.filename)
                    else:
                        rep.notes.append(tr("Fichier trop volumineux ignoré : {f}", f=inner))
                    continue
                with zf.open(zi) as fh:
                    blob = fh.read(lim.max_member + 1)
                rep._total += len(blob)
                _analyze_blob(rep, inner, blob, depth + 1, lim)
        elif kind == "gzip":
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as g:
                blob = g.read(lim.max_member + 1)
            if len(blob) > lim.max_member:
                add("high", "zip-bomb", tr("Bombe de décompression probable"),
                    tr("Le contenu décompressé dépasse la limite d'analyse."), name)
                return
            rep._total += len(blob)
            inner = name[:-3] if name.lower().endswith(".gz") else name + ".out"
            _analyze_blob(rep, inner if not name.lower().endswith(".tgz") else name[:-4] + ".tar", blob, depth + 1, lim)
        else:
            tf = tarfile.open(fileobj=io.BytesIO(data))
            for ti in tf.getmembers():
                if not ti.isfile():
                    continue
                if len(rep.entries) >= lim.max_entries or rep._total + ti.size > lim.max_total:
                    rep.notes.append(tr("Limite de {n} fichiers atteinte : analyse partielle.", n=lim.max_entries))
                    return
                if ".." in PurePosixPath(ti.name).parts or ti.name.startswith("/"):
                    add("medium", "zip-slip", tr("Chemin d'extraction dangereux"),
                        tr("Un fichier tente de s'extraire hors du dossier choisi (« ../ »)."), ti.name)
                fh = tf.extractfile(ti)
                if fh is None or ti.size > lim.max_member:
                    continue
                blob = fh.read()
                rep._total += len(blob)
                _analyze_blob(rep, f"{name}/{ti.name}", blob, depth + 1, lim)
    except (zipfile.BadZipFile, tarfile.TarError, OSError, EOFError, RuntimeError) as exc:
        add("low", "archive-error", tr("Archive illisible ou corrompue"), str(exc))


def _text_of(data: bytes, kind: str, lim: Limits) -> str:
    """Texte à analyser : le fichier lui-même s'il est textuel, sinon ses chaînes ASCII et UTF-16 (binaires .NET)."""
    if kind == "text":
        return data[:lim.strings_scan].decode("utf-8", "replace")
    chunk = data[:lim.strings_scan]
    ascii_ = re.findall(rb"[\x20-\x7e]{6,}", chunk)
    utf16 = re.findall(rb"(?:[\x20-\x7e]\x00){6,}", chunk)
    return "\n".join([s.decode("ascii") for s in ascii_[:400000]] + [s.decode("utf-16-le") for s in utf16[:200000]])


def _script_checks(name: str, text: str, add) -> None:
    low = name.lower()
    for sev, rid, rx, title, expl in SCRIPT_RX:
        m = rx.search(text)
        if m:
            add(sev, rid, tr(title), tr(expl), m.group(0))
    m = HIDDEN_CODE.search(text)
    if m and m.group(0).strip():
        add("high", "hidden-code", tr("Code caché hors de l'écran"),
            tr("Une ligne contient des centaines d'espaces suivies de code : invisible dans un éditeur ou sur GitHub "
               "sans défilement horizontal. Technique typique des dépôts piégés."), m.group(0).strip()[:120])
    base = PurePosixPath(low.replace("\\", "/")).name
    if PurePosixPath(base).suffix in PROJECT_EXT:
        m = re.search(r"<(PreBuildEvent|PostBuildEvent|PreLinkEvent)>([\s\S]{1,600}?)</\1>|<Exec\s+Command=\"([^\"]{1,600})\"",
                      text, _I)
        if m:
            cmd = (m.group(2) or m.group(3) or "").strip()
            sev = "high" if re.search(r"powershell|cmd(?:\.exe)?\s*/c|curl|wget|https?://|certutil|mshta|-enc", cmd, _I) else "medium"
            add(sev, "vs-build-event", tr("Commande exécutée à la compilation (Visual Studio)"),
                tr("Le simple fait de compiler ce projet lance une commande. Des campagnes de faux dépôts GitHub "
                   "(outils de triche, « exploits ») cachent ainsi un téléchargement de malware."), cmd)
    if base == "package.json":
        m = re.search(r"\"(preinstall|install|postinstall|prepare)\"\s*:\s*\"([^\"]{1,400})\"", text)
        if m:
            sev = "high" if re.search(r"curl|wget|https?://|node\s+-e|base64|powershell", m.group(2), _I) else "medium"
            add(sev, "npm-install-script", tr("Script exécuté à l'installation (npm)"),
                tr("« npm install » lance automatiquement ce script : vérifiez ce qu'il fait avant d'installer."),
                f"{m.group(1)}: {m.group(2)}")
    if base == "setup.py" and re.search(r"\b(urllib|requests|socket|subprocess|os\.system|exec\s*\()", text):
        add("medium", "setup-py-network", tr("setup.py qui exécute du code ou accède au réseau"),
            tr("« pip install » exécute setup.py : un paquet piégé y place souvent son code malveillant."))


def _stealer_checks(rep: DeepReport, text: str, add, downgrade: bool) -> None:
    if not text:
        return
    cats = {}
    for cat, rxs in STEALER_RX.items():
        for rx in rxs:
            m = rx.search(text)
            if m:
                cats[cat] = m.group(0)
                break
    tokens = DISCORD_TOKEN.findall(text)
    if tokens:
        cats.setdefault("discord", tokens[0][:12] + "…")
    exfil = []
    for rx, label in EXFIL_RX:
        m = rx.search(text)
        if m:
            exfil.append((label, m.group(0)))
            if label in ("webhook Discord", "bot Telegram"):
                rep.ioc(label, m.group(0))
    collect = [c for c in cats if c != "dpapi"]
    if not cats and not exfil:
        return
    strong_exfil = [e for e in exfil if e[0] in ("webhook Discord", "bot Telegram", "site de dépôt de fichiers")]
    if len(collect) >= 2 or (collect and ("dpapi" in cats or strong_exfil)):
        sev = "critical" if strong_exfil and len(collect) >= 2 else "high"
        if downgrade:
            sev = "medium"
        ev = ", ".join(f"{c}: {v}" for c, v in cats.items()) + ("; " + ", ".join(f"{l}: {v}" for l, v in exfil) if exfil else "")
        add(sev, "stealer", tr("Voleur d'informations (stealer) probable"),
            tr("Le fichier cible plusieurs magasins de données personnelles ({cats}){exfil}. Cette combinaison est "
               "la signature des stealers (vol de cookies, mots de passe, jetons Discord, portefeuilles).",
               cats=", ".join(tr(c) for c in cats),
               exfil=tr(" et contient un canal d'exfiltration ({e})", e=", ".join(tr(l) for l, _ in exfil)) if exfil else "")
            + (" " + tr("Signature valide : il peut s'agir d'un logiciel légitime (navigateur, gestionnaire de mots de passe).")
               if downgrade else ""), ev)
    else:
        for label, value in exfil:
            sev = "medium" if label in ("webhook Discord", "bot Telegram") else "low"
            add(sev, "exfil", tr("Canal d'envoi de données : {l}", l=tr(label)),
                tr("Un programme ordinaire n'a pas de raison d'envoyer des données à un webhook Discord ou à un bot "
                   "Telegram ; c'est le canal d'exfiltration préféré des stealers."), value)
        for cat, value in cats.items():
            add("low", "stealer-hint", tr("Accès possible à des données sensibles ({c})", c=tr(cat)),
                tr("Indice isolé, souvent présent dans des logiciels légitimes ; il devient suspect combiné à d'autres."),
                value)


def _pe_checks(rep, data: bytes, add, signed: str | None, lim: Limits) -> None:
    pe = parse_pe(data)
    if pe is None:
        add("low", "pe-broken", tr("Exécutable mal formé"), tr("Les en-têtes sont incohérents : fichier corrompu ou "
                                                               "volontairement modifié pour gêner l'analyse."))
        return
    if signed == "valid":
        add("info", "signed", tr("Signature numérique valide"), tr("L'éditeur est identifié et le fichier n'a pas été "
                                                                   "modifié depuis sa signature."))
    elif signed == "invalid":
        add("high", "bad-signature", tr("Signature numérique invalide"),
            tr("Le fichier est signé mais a été modifié après signature, ou le certificat n'est pas reconnu : "
               "typique d'un programme légitime « patché » (cracks, stealers déguisés)."))
    elif pe.has_signature and signed is None:
        add("info", "signature-present", tr("Signature présente (non vérifiée dans l'archive)"),
            tr("Extrayez le fichier et analysez-le directement pour vérifier sa signature."))
    elif signed == "unsigned" or not pe.has_signature:
        add("info", "unsigned", tr("Pas de signature numérique intégrée"),
            tr("Fréquent pour les petits programmes et les outils open source, mais aucun éditeur ne s'en porte garant. "
               "(Les fichiers de Windows sont signés par catalogue et apparaissent aussi ainsi.)"))
    # Éditeur identifié (signature valide) : les « capacités » (injection, clavier, compression…) sont aussi
    # utilisées par des logiciels légitimes (navigateurs, antivirus, jeux) → un cran de gravité en moins.
    def cap(sev: str) -> str:
        return SEVERITIES[max(1, SEVERITIES.index(sev) - 1)] if signed == "valid" else sev

    names = {s.name for s in pe.sections}
    if {"UPX0", "UPX1"} & names:
        add(cap("medium"), "upx", tr("Exécutable compressé (UPX)"),
            tr("Le code réel est compressé et invisible à l'analyse statique ; très utilisé par les malwares."))
    packed = [s for s in pe.sections if s.entropy > 7.2 and s.raw_size > 4096]
    if packed and not {"UPX0", "UPX1"} & names:
        code = any(s.name.lower() in (".text", "code", ".code", "") for s in packed)
        add(cap("medium") if code else "low", "high-entropy", tr("Section chiffrée ou compressée"),
            tr("Entropie très élevée ({e}) : contenu chiffré ou compressé, souvent pour cacher la charge utile.",
               e=max(s.entropy for s in packed)), ", ".join(s.name for s in packed))
    if pe.dotnet:
        add("info", "dotnet", tr("Programme .NET"), tr("Beaucoup de stealers sont écrits en .NET ; ses chaînes sont "
                                                       "analysées ci-dessous."))
    if b"PYZ-00.pyz" in data or b"_MEIPASS" in data or b"pyi-runtime-tmpdir" in data:
        add("info", "pyinstaller", tr("Programme Python empaqueté (PyInstaller)"),
            tr("Le code Python est embarqué : les stealers Python (Discord, navigateurs) sont souvent distribués ainsi. "
               "Les chaînes visibles sont analysées, mais le code compilé ne l'est pas."))
    inj = pe.imported("VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtCreateThreadEx", "QueueUserAPC")
    if len(inj) >= 3 or {"WriteProcessMemory", "CreateRemoteThread"} <= inj:
        add(cap("high"), "injection", tr("Injection de code dans d'autres processus"),
            tr("Fonctions permettant d'écrire et d'exécuter du code dans un autre programme (camouflage, vol de "
               "données en mémoire)."), ", ".join(sorted(inj)))
    keys = pe.imported("SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState", "GetKeyboardState")
    if keys and pe.imported("GetForegroundWindow", "GetWindowTextA", "GetWindowTextW"):
        add(cap("medium"), "keylogger", tr("Capacités d'enregistreur de frappe"),
            tr("Lecture du clavier combinée à la fenêtre active : comportement de keylogger (aussi utilisé par des "
               "outils légitimes : raccourcis globaux, jeux)."), ", ".join(sorted(keys)))
    if pe.imported("URLDownloadToFileA", "URLDownloadToFileW"):
        add(cap("medium"), "downloader", tr("Télécharge des fichiers"),
            tr("URLDownloadToFile : récupère un fichier sur Internet (souvent une seconde charge malveillante)."))
    if pe.imported("IsDebuggerPresent", "CheckRemoteDebuggerPresent") and re.search(rb"VBox|vmtoolsd|VMware|SbieDll", data[:lim.strings_scan]):
        add(cap("medium"), "anti-analysis", tr("Détection de machine virtuelle / débogueur"),
            tr("Le programme vérifie s'il est observé (VirtualBox, VMware, Sandboxie, débogueur) pour cacher son "
               "comportement réel."))
    if pe.overlay > 1024 * 1024 and not pe.has_signature:
        add("low", "overlay", tr("Données ajoutées en fin de fichier"),
            tr("{size} octets après la fin du programme : installeurs, mais aussi charges utiles cachées.", size=pe.overlay))


def _pdf_checks(data: bytes, add) -> None:
    js = re.search(rb"/(JavaScript|JS)\b", data)
    if js and re.search(rb"/OpenAction|/AA\b", data):
        add("high", "pdf-js-auto", tr("PDF qui exécute du JavaScript à l'ouverture"),
            tr("Le JavaScript lancé automatiquement est le principal vecteur d'exploitation des lecteurs PDF."))
    elif js:
        add("medium", "pdf-js", tr("PDF contenant du JavaScript"), tr("Rare dans un document ordinaire."))
    if re.search(rb"/Launch\b", data):
        add("high", "pdf-launch", tr("PDF qui lance un programme"), tr("L'action /Launch peut exécuter une commande."))
    if re.search(rb"/EmbeddedFile\b", data):
        add("medium", "pdf-embedded", tr("PDF avec fichier joint"), tr("Un fichier (parfois un exécutable) est caché dans le PDF."))


def _ole_checks(data: bytes, add) -> None:
    if b"VBA" in data and (b"Attribut" in data or b"_VBA_PROJECT" in data.replace(b"\x00", b"")):
        auto = re.search(rb"(?i)AutoOpen|Document_Open|Workbook_Open|Auto_Open", data)
        add("high" if auto else "medium", "ole-macro", tr("Document Office avec macros"),
            tr("Macros VBA{auto} : elles s'exécutent si vous activez le contenu.",
               auto=tr(" lancées automatiquement à l'ouverture") if auto else ""))


def _lnk_checks(data: bytes, add) -> None:
    text = data.decode("utf-16-le", "ignore") + data.decode("latin-1", "ignore")
    m = re.search(r"(?i)(powershell|cmd\.exe|mshta|wscript|cscript|rundll32|regsvr32)[^\x00]{0,200}", text)
    if m:
        add("high", "lnk-cmd", tr("Raccourci qui lance une commande"),
            tr("Ce raccourci ne pointe pas vers un document mais exécute un interpréteur de commandes : technique "
               "très utilisée dans les archives piégées."), m.group(0)[:200])


def _extract_iocs(rep: DeepReport, text: str) -> None:
    if not text:
        return
    for url in URL_RX.findall(text)[:2000]:
        url = url.rstrip(".,;")
        host = re.sub(r"^https?://", "", url, flags=_I).split("/")[0].split(":")[0].lower()
        if host in ("schemas.microsoft.com", "www.w3.org", "ns.adobe.com", "schemas.openxmlformats.org", "purl.org") \
                or host.endswith((".microsoft.com", ".w3.org", ".digicert.com", ".verisign.com", ".globalsign.com")):
            continue
        rep.ioc("URL", url[:200])
        rep.ioc(tr("Domaine"), host)
    for ip in IPV4_RX.findall(text)[:2000]:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if a.is_global and not ip.startswith(("0.", "1.0.", "2.0.")) and ip.count(".") == 3:
            rep.ioc(tr("Adresse IP"), ip)


def _extract_touches(rep: DeepReport, text: str, add) -> None:
    """« Ce que le fichier touche » (statique) : clés de registre, chemins de fichiers et variables
    d'environnement RÉFÉRENCÉS dans le fichier. Référencé ≠ écrit : ce sont des cibles probables de
    lecture ou d'écriture ; les écritures RÉELLES sont observées par le bac à sable. Signale en plus
    une persistance si une clé de démarrage automatique (Run, Winlogon…) est référencée."""
    if not text:
        return
    reg_keys = set()
    for m in REGISTRY_RX.findall(text)[:5000]:
        key = re.sub(r"[\\ .,;]+$", "", m).replace("/", "\\")
        if len(key) >= 8:
            reg_keys.add(key[:180])
    for key in sorted(reg_keys):
        rep.ioc(tr("Clé de registre"), key)
    if any(RUN_KEY_RX.search(k) for k in reg_keys):
        add("medium", "run-key", tr("Inscription au démarrage (registre)"),
            tr("Le fichier référence une clé de démarrage automatique (Run, Winlogon, Image File Execution "
               "Options) : technique de persistance pour se relancer à chaque ouverture de session."))
    for p in ENVPATH_RX.findall(text)[:5000]:
        rep.ioc(tr("Variable d'environnement"), p[:180])
    for p in WINPATH_RX.findall(text)[:5000]:
        p = re.sub(r"[ .,;]+$", "", p)
        if len(p) >= 6:
            rep.ioc(tr("Chemin de fichier"), p[:180])
