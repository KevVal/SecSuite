"""Événements observés pendant une exécution isolée, et règles qui en tirent un verdict.

Un événement = {"t": secondes depuis le lancement, "type": …, champs}. Types :
  process  {pid, ppid, name, cmd}        processus apparu
  network  {pid, name, remote, port}     connexion sortante établie
  file     {path, op: created|modified}  fichier créé / modifié dans les dossiers surveillés
  autorun  {where, name, value}          entrée de démarrage automatique ajoutée (Run, RunOnce, dossier Démarrage)
  task     {name}                        tâche planifiée créée
  service  {name, path}                  service créé
  info     {text}                        message du moteur (fin, limite atteinte, réseau bloqué…)

Les journaux venant de la Windows Sandbox sont des DONNÉES NON FIABLES (le programme testé peut écrire dans le
dossier de rapport ou arrêter le script) : lecture bornée, champs convertis en texte, aucune exécution.
"""

from __future__ import annotations

import json
import re
import time
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path

from ..i18n import tr
from ..network.capture.watch import EXFIL_HOSTS

SEVERITY = ("info", "medium", "high", "critical")
MAX_EVENTS = 20_000
MAX_LOG_BYTES = 16 * 1024 * 1024
TYPES = {"process", "network", "file", "autorun", "task", "service", "info"}

LOLBINS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe",
           "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "schtasks.exe", "reg.exe", "wmic.exe", "vssadmin.exe",
           "bcdedit.exe", "wevtutil.exe"}
OBFUSCATION = re.compile(r"-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{20,}|frombase64string|\biex\b|invoke-expression|"
                         r"downloadstring|downloadfile|invoke-webrequest|\biwr\b|-w(indowstyle)?\s+hidden|bypass", re.I)
DESTRUCTIVE = re.compile(r"vssadmin(\.exe)?\s+delete\s+shadows|wmic(\.exe)?\s+shadowcopy\s+delete|"
                         r"bcdedit(\.exe)?\s+/set\s+.*recoveryenabled\s+no|wevtutil(\.exe)?\s+cl\b", re.I)
# Tentative de persistance lisible dans la ligne de commande : signalée même si le conteneur l'a bloquée
PERSIST_CMD = re.compile(r"\\currentversion\\(run|runonce)\b|schtasks(\.exe)?\s+/create|\bsc(\.exe)?\s+create\b|"
                         r"new-service|register-scheduledtask|\\start menu\\programs\\startup", re.I)
DROPPED = {".exe", ".dll", ".scr", ".sys", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta", ".lnk"}
RANSOM_NOTE = re.compile(r"(read_?me|decrypt|recover|restore|how_?to|ransom|your_?files)[^\\]*\.(txt|html?|hta)$", re.I)
MASS_FILES = 40   # au-delà, dans une même exécution : chiffrement / destruction massive probable


@dataclass
class Finding:
    severity: str
    title: str
    detail: str = ""


@dataclass
class Report:
    engine: str
    target: str
    started: float
    events: list[dict] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    truncated: bool = False

    @property
    def level(self) -> str:
        return max((f.severity for f in self.findings), key=SEVERITY.index, default="info")

    def verdict(self) -> tuple[str, str]:
        """(état ok|warn|danger, phrase) — « rien de notable » n'est jamais « sain »."""
        lv = self.level
        if lv in ("high", "critical"):
            return "danger", tr("Comportement malveillant probable : ne lancez pas ce fichier sur votre PC.")
        if lv == "medium":
            return "warn", tr("Comportement suspect : à n'exécuter que si vous connaissez sa provenance.")
        return "ok", tr("Rien de notable pendant l'observation. Ce n'est pas une garantie : un logiciel malveillant "
                        "peut attendre, ou détecter qu'il est observé.")

    def touched(self) -> dict[str, list[str]]:
        """« Ce que le fichier a RÉELLEMENT fait » (observé à l'exécution dans le bac à sable), regroupé :
        fichiers écrits, entrées de registre / démarrage automatique, connexions réseau, processus lancés,
        tâches et services. Complément dynamique de l'analyse statique « ce qu'il touche » (scanner/deep.py)."""
        out: dict[str, list[str]] = {"files": [], "registry": [], "network": [], "processes": [],
                                     "tasks": [], "services": []}
        seen: dict[str, set] = {k: set() for k in out}

        def push(bucket: str, value: str) -> None:
            value = value.strip()
            if value and value not in seen[bucket]:
                seen[bucket].add(value)
                out[bucket].append(value)

        for e in self.events:
            k = e.get("type")
            if k == "file":
                push("files", f"{e.get('op', '')}: {e.get('path', '')}".strip(": "))
            elif k == "autorun":
                push("registry", f"{e.get('where', '')} → {e.get('name', '')}".strip(" →"))
            elif k == "network":
                push("network", f"{e.get('remote', '?')}:{e.get('port', '?')}")
            elif k == "process":
                push("processes", (e.get("name") or e.get("cmd", ""))[:200])
            elif k == "task":
                push("tasks", e.get("name", ""))
            elif k == "service":
                push("services", e.get("name", ""))
        return out

    def to_json(self) -> str:
        d = asdict(self)
        d["level"] = self.level
        d["touched"] = self.touched()
        return json.dumps(d, ensure_ascii=False, indent=1)


def _s(v, limit: int = 2000) -> str:
    return str(v if v is not None else "")[:limit]


def clean_event(raw) -> dict | None:
    """Événement non fiable → dictionnaire de champs texte bornés, ou None s'il est inutilisable."""
    if not isinstance(raw, dict) or raw.get("type") not in TYPES:
        return None
    try:
        t = max(0.0, min(float(raw.get("t", 0) or 0), 86_400.0))
    except (TypeError, ValueError):
        t = 0.0
    ev = {"t": round(t, 1), "type": raw["type"]}
    for k in ("pid", "ppid", "port", "size"):
        if k in raw:
            try:
                ev[k] = int(raw[k])
            except (TypeError, ValueError):
                pass
    for k in ("name", "cmd", "remote", "path", "op", "where", "value", "text"):
        if k in raw:
            ev[k] = _s(raw[k])
    return ev


def load_events(path: Path) -> tuple[list[dict], bool]:
    """Journal JSON lines (une ligne = un événement), lecture bornée. (événements, tronqué ?)"""
    events, truncated = [], False
    try:
        size = path.stat().st_size
    except OSError:
        return [], False
    with open(path, "rb") as f:
        data = f.read(MAX_LOG_BYTES)
    truncated = size > MAX_LOG_BYTES
    for line in data.decode("utf-8-sig", "replace").splitlines():   # Add-Content -Encoding UTF8 (PS 5.1) met un BOM
        if len(events) >= MAX_EVENTS:
            truncated = True
            break
        try:
            ev = clean_event(json.loads(line))
        except ValueError:
            continue
        if ev:
            events.append(ev)
    return events, truncated


def analyze(events: list[dict], target: str = "") -> list[Finding]:
    found: list[Finding] = []
    seen: set[tuple] = set()

    def add(sev: str, title: str, detail: str = "", key=None):
        k = key or (title, detail)
        if k not in seen:
            seen.add(k)
            found.append(Finding(sev, title, detail))

    target_name = Path(target).name.lower() if target else ""
    # L'interpréteur qui exécute l'échantillon lui-même (cmd.exe pour un .bat, powershell.exe pour un .ps1…) est attendu
    sample_names = {n for n in (target_name, _safe(target_name)) if n}
    files = [e for e in events if e["type"] == "file"]
    for e in events:
        kind = e["type"]
        if kind == "autorun":
            add("high", tr("Persistance : démarrage automatique ajouté"), f"{e.get('where', '')} → {e.get('name', '')} = {e.get('value', '')}")
        elif kind == "task":
            add("high", tr("Persistance : tâche planifiée créée"), e.get("name", ""))
        elif kind == "service":
            add("high", tr("Persistance : service Windows créé"), f"{e.get('name', '')} ({e.get('path', '')})")
        elif kind == "process":
            name, cmd = e.get("name", "").lower(), e.get("cmd", "")
            runs_sample = any(n in cmd.lower() for n in sample_names)
            if DESTRUCTIVE.search(cmd):
                add("critical", tr("Suppression des sauvegardes / journaux Windows (typique des rançongiciels)"), cmd[:300])
            elif PERSIST_CMD.search(cmd):
                add("high", tr("Tentative de démarrage automatique (persistance)"), cmd[:300])
            elif name in LOLBINS and OBFUSCATION.search(cmd):
                add("high", tr("Commande système masquée ou téléchargement de code"), cmd[:300])
            elif name in LOLBINS and name != target_name and not runs_sample:
                add("medium", tr("Lance un outil système ({name})", name=name), cmd[:300], key=("lolbin", name))
        elif kind == "network":
            host = e.get("remote", "")
            label = next((lbl for rx, lbl in EXFIL_HOSTS if re.search(rx, host, re.I)), None)
            if label:
                add("high", tr("Contact avec {host} ({what}) : destination habituelle des données volées",
                               host=host, what=tr(label)), key=("exfil", host))
            else:
                add("info", tr("Connexion sortante : {host}:{port}", host=host, port=e.get("port", "?")),
                    key=("net", host, e.get("port")))
        elif kind == "file":
            path = e.get("path", "")
            if RANSOM_NOTE.search(path):
                add("critical", tr("Note de rançon probable créée"), path)
            elif Path(path).suffix.lower() in DROPPED:
                add("medium", tr("Dépose un fichier exécutable ou un script"), path, key=("drop", path.lower()))
    if len(files) >= MASS_FILES:
        exts = Counter(Path(e.get("path", "")).suffix.lower() for e in files)
        ext, n = exts.most_common(1)[0]
        add("critical" if n >= MASS_FILES * 0.8 and ext not in ("", ".tmp", ".log") else "high",
            tr("Modification massive de fichiers ({n} en une exécution)", n=len(files)),
            tr("extension la plus fréquente : {ext} ({k})", ext=ext or "—", k=n))
    found.sort(key=lambda f: -SEVERITY.index(f.severity))
    return found


def _safe(name: str) -> str:
    from .guest import safe_name
    return safe_name(name).lower() if name else ""


def build_report(engine: str, target: str, events: list[dict], started: float | None = None,
                 truncated: bool = False) -> Report:
    r = Report(engine, str(target), started or time.time(), list(events), truncated=truncated)
    r.findings = analyze(r.events, str(target))
    if truncated:
        r.findings.append(Finding("medium", tr("Journal tronqué : volume d'événements anormal")))
    return r


def save_report(report: Report, folder: Path) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{time.strftime('%Y%m%d-%H%M%S', time.localtime(report.started))}-{report.engine}.json"
    path.write_text(report.to_json(), encoding="utf-8")
    return path


def describe(ev: dict) -> str:
    """Ligne de journal lisible (noms techniques non traduits)."""
    t = f"[{ev.get('t', 0):>6.1f} s] "
    k = ev["type"]
    if k == "process":
        return t + tr("Processus : {name} (PID {pid}) {cmd}", name=ev.get("name", "?"), pid=ev.get("pid", "?"),
                      cmd=ev.get("cmd", "")[:200])
    if k == "network":
        return t + tr("Connexion : {name} → {host}:{port}", name=ev.get("name", "?"), host=ev.get("remote", "?"),
                      port=ev.get("port", "?"))
    if k == "file":
        ops = {"created": tr("créé"), "modified": tr("modifié"), "renamed": tr("renommé")}
        return t + tr("Fichier {op} : {path}", op=ops.get(ev.get("op", ""), ev.get("op", "")), path=ev.get("path", ""))
    if k == "autorun":
        return t + tr("Démarrage automatique : {where} → {name}", where=ev.get("where", ""), name=ev.get("name", ""))
    if k == "task":
        return t + tr("Tâche planifiée : {name}", name=ev.get("name", ""))
    if k == "service":
        return t + tr("Service : {name}", name=ev.get("name", ""))
    return t + ev.get("text", "")
