"""Windows Sandbox avec observation : un script de surveillance tourne DANS la machine virtuelle et écrit ce
qu'il voit (processus, connexions, fichiers, démarrage auto, tâches, services) dans un dossier de rapport.

Dossiers partagés avec la VM (et rien d'autre) :
  - entrée  : copie du fichier + script, en LECTURE SEULE (le programme testé ne peut pas modifier le script) ;
  - rapport : seul dossier en écriture. Son contenu est une donnée NON FIABLE (le programme testé peut y écrire,
    ou arrêter le script) : relu par `report.load_events` avec bornes, jamais exécuté.
Réseau coupé par défaut. Presse-papiers, imprimante, micro et caméra désactivés.
"""

from __future__ import annotations

import os
import re
import shutil
import time
from dataclasses import dataclass
from pathlib import Path
from xml.sax.saxutils import escape

from ..config import data_dir
from ..i18n import tr
from ..system.sandbox import SANDBOX_EXE, available
from .report import load_events

GUEST_HOME = r"C:\Users\WDAGUtilityAccount\Desktop"
GUEST_IN = GUEST_HOME + r"\Analyse"
GUEST_OUT = GUEST_HOME + r"\Rapport"
MIN_SECONDS, MAX_SECONDS = 30, 900

# Script exécuté dans la VM. N'écrit QUE dans le dossier de rapport ; aucune connexion réseau de son fait.
MONITOR_PS1 = r"""param([string]$Target, [int]$Seconds = 120)
$ErrorActionPreference = 'SilentlyContinue'
$in = 'C:\Users\WDAGUtilityAccount\Desktop\Analyse'
$out = 'C:\Users\WDAGUtilityAccount\Desktop\Rapport'
$log = Join-Path $out 'events.jsonl'
$t0 = Get-Date
function Emit($h) {
  $h['t'] = [math]::Round(((Get-Date) - $t0).TotalSeconds, 1)
  Add-Content -LiteralPath $log -Value ($h | ConvertTo-Json -Compress -Depth 3) -Encoding UTF8
}
function Snap-Procs { $h = @{}; foreach ($p in Get-CimInstance Win32_Process) { $h[[int]$p.ProcessId] = $p }; $h }
function Snap-Run {
  $r = @{}
  foreach ($k in 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
                 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce') {
    $i = Get-ItemProperty -LiteralPath $k
    if ($i) { foreach ($p in $i.PSObject.Properties) { if ($p.Name -notlike 'PS*') { $r["$k|$($p.Name)"] = [string]$p.Value } } }
  }
  foreach ($d in "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup", "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp") {
    Get-ChildItem -LiteralPath $d -File | ForEach-Object { $r["$d|$($_.Name)"] = $_.FullName }
  }
  $r
}
function Snap-Tasks { $h = @{}; Get-ScheduledTask | ForEach-Object { $h["$($_.TaskPath)$($_.TaskName)"] = 1 }; $h }
function Snap-Svc { $h = @{}; Get-CimInstance Win32_Service | ForEach-Object { $h[$_.Name] = [string]$_.PathName }; $h }
function Snap-Net {
  $h = @{}
  foreach ($c in Get-NetTCPConnection -State Established) {
    if ($c.RemoteAddress -notmatch '^(127\.|::1$|0\.0\.0\.0)') { $h["$($c.OwningProcess)|$($c.RemoteAddress)|$($c.RemotePort)"] = $c }
  }
  $h
}
$noise = '\\Desktop\\Rapport\\|^C:\\Windows\\(Prefetch|Logs|ServiceProfiles|SoftwareDistribution|System32\\(winevt|LogFiles|config|wdi|sru|Tasks))\\|^C:\\ProgramData\\Microsoft\\(Windows\\WER|Diagnosis|Search|Windows Defender)\\|\\AppData\\Local\\(Microsoft\\Windows\\(Explorer|WebCache|INetCache|Caches|Notifications)|Packages|ConnectedDevicesPlatform)\\|\$Recycle\.Bin'
$q = [Collections.Concurrent.ConcurrentQueue[object]]::new()
$fsw = New-Object IO.FileSystemWatcher 'C:\'
$fsw.IncludeSubdirectories = $true
$fsw.InternalBufferSize = 65536
$fsw.NotifyFilter = [IO.NotifyFilters]'FileName, LastWrite'
foreach ($e in 'Created', 'Changed', 'Renamed') {
  Register-ObjectEvent $fsw $e -MessageData $q -Action { $Event.MessageData.Enqueue(@($EventArgs.ChangeType.ToString(), $EventArgs.FullPath)) } | Out-Null
}
$fsw.EnableRaisingEvents = $true
$p0 = Snap-Procs; $r0 = Snap-Run; $k0 = Snap-Tasks; $s0 = Snap-Svc; $n0 = Snap-Net
$seenFiles = @{}; $fileCount = 0
Emit @{ type = 'info'; text = "start $Target ($Seconds s)" }
Start-Process -FilePath (Join-Path $in $Target) -WorkingDirectory "$env:USERPROFILE\Desktop"
while (((Get-Date) - $t0).TotalSeconds -lt $Seconds) {
  Start-Sleep -Seconds 2
  $p1 = Snap-Procs
  foreach ($id in $p1.Keys) { if (-not $p0.ContainsKey($id)) { $p = $p1[$id]; Emit @{ type = 'process'; pid = $id; ppid = [int]$p.ParentProcessId; name = [string]$p.Name; cmd = [string]$p.CommandLine } } }
  $dns = @{}; foreach ($d in Get-DnsClientCache) { if ($d.Data) { $dns[[string]$d.Data] = [string]$d.Entry } }
  $n1 = Snap-Net
  foreach ($k in $n1.Keys) { if (-not $n0.ContainsKey($k)) { $c = $n1[$k]; $host_ = $dns[[string]$c.RemoteAddress]; if (-not $host_) { $host_ = [string]$c.RemoteAddress }
    Emit @{ type = 'network'; pid = [int]$c.OwningProcess; name = [string]$p1[[int]$c.OwningProcess].Name; remote = $host_; port = [int]$c.RemotePort } } }
  $r1 = Snap-Run
  foreach ($k in $r1.Keys) { if (-not $r0.ContainsKey($k)) { $w, $n = $k -split '\|', 2; Emit @{ type = 'autorun'; where = $w; name = $n; value = $r1[$k] } } }
  $k1 = Snap-Tasks
  foreach ($k in $k1.Keys) { if (-not $k0.ContainsKey($k)) { Emit @{ type = 'task'; name = $k } } }
  $s1 = Snap-Svc
  foreach ($k in $s1.Keys) { if (-not $s0.ContainsKey($k)) { Emit @{ type = 'service'; name = $k; path = $s1[$k] } } }
  $item = $null
  while ($q.TryDequeue([ref]$item)) {
    $op = @{ Created = 'created'; Changed = 'modified'; Renamed = 'renamed' }[$item[0]]
    $path = [string]$item[1]
    if ($path -match $noise -or $seenFiles.ContainsKey("$op|$path") -or $fileCount -ge 5000) { continue }
    $seenFiles["$op|$path"] = 1; $fileCount++
    Emit @{ type = 'file'; op = $op; path = $path }
  }
  $p0 = $p1; $r0 = $r1; $k0 = $k1; $s0 = $s1; $n0 = $n1
}
Emit @{ type = 'info'; text = 'end' }
Set-Content -LiteralPath (Join-Path $out 'done.json') -Value '{"done": true}' -Encoding ASCII
"""


def safe_name(name: str) -> str:
    """Nom de l'échantillon dans la VM : extension conservée (association Windows), le reste en [A-Za-z0-9._-]."""
    base = Path(name).name
    stem, dot, ext = base.rpartition(".")
    if not dot:
        stem, ext = base, ""
    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", stem).strip("._") or "echantillon"
    ext = re.sub(r"[^A-Za-z0-9]", "", ext)[:12]
    return stem[:60] + (f".{ext}" if ext else "")


def wsb_config(in_dir: str, out_dir: str, sample: str, seconds: int, networking: bool) -> str:
    cmd = (f'powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Minimized -File "{GUEST_IN}\\monitor.ps1" '
           f'-Target "{sample}" -Seconds {int(seconds)}')
    return f"""<Configuration>
  <Networking>{"Default" if networking else "Disable"}</Networking>
  <ClipboardRedirection>Disable</ClipboardRedirection>
  <PrinterRedirection>Disable</PrinterRedirection>
  <AudioInput>Disable</AudioInput>
  <VideoInput>Disable</VideoInput>
  <ProtectedClient>Enable</ProtectedClient>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>{escape(in_dir)}</HostFolder>
      <SandboxFolder>{escape(GUEST_IN)}</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>{escape(out_dir)}</HostFolder>
      <SandboxFolder>{escape(GUEST_OUT)}</SandboxFolder>
      <ReadOnly>false</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>{escape(cmd)}</Command>
  </LogonCommand>
</Configuration>
"""


@dataclass
class WsbSession:
    folder: Path
    wsb: Path
    out_dir: Path
    target: Path
    sample: str
    seconds: int
    started: float

    @property
    def finished(self) -> bool:
        return (self.out_dir / "done.json").is_file()

    def collect(self) -> tuple[list[dict], bool]:
        return load_events(self.out_dir / "events.jsonl")

    def cleanup(self) -> None:
        shutil.rmtree(self.folder, ignore_errors=True)
        self.wsb.unlink(missing_ok=True)


def cleanup_stale(base: Path, older_than: float = 3600, now: float | None = None) -> int:
    """Supprime les dossiers d'anciennes sessions (fenêtre fermée pendant l'observation). Jamais si une Sandbox tourne."""
    if running():
        return 0
    now = time.time() if now is None else now
    n = 0
    for d in base.glob("wsb-*"):
        try:
            if d.is_dir() and now - d.stat().st_mtime > older_than:
                shutil.rmtree(d, ignore_errors=True)
                d.with_suffix(".wsb").unlink(missing_ok=True)
                n += 1
        except OSError:
            continue
    return n


def prepare(file: str | os.PathLike, seconds: int = 120, networking: bool = False, root: Path | None = None) -> WsbSession:
    src = Path(file)
    if not src.is_file():
        raise FileNotFoundError(str(src))
    seconds = max(MIN_SECONDS, min(int(seconds), MAX_SECONDS))
    base = Path(root) if root else data_dir() / "sandbox"
    cleanup_stale(base)
    folder = base / f"wsb-{time.strftime('%Y%m%d-%H%M%S')}"
    in_dir, out_dir = folder / "entree", folder / "rapport"
    in_dir.mkdir(parents=True, exist_ok=True)
    out_dir.mkdir(parents=True, exist_ok=True)
    sample = safe_name(src.name)
    shutil.copy2(src, in_dir / sample)
    (in_dir / "monitor.ps1").write_text(MONITOR_PS1, encoding="utf-8-sig")   # BOM : PowerShell 5.1 lit l'UTF-8
    wsb = folder.with_suffix(".wsb")
    wsb.write_text(wsb_config(str(in_dir), str(out_dir), sample, seconds, networking), encoding="utf-8")
    return WsbSession(folder, wsb, out_dir, src, sample, seconds, time.time())


def running() -> bool:
    """Windows Sandbox n'autorise qu'une instance à la fois."""
    try:
        import psutil
        return any((p.info.get("name") or "").lower().startswith("windowssandbox") for p in psutil.process_iter(["name"]))
    except Exception:
        return False


def launch(session: WsbSession) -> None:
    if not available():
        raise OSError(tr("Windows Sandbox n'est pas activé ({exe}).", exe=SANDBOX_EXE))
    if running():
        raise OSError(tr("Une Windows Sandbox est déjà ouverte : fermez-la d'abord (une seule à la fois)."))
    os.startfile(str(session.wsb))  # type: ignore[attr-defined]
