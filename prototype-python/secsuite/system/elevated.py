"""Tâches ponctuelles exécutées en administrateur, l'interface restant NON administrateur.

L'interface lance son propre programme via l'invite UAC avec « --task <nom> <paramètres> <résultat> » ;
ce processus élevé exécute UNE action, écrit son résultat (JSON) et se termine.

Sécurité :
  - seules les tâches de TASKS existent (aucune commande arbitraire) ;
  - chaque tâche VALIDE ses paramètres (clés attendues, chemins absolus, extensions, PID…) : l'interface
    n'est pas digne de confiance pour le processus élevé ;
  - les paramètres sont passés sur la ligne de commande (base64 JSON), visibles dans l'invite UAC et
    impossibles à remplacer entre-temps (contrairement à un fichier) ;
  - ce qui vient du dossier de données (modifiable sans droits) est relu et revalidé : la carte réseau est
    retrouvée par son GUID, jamais par une clé de registre reçue ou lue dans un fichier ;
  - le fichier résultat doit se trouver dans le dossier de données (tasks/) ; il ne sert qu'à l'affichage.

Résultat : {"ok": bool, "value": <JSON>, "error": str, "type": <nom de classe>, "kind": catégorie}.
Côté interface, une erreur dont la classe figure dans REMOTE_ERRORS est relevée avec SA classe d'origine
(MacNotApplied, ProtectedProcess…) : l'interface la traite comme si l'action avait été locale.
"""

from __future__ import annotations

import base64
import dataclasses
import json
import os
import sys
import uuid
from pathlib import Path
from typing import Callable

from ..config import FROZEN, PROTO_ROOT, data_dir
from ..i18n import tr

FLAG = "--task"
DEFAULT_TIMEOUT_S = 300
TASK_TIMEOUT_S = {"enable-sandbox": 1800, "wireguard-up": 120, "wireguard-down": 120, "mac-apply": 120,
                  "mac-factory": 120, "mac-restore": 120, "mac-restore-all": 600}
STILL_ACTIVE = 259          # GetExitCodeProcess d'un processus qui tourne encore (délai dépassé)
MAX_PARAMS = 30_000         # limite de la ligne de commande Windows : 32 767 caractères


class ElevationCancelled(Exception):
    pass


class TaskFailed(Exception):
    """Échec rapporté par la tâche. `kind` : invalid | denied | missing | timeout | no_result | failed."""

    def __init__(self, message: str = "", kind: str = "failed", type_name: str = ""):
        super().__init__(message)
        self.kind = kind
        self.type_name = type_name


class TaskTimeout(TaskFailed):
    def __init__(self, message: str = ""):
        super().__init__(message, "timeout", "TaskTimeout")


def _encode(params: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(params).encode()).decode()


def _decode(text: str) -> dict:
    value = json.loads(base64.urlsafe_b64decode(text.encode()).decode())
    if not isinstance(value, dict):
        raise ValueError("paramètres invalides")
    return value


def tasks_dir() -> Path:
    d = data_dir() / "tasks"
    d.mkdir(parents=True, exist_ok=True)
    return d


def jsonable(value):
    """Valeur de retour d'une tâche → JSON (tuple → liste, dataclass → dict, Path → texte…)."""
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, dict):
        return {str(k): jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [jsonable(v) for v in value]
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return jsonable(dataclasses.asdict(value))
    return str(value)


def error_kind(exc: BaseException) -> str:
    if isinstance(exc, PermissionError):
        return "denied"
    if isinstance(exc, KeyError):   # paramètre absent (KeyError est aussi un LookupError)
        return "invalid"
    if isinstance(exc, (FileNotFoundError, LookupError)):
        return "missing"
    if isinstance(exc, (ValueError, KeyError, TypeError)):
        return "invalid"
    return "failed"


# ------------------------------------------------------------------------------ validation des paramètres
def _only(p: dict, *allowed: str) -> dict:
    extra = set(p) - set(allowed)
    if extra:
        raise ValueError(tr("Paramètre inattendu : {names}", names=", ".join(sorted(extra))))
    return p


def _exe(value, must_exist: bool = True) -> str:
    """Chemin ABSOLU d'un programme .exe (jamais un nom nu résolu via le PATH, jamais d'option netsh)."""
    text = str(value or "").strip()
    if not text or any(c in text for c in '"\r\n\t=') or "\x00" in text:
        raise ValueError(tr("Chemin de programme invalide : {p}", p=text[:200]))
    path = Path(text)
    if not path.is_absolute() or path.suffix.lower() != ".exe":
        raise ValueError(tr("Un programme .exe en chemin absolu est attendu : {p}", p=text[:200]))
    if must_exist and not path.is_file():
        raise FileNotFoundError(tr("Programme introuvable : {p}", p=text[:200]))
    return str(path)


def _pid(value) -> int:
    pid = int(value)
    if pid <= 4:   # 0 = Idle, 4 = System
        raise ValueError(tr("PID refusé : {pid}", pid=pid))
    return pid


def _system_dirs() -> list[Path]:
    out = []
    for var in ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramData"):
        v = os.environ.get(var)
        if v:
            out.append(Path(v).resolve())
    return out


def _dump_path(value) -> str:
    path = Path(str(value or ""))
    if not path.is_absolute() or path.suffix.lower() != ".dmp":
        raise ValueError(tr("Fichier de vidage : chemin absolu en .dmp attendu."))
    resolved = path.resolve()
    if any(resolved == d or d in resolved.parents for d in _system_dirs()):
        raise ValueError(tr("Fichier de vidage refusé dans un dossier système : {p}", p=str(path)))
    if not resolved.parent.is_dir():
        raise FileNotFoundError(tr("Dossier introuvable : {p}", p=str(resolved.parent)))
    return str(resolved)


# ------------------------------------------------------------------------------ côté processus élevé
def _firewall():
    from ..network.firewall import Firewall
    return Firewall()


KS_KWARGS = ("vpn_program", "endpoint", "tunnel_address", "tor_program", "allow_lan", "vpn_kind")


def _t_killswitch_on(p: dict):
    _only(p, "mode", "kwargs")
    if p.get("mode") not in ("vpn", "tor"):
        raise ValueError(tr("Mode du kill switch inconnu."))
    kw = _only(dict(p.get("kwargs") or {}), *KS_KWARGS)
    for key in ("vpn_program", "tor_program"):
        if kw.get(key):
            kw[key] = _exe(kw[key])
    _firewall().enable_killswitch(p["mode"], **kw)


def _t_killswitch_off(p: dict):
    _only(p)
    return _firewall().disable_killswitch()   # avertissements éventuels (liste) → affichés par l'interface


def _direction(p: dict) -> str:
    d = str(p.get("direction") or "both")
    if d not in ("out", "in", "both"):
        raise ValueError(tr("Sens inconnu : {d}", d=d))
    return d


def _t_block_program(p: dict):
    _only(p, "program", "direction")
    _firewall().block_program(_exe(p["program"]), _direction(p))


def _t_unblock_program(p: dict):
    _only(p, "program", "direction")
    _firewall().unblock_program(_exe(p["program"], must_exist=False), _direction(p))  # programme peut-être supprimé


def _t_set_program_enabled(p: dict):
    _only(p, "program", "direction", "enabled")
    _firewall().set_program_enabled(_exe(p["program"], must_exist=False), _direction(p), bool(p.get("enabled")))


def _t_allow_inbound(p: dict):
    _firewall().allow_inbound_program(_exe(_only(p, "program")["program"]))


def _t_privacy_device(p: dict):
    """Active/désactive une caméra ou un micro. L'InstanceId est REVALIDÉ ici (réénumération) : jamais un
    périphérique arbitraire."""
    from ..privacy import hardware
    _only(p, "kind", "instance_id", "enable")
    kind = str(p.get("kind") or "")
    if kind not in ("webcam", "microphone"):
        raise ValueError(tr("Type de périphérique inconnu."))
    hardware.set_enabled(kind, str(p.get("instance_id") or ""), bool(p.get("enable")))


def _t_dns_sink(p: dict):
    """Bascule le DNS des cartes vers le sinkhole local, ou le restaure. Renvoie les résolveurs amont capturés."""
    from ..network.dnssink import DnsConfigurator
    _only(p, "action")
    cfg = DnsConfigurator()
    if p.get("action") == "on":
        return cfg.enable()
    cfg.disable()
    return None


def _vpn_profile(p: dict):
    from ..network import vpn as V
    _only(p, "path")
    path = Path(str(p["path"])).resolve()
    if path.parent != V.profiles_dir().resolve() or path.suffix.lower() != ".conf":
        raise ValueError("profil WireGuard hors du dossier des profils")
    return V.load_profile(path)


def _t_wireguard_up(p: dict):
    from ..network import vpn as V
    V.VpnController().connect(_vpn_profile(p))


def _t_wireguard_down(p: dict):
    from ..network import vpn as V
    c = V.VpnController()
    c.active = _vpn_profile(p)
    c.disconnect()


def _t_autostart_admin_on(p: dict):
    from . import autostart
    _only(p, "user")
    autostart.enable_admin_task(user=str(p.get("user") or "") or None)  # commande calculée ici, jamais reçue


def _t_autostart_admin_off(p: dict):
    from . import autostart
    _only(p, "user")
    autostart.disable_admin_task()


def _t_enable_sandbox(p: dict):
    import subprocess
    from .sandbox import ENABLE_CMD
    r = subprocess.run(ENABLE_CMD, capture_output=True, text=True, creationflags=0x08000000,
                       timeout=TASK_TIMEOUT_S["enable-sandbox"] - 60, errors="replace")
    if r.returncode not in (0, 3010):  # 3010 = succès, redémarrage requis
        raise RuntimeError((r.stdout + r.stderr).strip()[-600:] or f"dism {r.returncode}")
    return r.returncode


def _t_threat(p: dict):
    """Riposte aux menaces actives (adresses / ports / MAC validés par ThreatResponder)."""
    from ..network.threat import ThreatResponder
    r = ThreatResponder()
    action = p["action"]
    if action == "block":
        return r.block_ips([str(i) for i in p["ips"]], int(p.get("minutes", 30)), str(p.get("reason", "")))
    if action == "unblock":
        return r.unblock(str(p["name"]))
    if action == "shield":
        return r.shield(bool(p["on"]), int(p.get("minutes", 0)))
    if action == "port":
        return r.block_port(int(p["port"]), str(p.get("proto", "TCP")))
    if action == "pin":
        return r.pin_gateway(str(p["interface"]), str(p["ip"]), str(p["mac"]))
    raise ValueError(f"action inconnue : {action}")


def _t_process(p: dict):
    from ..pcinfo import procactions as A
    _only(p, "action", "pid", "create_time", "value", "path")
    action, pid, ct = p["action"], _pid(p["pid"]), p.get("create_time")
    ct = float(ct) if ct is not None else None
    funcs = {"terminate": A.terminate, "terminate_tree": A.terminate_tree, "suspend": A.suspend,
             "resume": A.resume, "restart": A.restart, "empty_working_set": A.empty_working_set,
             "close_tcp": A.close_tcp_connections}
    if action in funcs:
        return funcs[action](pid, create_time=ct)
    if action == "priority":
        return A.set_priority(pid, str(p["value"]), create_time=ct)
    if action == "io_priority":
        return A.set_io_priority(pid, str(p["value"]), create_time=ct)
    if action == "affinity":
        return A.set_affinity(pid, [int(c) for c in p["value"]], create_time=ct)
    if action == "efficiency":
        return A.set_efficiency_mode(pid, bool(p["value"]), create_time=ct)
    if action == "dump":
        return A.create_dump(pid, _dump_path(p.get("path")), create_time=ct)
    raise ValueError(f"action inconnue : {action}")


# --- Adresse MAC : la carte est retrouvée ICI par son GUID (jamais une clé de registre venue de l'interface)
def _adapter(instance_id):
    from ..network import macchanger as MAC
    iid = str(instance_id or "").strip()
    if not iid:
        raise ValueError(tr("Carte réseau non précisée."))
    for a in MAC.list_adapters(include_virtual=True):
        if a.instance_id.lower() == iid.lower():
            return a
    raise LookupError(tr("Carte réseau introuvable : {id}", id=iid))


def _safe_entry(entry: dict) -> dict:
    """Entrée de sauvegarde (fichier modifiable sans droits) revalidée : clé de registre recalculée, valeur
    d'origine limitée à une adresse MAC valide ou à « aucune »."""
    from ..network import macchanger as MAC
    a = _adapter(entry.get("instance_id"))
    original = entry.get("original_registry_value")
    if original:
        original = MAC.to_registry(MAC.parse_mac(str(original)))
    return {**entry, "reg_subkey": a.reg_subkey, "connection_name": a.connection_name,
            "original_registry_value": original or None}


def _t_mac_apply(p: dict):
    from ..network import macchanger as MAC
    _only(p, "instance_id", "mac")
    MAC.apply_mac(_adapter(p["instance_id"]), MAC.parse_mac(str(p["mac"])), restart=True)


def _t_mac_factory(p: dict):
    from ..network import macchanger as MAC
    _only(p, "instance_id")
    MAC.restore_to_factory(_adapter(p["instance_id"]), restart=True)


def _t_mac_restore(p: dict):
    from ..network import macchanger as MAC
    _only(p, "instance_id")
    entry = MAC.MacBackup.load().get(str(p["instance_id"]))
    if not entry:
        raise LookupError(tr("Aucune sauvegarde pour cette carte."))
    MAC.restore_entry(_safe_entry(entry), restart=True)


def _t_mac_restore_all(p: dict):
    from ..network import macchanger as MAC
    _only(p)
    store = MAC.MacBackup.load()
    safe, err = [], []
    for e in store.data["entries"]:
        try:
            safe.append(_safe_entry(e))
        except (ValueError, LookupError) as exc:
            err.append(f"{e.get('connection_name', '?')} : {exc}")
    store.data["entries"] = safe   # en mémoire seulement : le fichier n'est pas réécrit ici
    ok, err2 = MAC.restore_all(store)
    return [ok, err + err2]


def _t_write_hosts(p: dict):
    """Écrit le fichier hosts. Le CHEMIN est fixe côté élevé (jamais reçu de l'interface) : seule la nouvelle
    valeur textuelle est transmise, et `write_hosts` la borne en taille."""
    _only(p, "content")
    from .hostsfile import write_hosts
    write_hosts(str(p.get("content") or ""))   # chemin = hosts système par défaut (non paramétrable ici)


def _t_service_control(p: dict):
    """Démarre / arrête / redémarre un service Windows. `control_service` VALIDE le nom (jeu de caractères
    restreint) et l'action (liste fermée) : jamais une commande arbitraire."""
    _only(p, "action", "name")
    from ..pcinfo.services import control_service
    control_service(str(p.get("name") or ""), str(p.get("action") or ""))


def _t_fw_rule(p: dict):
    """Active / désactive / supprime une règle du Pare-feu Windows. `rule_action` VALIDE l'action (liste fermée)
    et le nom (pas de saut de ligne, échappé) : jamais une commande arbitraire."""
    _only(p, "action", "name")
    _firewall().rule_action(str(p.get("name") or ""), str(p.get("action") or ""))


TASKS: dict[str, Callable[[dict], object]] = {
    "killswitch-on": _t_killswitch_on,
    "killswitch-off": _t_killswitch_off,
    "block-program": _t_block_program,
    "unblock-program": _t_unblock_program,
    "set-program-enabled": _t_set_program_enabled,
    "allow-inbound": _t_allow_inbound,
    "dns-sink": _t_dns_sink,
    "privacy-device": _t_privacy_device,
    "wireguard-up": _t_wireguard_up,
    "wireguard-down": _t_wireguard_down,
    "autostart-admin-on": _t_autostart_admin_on,
    "autostart-admin-off": _t_autostart_admin_off,
    "enable-sandbox": _t_enable_sandbox,
    "threat": _t_threat,
    "process": _t_process,
    "mac-apply": _t_mac_apply,
    "mac-factory": _t_mac_factory,
    "mac-restore": _t_mac_restore,
    "mac-restore-all": _t_mac_restore_all,
    "write-hosts": _t_write_hosts,
    "service-control": _t_service_control,
    "fw-rule": _t_fw_rule,
}


def handle(argv: list[str]) -> int:
    """Point d'entrée du processus élevé : python run_gui.py --task <nom> <params> <résultat>."""
    try:
        i = argv.index(FLAG)
        name, params, result = argv[i + 1], argv[i + 2], Path(argv[i + 3])
        if result.suffix != ".json" or result.resolve().parent != tasks_dir().resolve():
            return 2
    except (ValueError, IndexError, OSError):
        return 2
    out: dict
    try:
        if name not in TASKS:
            raise ValueError(f"tâche inconnue : {name}")
        value = TASKS[name](_decode(params))
        out = {"ok": True, "value": jsonable(value)}
    except Exception as exc:  # le message est rapporté à l'interface
        out = {"ok": False, "error": str(exc) or exc.__class__.__name__, "type": exc.__class__.__name__,
               "kind": error_kind(exc)}
    result.write_text(json.dumps(out, ensure_ascii=False), encoding="utf-8")
    return 0 if out["ok"] else 1


# ------------------------------------------------------------------------------ côté interface
def _remote_errors() -> dict[str, type[BaseException]]:
    """Classes relevées à l'identique côté interface (liste fermée : un nom inconnu → TaskFailed)."""
    from ..network.firewall import FirewallError, TunnelAddressUnknown
    from ..network.macchanger import MacNotApplied
    from ..pcinfo.procactions import ProcessAccessDenied, ProcessGone, ProtectedProcess
    return {c.__name__: c for c in (FirewallError, TunnelAddressUnknown, MacNotApplied, ProcessAccessDenied,
                                     ProcessGone, ProtectedProcess)}


def _launcher() -> tuple[str, list[str], str]:
    """(programme, arguments de base, dossier) pour relancer CE programme."""
    if FROZEN:
        return sys.executable, [], str(Path(sys.executable).parent)
    exe = Path(sys.executable)
    pythonw = exe.with_name("pythonw.exe")
    return str(pythonw if pythonw.exists() else exe), [str(PROTO_ROOT / "run_gui.py")], str(PROTO_ROOT)


def task_timeout(name: str) -> int:
    return TASK_TIMEOUT_S.get(name, DEFAULT_TIMEOUT_S)


def run_task(name: str, params: dict | None = None, runner: Callable | None = None):
    """Exécute la tâche en administrateur (invite UAC) et attend son résultat. À appeler hors du thread Tk.

    Lève ElevationCancelled si l'utilisateur refuse, TaskTimeout si la tâche ne se termine pas à temps,
    l'erreur d'origine si elle figure dans REMOTE_ERRORS, sinon TaskFailed (message de la tâche)."""
    if name not in TASKS:
        raise ValueError(name)
    encoded = _encode(params or {})
    if len(encoded) > MAX_PARAMS:
        raise ValueError(tr("Paramètres trop volumineux pour la tâche administrateur."))
    if runner is None:
        from .winapi import run_elevated_and_wait

        def runner(program, args, workdir):
            return run_elevated_and_wait(program, args, workdir, timeout_ms=task_timeout(name) * 1000)
    result = tasks_dir() / f"{uuid.uuid4().hex}.json"
    program, base, workdir = _launcher()
    args = base + [FLAG, name, encoded, str(result)]
    code = runner(program, " ".join(f'"{a}"' for a in args), workdir)
    try:
        if code is None:
            raise ElevationCancelled(tr("Élévation annulée : action non effectuée."))
        try:
            out = json.loads(result.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            if code == STILL_ACTIVE:
                raise TaskTimeout(tr("La tâche administrateur ne s'est pas terminée en {s} s ; elle continue peut-être "
                                     "en arrière-plan. Vérifiez l'état avant de réessayer.", s=task_timeout(name)))
            raise TaskFailed(tr("La tâche administrateur n'a renvoyé aucun résultat (code {code}).", code=code),
                             "no_result")
        if not isinstance(out, dict) or not out.get("ok"):
            out = out if isinstance(out, dict) else {}
            message, type_name = out.get("error") or "?", str(out.get("type") or "")
            cls = _remote_errors().get(type_name)
            if cls is not None:
                raise cls(message)
            raise TaskFailed(message, str(out.get("kind") or "failed"), type_name)
        return out.get("value")
    finally:
        result.unlink(missing_ok=True)
