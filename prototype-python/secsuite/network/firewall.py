"""Kill Switch et pare-feu applicatif via le Pare-feu Windows (netsh advfirewall → WFP).

SÉCURITÉ / RÉVERSIBILITÉ
  - Avant toute modification, la configuration complète du pare-feu est exportée
    (`netsh advfirewall export`). La désactivation la ré-importe à l'identique.
  - Un fichier témoin signale un kill switch actif : au redémarrage de l'application,
    l'interface propose de le désactiver si besoin.
  - Toutes les règles créées portent le préfixe « SecuritySuiteAIO » (faciles à repérer).
  - Commandes exécutées via un « runner » injectable : les tests ne touchent jamais au système.

POURQUOI LA STRATÉGIE « BlockOutbound » NE SUFFIT PAS
  Windows contient d'origine ~150 règles sortantes « Autoriser » (svchost/DNS, System, applications
  du Store, Teams…). Avec la seule stratégie de blocage, ces programmes continuent de sortir avec
  l'IP réelle quand le VPN tombe. Le kill switch :
    1. désactive temporairement toutes les règles sortantes « Autoriser » existantes
       (leurs noms sont mémorisés ; l'import de la sauvegarde les réactive) ;
    2. ajoute des règles de BLOCAGE (prioritaires sur toute règle d'autorisation, y compris
       celles d'une GPO ou ajoutées plus tard) pour tout trafic qui ne part pas de l'adresse
       du tunnel — sauf vers le serveur VPN, la boucle locale et le DHCP ;
    3. bloque les requêtes DNS vers le réseau local (box) hors tunnel : pas de fuite DNS ;
    4. force l'état « actif » du pare-feu sur les trois profils.

Modes du kill switch :
  - "vpn" : tout le trafic sortant est bloqué, SAUF (1) le client VPN vers son serveur,
            (2) le trafic émis depuis l'adresse du tunnel, (3) la boucle locale et le DHCP.
            Si le VPN tombe, plus rien ne sort : aucune fuite d'IP réelle.
  - "tor" : seul tor.exe peut sortir ; les applications doivent passer par le proxy SOCKS.
"""

from __future__ import annotations

import ipaddress
import json
import os
import socket
import subprocess
import time
from pathlib import Path
from typing import Callable, Iterable

from ..config import network_dir
from ..i18n import tr

PREFIX = "SecuritySuiteAIO"
KS_VERSION = 2   # 2 = règles « Autoriser » suspendues + règles de blocage (la version 1 laissait fuiter)
# Au-delà, une activation / désactivation encore « en cours » d'après le témoin a été interrompue (plantage, coupure)
STALE_AFTER = 180
_NO_WINDOW = 0x08000000 if os.name == "nt" else 0

Runner = Callable[[list[str]], tuple[int, str]]
Resolver = Callable[[str], list[str]]

# Plages « réseau local » (RFC 1918, lien local, multicast) — jamais routées sur Internet
LAN_V4 = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4"]
LAN_V6 = ["fc00::/7", "fe80::/10", "ff00::/8"]
LOOPBACK_V4, LOOPBACK_V6 = "127.0.0.0/8", "::1/128"
BROADCAST_V4 = "255.255.255.255/32"


def system_runner(args: list[str]) -> tuple[int, str]:
    r = subprocess.run(args, capture_output=True, text=True, creationflags=_NO_WINDOW, timeout=180,
                       encoding="utf-8", errors="replace")
    return r.returncode, (r.stdout + r.stderr).strip()


def system_resolver(host: str) -> list[str]:
    return sorted({ai[4][0] for ai in socket.getaddrinfo(host, None, proto=socket.IPPROTO_UDP)})


def _netsh(*args: str) -> list[str]:
    return ["netsh", "advfirewall", *args]


def _rule(name: str, **kw: str) -> list[str]:
    return _netsh("firewall", "add", "rule", f"name={PREFIX} {name}", *[f"{k}={v}" for k, v in kw.items()])


def _powershell(script: str) -> list[str]:
    return ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
            "[Console]::OutputEncoding=[Text.Encoding]::UTF8; " + script]


# Commande de LISTE des règles du pare-feu (lecture seule). Les champs sont convertis en texte côté
# PowerShell (`.ToString()`) : le JSON est alors indépendant de la langue de Windows et de la version de PS.
LIST_RULES_PS = _powershell(
    "Get-NetFirewallRule -ErrorAction SilentlyContinue | Select-Object Name,DisplayName,"
    "@{N='Direction';E={$_.Direction.ToString()}},@{N='Action';E={$_.Action.ToString()}},"
    "@{N='Enabled';E={$_.Enabled.ToString()}},@{N='Profile';E={$_.Profile.ToString()}} | ConvertTo-Json -Compress")

_RULE_VERBS = {"enable": "Enable-NetFirewallRule", "disable": "Disable-NetFirewallRule",
               "delete": "Remove-NetFirewallRule"}


def parse_rules(text: str) -> list[dict]:
    """Sortie JSON de Get-NetFirewallRule → [{id, name, direction (in/out), action (allow/block), enabled, profile}].
    `id` = Name unique (pour agir sur la règle) ; `name` = DisplayName (affiché). Pur, testé."""
    try:
        data = json.loads(text or "null")
    except ValueError:
        return []
    if isinstance(data, dict):
        data = [data]
    out = []
    for r in data or []:
        direction = str(r.get("Direction", ""))
        action = str(r.get("Action", ""))
        out.append({
            "id": str(r.get("Name") or ""),
            "name": str(r.get("DisplayName") or r.get("Name") or ""),
            "direction": "in" if direction == "Inbound" else "out" if direction == "Outbound" else direction,
            "action": "allow" if action == "Allow" else "block" if action == "Block" else action,
            "enabled": str(r.get("Enabled", "")) == "True",
            "profile": str(r.get("Profile") or ""),
        })
    out.sort(key=lambda d: d["name"].lower())
    return out


# Désactive les règles sortantes « Autoriser » actives (sauf les nôtres) et affiche leurs noms (un par ligne).
# Un seul appel CIM pour toutes les règles (-InputObject) : le pipeline en fait un par règle (~150).
DISABLE_ALLOW_RULES = _powershell(
    "$r = @(Get-NetFirewallRule -PolicyStore PersistentStore -Direction Outbound -Action Allow -Enabled True "
    f"| Where-Object {{ $_.DisplayName -notlike '{PREFIX}*' }}); "
    "$r | ForEach-Object { $_.Name }; if ($r.Count) { Disable-NetFirewallRule -InputObject $r }")
REMOVE_KS_RULES = _powershell(f"Remove-NetFirewallRule -DisplayName '{PREFIX} KS*' -ErrorAction SilentlyContinue")


def ip_complement(excluded: Iterable[str], version: int) -> list[str]:
    """Plages « début-fin » couvrant tout l'espace IPv4/IPv6 SAUF les réseaux exclus (syntaxe netsh)."""
    nets = []
    for e in excluded:
        try:
            n = ipaddress.ip_network(e.strip(), strict=False)
        except ValueError:
            continue
        if n.version == version:
            nets.append(n)
    cls = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
    top = (1 << (32 if version == 4 else 128)) - 1
    out, cur = [], 0
    for n in sorted(ipaddress.collapse_addresses(nets)):
        lo, hi = int(n.network_address), int(n.broadcast_address)
        if lo > cur:
            out.append(f"{cls(cur)}-{cls(lo - 1)}")
        cur = max(cur, hi + 1)
    if cur <= top:
        out.append(f"{cls(cur)}-{cls(top)}")
    return out


def split_endpoint(endpoint: str) -> tuple[str, str]:
    """« hôte:port », « [v6]:port » ou « hôte » → (hôte, port)."""
    endpoint = endpoint.strip()
    if endpoint.startswith("["):
        host, _, rest = endpoint[1:].partition("]")
        return host, rest.lstrip(":")
    if endpoint.count(":") == 1:
        host, _, port = endpoint.partition(":")
        return host, port
    return endpoint, ""  # IPv6 nue ou hôte sans port


def parse_addresses(text: str) -> list[str]:
    """« 10.2.0.2/32, fc00::2/128 » → ['10.2.0.2', 'fc00::2'] (adresses valides uniquement)."""
    out = []
    for part in text.replace(";", ",").split(","):
        part = part.strip().split("/")[0]
        try:
            out.append(str(ipaddress.ip_address(part)))
        except ValueError:
            pass
    return out


def tunnel_addresses(text: str) -> list[str]:
    """Adresses utilisables comme « adresse du tunnel » : ni boucle locale, ni lien local, ni non spécifiée
    (0.0.0.0 ou :: dans un profil = aucune adresse : le kill switch ne doit pas s'appuyer dessus)."""
    out = []
    for a in parse_addresses(text):
        ip = ipaddress.ip_address(a)
        if not (ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast):
            out.append(a)
    return out


def wait_for_tunnel(get_addresses: Callable[[], list[str]], timeout: float = 60.0, interval: float = 1.0,
                    sleep: Callable[[float], None] = time.sleep,
                    clock: Callable[[], float] = time.monotonic) -> list[str]:
    """Attend qu'une carte de tunnel ait une adresse (OpenVPN ne la reçoit qu'une fois connecté). [] = délai dépassé."""
    end = clock() + timeout
    while True:
        addrs = tunnel_addresses(",".join(get_addresses() or []))
        if addrs or clock() >= end:
            return addrs
        sleep(interval)


class FirewallError(Exception):
    pass


class TunnelAddressUnknown(ValueError):
    """Le VPN n'a pas encore d'adresse (OpenVPN non connecté) : l'interface peut proposer d'attendre la connexion."""


def short_error(cmd: list[str], out: str) -> str:
    """Message lisible : la règle concernée + la première ligne utile de netsh (pas l'aide complète)."""
    name = next((a[5:] for a in cmd if a.startswith("name=")), " ".join(cmd[:4]))
    line = next((l.strip() for l in (out or "").splitlines() if l.strip()), "")
    if not line:
        line = tr("échec (droits administrateur requis ?)")
    bad = [a for a in cmd if a.split("=", 1)[0] in ("remoteip", "localip")]
    detail = (" — " + "; ".join(a[:160] for a in bad)) if bad and "adresse" in line.lower() or bad and "address" in line.lower() else ""
    return f"{name} : {line}{detail}"


class Firewall:
    def __init__(self, runner: Runner = system_runner, state_dir: Path | None = None,
                 resolver: Resolver = system_resolver):
        self.run = runner
        self.resolve = resolver
        self.dir = Path(state_dir) if state_dir else network_dir()
        self.backup = self.dir / "firewall-backup.wfw"
        self.marker = self.dir / "killswitch.json"
        self.disabled_list = self.dir / "killswitch-disabled-rules.txt"

    def _exec(self, cmd: list[str]) -> str:
        code, out = self.run(cmd)
        if code != 0:
            raise FirewallError(short_error(cmd, out))
        return out

    # --- Kill switch -----------------------------------------------------------
    def killswitch_active(self) -> dict | None:
        try:
            data = json.loads(self.marker.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return data if isinstance(data, dict) else None

    def _write_marker(self, data: dict) -> None:
        """Écriture atomique : l'interface (autre processus si UAC) relit le témoin pendant l'opération."""
        data = {**data, "updated": time.time()}
        tmp = self.marker.with_name(self.marker.name + ".tmp")
        tmp.write_text(json.dumps(data), encoding="utf-8")
        os.replace(tmp, self.marker)

    def _phase(self, phase: str, **extra) -> None:
        ks = self.killswitch_active()
        if ks is not None:
            ks.pop("step", None)
            ks.pop("total", None)
            self._write_marker({**ks, "phase": phase, **extra})

    def killswitch_state(self, now: float | None = None) -> tuple[str, dict]:
        """(état, témoin). États : off | activating | deactivating | interrupted | outdated | active.

        « interrupted » : le témoin dit « en cours » depuis plus de STALE_AFTER s (plantage pendant l'opération) ;
        le pare-feu est dans un état intermédiaire et doit être restauré (désactivation)."""
        ks = self.killswitch_active()
        if not ks:
            return "off", {}
        phase = ks.get("phase", "active")   # témoin sans « phase » = activé avant cette version, donc terminé
        if phase in ("backup", "suspend", "rules", "deactivating"):
            try:
                age = (time.time() if now is None else now) - float(ks.get("updated", 0))
            except (TypeError, ValueError):
                age = STALE_AFTER + 1
            if age > STALE_AFTER:
                return "interrupted", ks
            return ("deactivating" if phase == "deactivating" else "activating"), ks
        if str(ks.get("version", "")) != str(KS_VERSION):
            return "outdated", ks
        return "active", ks

    def endpoint_ips(self, endpoint: str) -> tuple[list[str], str]:
        """Adresses IP du serveur VPN (un nom d'hôte est résolu MAINTENANT, avant le blocage du DNS)."""
        host, port = split_endpoint(endpoint)
        ips = parse_addresses(host)
        if not ips:
            try:
                ips = [ip for ip in self.resolve(host) if parse_addresses(ip)]
            except OSError:
                ips = []
            if not ips:
                raise ValueError(tr("Impossible de résoudre le serveur VPN « {host} ».", host=host))
        return ips, port

    def killswitch_plan(self, mode: str, *, vpn_program: str = "", endpoint: str = "", tunnel_address: str = "",
                        tor_program: str = "", allow_lan: bool = False, vpn_kind: str = "") -> list[list[str]]:
        """Commandes appliquées APRÈS l'export de sauvegarde et la désactivation des règles « Autoriser »."""
        if mode not in ("vpn", "tor"):
            raise ValueError("Mode inconnu.")
        allow_lan = str(allow_lan) == "True"
        plan = [
            _netsh("set", "allprofiles", "state", "on"),
            # IPv4 uniquement : netsh REFUSE « ::1 » (adresse invalide) et la boucle locale IPv6 n'est jamais filtrée
            _rule("KS loopback", dir="out", action="allow", remoteip="127.0.0.0/8"),
            _rule("KS DHCP", dir="out", action="allow", protocol="UDP", localport="68", remoteport="67"),
        ]
        if allow_lan:
            plan.append(_rule("KS LAN", dir="out", action="allow", remoteip="LocalSubnet"))

        if mode == "vpn":
            if not endpoint:
                raise ValueError(tr("Le profil VPN ne précise pas de serveur (Endpoint)."))
            tunnel = tunnel_addresses(tunnel_address)
            if not tunnel:
                raise TunnelAddressUnknown(tr("Adresse du tunnel VPN inconnue : connectez d'abord le VPN, puis activez le kill switch."))
            ips, port = self.endpoint_ips(endpoint)
            proto = "UDP" if (vpn_kind or ("wireguard" if "wireguard" in vpn_program.lower() else "")) == "wireguard" else "any"
            ep = dict(remoteip=",".join(ips), protocol=proto)
            if proto != "any" and port:
                ep["remoteport"] = port
            plan.append(_rule("KS VPN endpoint", dir="out", action="allow", **ep))
            if vpn_program:
                plan.append(_rule("KS VPN client", dir="out", action="allow", program=vpn_program))
            plan.append(_rule("KS tunnel", dir="out", action="allow", localip=",".join(tunnel)))
            # Blocage prioritaire de tout ce qui ne part pas du tunnel (sauf serveur VPN, boucle locale, LAN)
            for ver, loop, lan, extra in ((4, LOOPBACK_V4, LAN_V4, [BROADCAST_V4]), (6, LOOPBACK_V6, LAN_V6, [])):
                local = ip_complement(tunnel, ver)
                remote = ip_complement([loop, *lan, *extra, *ips], ver)
                plan.append(_rule(f"KS block IPv{ver}", dir="out", action="block",
                                  localip=",".join(local), remoteip=",".join(remote)))
                if allow_lan:
                    for p in ("UDP", "TCP"):  # DNS de la box = fuite DNS vers le FAI
                        plan.append(_rule(f"KS block DNS LAN IPv{ver} {p}", dir="out", action="block",
                                          protocol=p, remoteport="53", localip=",".join(local), remoteip=",".join(lan)))
                else:
                    plan.append(_rule(f"KS block LAN IPv{ver} TCP", dir="out", action="block", protocol="TCP",
                                      localip=",".join(local), remoteip=",".join(lan)))
                    plan.append(_rule(f"KS block LAN IPv{ver} UDP", dir="out", action="block", protocol="UDP",
                                      remoteport="1-66,68-65535", localip=",".join(local), remoteip=",".join(lan)))
        else:
            if not tor_program:
                raise ValueError(tr("Chemin de tor.exe requis."))
            plan.append(_rule("KS Tor", dir="out", action="allow", program=tor_program))
            if allow_lan:  # tor.exe n'a pas besoin du DNS : on coupe celui de la box
                for p in ("UDP", "TCP"):
                    plan.append(_rule(f"KS block DNS LAN {p}", dir="out", action="block", protocol=p,
                                      remoteport="53", remoteip="LocalSubnet"))
        plan.append(_netsh("set", "allprofiles", "firewallpolicy", "blockinbound,blockoutbound"))
        return plan

    def enable_killswitch(self, mode: str, **kw) -> None:
        if self.killswitch_active():
            raise FirewallError(tr("Le kill switch est déjà actif."))
        plan = self.killswitch_plan(mode, **kw)                  # validation AVANT toute modification
        self.dir.mkdir(parents=True, exist_ok=True)
        if self.killswitch_rules_present():   # restes d'une activation interrompue sans témoin : hors de la sauvegarde
            self.run(REMOVE_KS_RULES)
        self.backup.unlink(missing_ok=True)
        # « version » écrite DÈS le début : pendant les ~20 s de suspension des règles Windows, le kill switch ne doit
        # pas être pris pour celui d'une ancienne version (la liste des règles suspendues n'existe pas encore)
        self._write_marker({"mode": mode, "version": KS_VERSION, "phase": "backup",
                            **{k: str(v) for k, v in kw.items()}})
        try:
            self._exec(_netsh("export", str(self.backup)))          # 1. sauvegarde complète
            self._phase("suspend")
            out = self._exec(DISABLE_ALLOW_RULES)                  # 2. neutralise les règles « Autoriser »
            names = [n.strip() for n in out.splitlines() if n.strip()]
            self.disabled_list.write_text("\n".join(names), encoding="utf-8")
            for i, cmd in enumerate(plan, 1):                      # 3. nos règles puis la stratégie de blocage
                self._phase("rules", step=i, total=len(plan))
                self._exec(cmd)
            self._phase("active", suspended=len(names))
        except FirewallError as exc:
            try:
                self.disable_killswitch()                          # 4. retour arrière automatique
            except FirewallError as exc2:
                raise FirewallError(tr("{err}\nLa restauration a aussi échoué : {err2}", err=exc, err2=exc2)) from exc
            raise

    def disable_killswitch(self) -> list[str]:
        """Restaure la configuration. Renvoie les avertissements (ex. import de la sauvegarde refusé → repli)."""
        warnings: list[str] = []
        self._phase("deactivating")
        try:
            restored = False
            if self.backup.exists():
                try:
                    self._exec(_netsh("import", str(self.backup)))
                    restored = True
                except FirewallError as exc:
                    warnings.append(tr("Import de la sauvegarde impossible ({err}) : nettoyage manuel effectué.", err=exc))
            if not restored:  # politique Windows par défaut, nos règles supprimées, règles suspendues réactivées
                self._exec(_netsh("set", "allprofiles", "firewallpolicy", "blockinbound,allowoutbound"))
                self.run(REMOVE_KS_RULES)
                if self.disabled_list.exists():
                    path = str(self.disabled_list).replace("'", "''")
                    self.run(_powershell(f"Get-Content -Encoding UTF8 '{path}' | Where-Object {{ $_ }} | ForEach-Object "
                                         "{ Enable-NetFirewallRule -Name $_ -ErrorAction SilentlyContinue }"))
        except FirewallError:
            self._phase("active", last_error="disable")   # toujours en place : l'interface propose de réessayer
            raise
        self.marker.unlink(missing_ok=True)
        self.disabled_list.unlink(missing_ok=True)
        return warnings

    def killswitch_rules_present(self) -> bool:
        """Le témoin dit « actif » : nos règles de blocage existent-elles vraiment (ancienne version, import…) ?"""
        code, out = self.run(_netsh("firewall", "show", "rule", f"name={PREFIX} KS loopback"))
        return code == 0 and PREFIX in out

    def killswitch_outdated(self) -> bool:
        """Kill switch activé par une version qui ne neutralisait pas les règles « Autoriser » (fuites)."""
        ks = self.killswitch_active()
        return bool(ks) and str(ks.get("version", "")) != str(KS_VERSION)

    # --- Capture réseau : réception des paquets bruts --------------------------------
    def allow_inbound_program(self, program: str, label: str = "Capture") -> None:
        """Règle entrante pour un programme (les sockets bruts sont filtrés par le pare-feu en réception)."""
        self.dir.mkdir(parents=True, exist_ok=True)
        backup = self.dir / "firewall-backup-capture.wfw"
        backup.unlink(missing_ok=True)
        self._exec(_netsh("export", str(backup)))
        self._exec(_rule(f"{label} (in)", dir="in", action="allow", program=program))

    def remove_inbound_program(self, label: str = "Capture") -> None:
        self.run(_netsh("firewall", "delete", "rule", f"name={PREFIX} {label} (in)"))

    # --- Pare-feu applicatif (bidirectionnel, par application) ----------------------
    # Chaque application bloquée a une règle sortante « Block <nom> » et/ou une règle entrante « Block <nom> (in) ».
    # Le sens est porté par le suffixe du nom : l'interface peut donc bloquer l'un, l'autre ou les deux, et
    # activer / désactiver une règle sans la supprimer.
    @staticmethod
    def _directions(direction: str) -> list[str]:
        if direction not in ("out", "in", "both"):
            raise ValueError(tr("Sens inconnu : {d}", d=direction))
        return ["out", "in"] if direction == "both" else [direction]

    @staticmethod
    def _rule_name(program: str, d: str) -> str:
        return f"Block {Path(program).name}" + (" (in)" if d == "in" else "")

    def block_program(self, program: str, direction: str = "both") -> None:
        """Bloque l'accès réseau d'une application dans le sens demandé (out / in / both)."""
        for d in self._directions(direction):
            self._exec(_rule(self._rule_name(program, d), dir=d, action="block", program=program))

    def unblock_program(self, program: str, direction: str = "both") -> None:
        for d in self._directions(direction):
            self.run(_netsh("firewall", "delete", "rule", f"name={PREFIX} {self._rule_name(program, d)}"))

    def set_program_enabled(self, program: str, direction: str, enabled: bool) -> None:
        """Active ou désactive une règle de blocage sans la supprimer (bascule depuis l'interface)."""
        for d in self._directions(direction):
            self._exec(_netsh("firewall", "set", "rule", f"name={PREFIX} {self._rule_name(program, d)}",
                              "new", f"enable={'yes' if enabled else 'no'}"))

    def app_rules(self) -> list[dict]:
        """Applications bloquées : [{program, directions: {'out': enabled, 'in': enabled}}] (trié)."""
        code, out = self.run(_netsh("firewall", "show", "rule", "name=all", "verbose"))
        rules: dict[str, dict[str, bool]] = {}
        name = None
        enabled = True
        for line in out.splitlines():
            key, sep, value = line.partition(":")
            if not sep:
                continue
            key, value = key.strip(), value.strip()
            if key in ("Nom de la règle", "Rule Name"):
                name, enabled = value, True
            elif key in ("Activé", "Activée", "Enabled"):
                enabled = value in ("Oui", "Yes")
            elif key in ("Programme", "Program") and name and name.startswith(f"{PREFIX} Block "):
                d = "in" if name.endswith("(in)") else "out"
                rules.setdefault(value, {})[d] = enabled
        return [{"program": p, "directions": rules[p]} for p in sorted(rules)]

    def blocked_programs(self) -> list[str]:
        """Compatibilité : applications dont le trafic SORTANT est bloqué."""
        return [r["program"] for r in self.app_rules() if "out" in r["directions"]]

    def list_rules(self) -> list[dict]:
        """TOUTES les règles du Pare-feu Windows (lecture seule, sans droits admin) : nom, sens, action,
        activée, profil. Pour afficher l'état réel du pare-feu, pas seulement nos règles."""
        _, out = self.run(LIST_RULES_PS)
        return parse_rules(out)

    def rule_action(self, rule_id: str, action: str) -> None:
        """Active / désactive / supprime UNE règle du Pare-feu Windows par son NOM unique (Name). Administrateur.
        Le nom est validé (pas de saut de ligne) et passé en chaîne PowerShell échappée : jamais une commande
        arbitraire."""
        if action not in _RULE_VERBS:
            raise ValueError(tr("Action de règle invalide."))
        if not rule_id or "\r" in rule_id or "\n" in rule_id:
            raise ValueError(tr("Nom de règle invalide."))
        safe = rule_id.replace("'", "''")
        code, out = self.run(_powershell(f"{_RULE_VERBS[action]} -Name '{safe}' -ErrorAction Stop"))
        if code != 0:
            line = next((l.strip() for l in (out or "").splitlines() if l.strip()), "")
            raise FirewallError(line or f"{_RULE_VERBS[action]} (code {code})")
