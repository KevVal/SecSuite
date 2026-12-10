"""Inventaire des textes à traduire (outil de développement et tests).

    python -m secsuite.i18n.extract            → liste des clés manquantes par langue

Sources : (1) les appels tr("…") de tout le paquet ; (2) les textes produits par les modules
métier et traduits seulement à l'affichage (noms de capteurs, sections de l'inventaire…),
déclarés dans DISPLAY_KEYS car ils ne passent pas par un appel tr() littéral.
"""

from __future__ import annotations

import ast
import json
import sys
from pathlib import Path

from . import LANGUAGES, LOCALES_DIR, SOURCE

PACKAGE = Path(__file__).resolve().parents[1]

# Identiques dans toutes les langues (sigles, noms propres) : volontairement absents des catalogues
UNIVERSAL = {"OK", "CPU", "GPU", "RAM", "VRAM", "PID", "SYSTEM", "SHA-256", "VirusTotal", "BIOS", "ProcessorId",
             "Secure Boot", "Socket", "Security Suite AIO", "SECURITY SUITE", "All-In-One", "pip install yara-python",
             "IP", "Tor", "VPN", "OpenVPN", "WireGuard", "WireGuard / OpenVPN", "YARA", "Proxy", "Port", "Kill Switch",
             "Kill switch", "CVV", "URL", "Windows Sandbox", "discord", "dpapi", "TOTP : {v}", "Windows Update",
             "2FA", "SHA1", "SHA256", "SHA512", "otpauth", "Google Authenticator", "Authy", "ETW",
             "ATX", "E-ATX", "Micro-ATX", "Mini-ITX", "Mini-ITX (SFF)", "ATX, Micro-ATX, Mini-ITX", "Micro-ATX, Mini-ITX",
             "E-ATX, ATX, Micro-ATX, Mini-ITX", "170 × 170 mm", "244 × 244 mm", "305 × 244 mm", "305 × 330 mm", "M.2",
             "SATA", "SSD SATA", "SSD NVMe", "NVMe (PCIe)", "SSD NVMe PCIe 3.0", "SSD NVMe PCIe 4.0", "SSD NVMe PCIe 5.0", "Tor (127.0.0.1:9050)", "{exe}  ·  SOCKS 127.0.0.1:{socks_port}"}


def tr_literals(path: Path) -> set[str]:
    keys = set()
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "tr" and node.args:
            arg = node.args[0]
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str) and arg.value.strip():
                keys.add(arg.value.strip())
    return keys


def display_keys() -> set[str]:
    """Textes métier traduits à l'affichage (tr(variable)) : on les relit dans leurs modules."""
    from ..pcinfo import components as C
    keys = set(C.TITLES.values()) | set(C.FORMATS.values()) | set(C.POSITIONS.values()) | \
        set(C.BACKGROUNDS.values()) | set(C.KIND_TITLES.values())
    keys |= {"temp.", "fréq.", "tension", "puiss.", "charge", "ventil."}
    # Noms de groupes / capteurs créés par pcinfo.sensors (en français dans les données)
    keys |= {"CPU", "Mémoire", "Disques", "Réseau", "Batterie", "Charge totale", "Charge thread",
             "Fréquence effective", "Utilisation", "Utilisée", "Disponible", "Fichier d'échange", "Réception",
             "Envoi", "Lecture", "Écriture", "Occupation", "Charge", "Température", "Puissance", "Fréquence cœur",
             "Fréquence mémoire", "Charge GPU", "VRAM utilisée", "VRAM totale", "Ventilateur"}
    # Inventaire matériel : titres de sections, libellés et quelques valeurs fixes
    keys |= tr_like_strings(PACKAGE / "pcinfo" / "inventory.py", "sections")
    # Libellés des métriques épinglables (premier argument texte de add() dans metrics())
    keys |= {"CPU", "CPU fréq.", "CPU temp.", "CPU puiss.", "RAM", "RAM utilisée", "GPU", "GPU temp.", "GPU puiss.",
             "VRAM", "Disque lect.", "Disque écr.", "Réseau ↓", "Réseau ↑", "Temp. max", "Batterie"}
    # Guides pratiques (traduits au chargement par secsuite.guides)
    from ..guides import _CATEGORIES_FR, _GUIDES_FR, texts
    keys |= set(_CATEGORIES_FR)
    for g in _GUIDES_FR:
        keys |= set(texts(g))
    keys |= {"o", "Ko", "Mo", "Go", "To", "Ko/s", "Mo/s"}
    # Analyse approfondie et surveillance : règles, catégories et gravités (traduites à l'affichage)
    from ..scanner import deep
    keys |= {r[3] for r in deep.SCRIPT_RULES} | {r[4] for r in deep.SCRIPT_RULES}
    keys |= set(deep.STEALER) | {label for _, label in deep.EXFIL} | set(deep.SEV_LABELS.values())
    from ..network.capture import watch
    keys |= {label for _, label in watch.SENSITIVE_FILES} | {label for _, label in watch.EXFIL_HOSTS}
    # Effacement sécurisé : libellés et descriptions des méthodes (traduits à l'affichage)
    from ..shredder import METHODS
    keys |= {m.label for m in METHODS.values()} | {m.description for m in METHODS.values()}
    # Confidentialité : types de périphériques (tr(variable))
    from ..ui.pages.privacy_page import KIND_TITLE
    keys |= set(KIND_TITLE.values())
    # Historique / planification : actions sur menace, fréquences et états (tr(variable))
    from ..scanner.history import ACTION_LABELS
    keys |= set(ACTION_LABELS.values())
    from ..ui.pages.schedule_page import FREQ_LABELS, STATE_LABELS
    keys |= set(FREQ_LABELS.values()) | {text for text, _tone in STATE_LABELS.values()}
    from ..scanner.schedule import WEEKDAYS
    keys |= set(WEEKDAYS)
    # Vérification de sites : messages par catégorie de base publique
    from ..webcheck import checker
    keys |= set(checker.CATEGORY_TEXT.values())
    # Invites « risque », menaces actives, type de réseau (traduits à l'affichage)
    from ..ui import risk
    for title, _lvl, text, extra in risk.RISKS.values():
        keys |= {title, text} | ({extra} if extra else set())
    keys |= {v[0] for v in risk.LEVELS.values()}
    from ..network import netprofile, threat
    keys |= set(netprofile.KIND_LABELS.values())
    for title, _sev, expl, advice in threat.TEXTS.values():
        keys |= {title, expl, advice}
    from ..ui.pages import threat_page
    keys |= {v[0] for v in threat_page.SEV.values()}
    # Priorités des processus (pcinfo.procactions, traduites à l'affichage)
    from ..pcinfo import procactions
    keys |= set(procactions.PRIORITY_LABELS.values()) | set(procactions.IO_LABELS.values())
    # Guide illustré des composants (traduit à l'affichage)
    from ..guides import hardware
    keys |= set(hardware.texts()) | set(hardware.XMP_MESSAGES)
    # Profils de disque (inventory.disk_profile, traduits à l'affichage)
    keys |= {"SSD NVMe", "SSD SATA", "Disque dur (HDD)", "Disque externe", "Externe (USB)", "2,5 pouces",
             "3,5 pouces", "Inconnu", "NVMe (PCIe)", "RAID (Intel RST / contrôleur)", "(probable)"}
    # Santé de la suite : libellés des protections + bandeau global + pastilles d'état (tr(variable))
    from ..system import health
    keys |= set(health.PROTECTION_LABELS.values())
    from ..ui.pages.health_page import _GLOBAL, _STATUS_PILL
    keys |= {v[0] for v in _GLOBAL.values()} | {v[0] for v in _STATUS_PILL.values()}
    # Notes de version : titres + puces (français = clé, traduits à l'affichage)
    from ..ui.pages.patchnote_page import CHANGELOG
    for c in CHANGELOG:
        keys.add(c["title"])
        keys.update(c.get("add", []))
        for items in c.get("mod", {}).values():
            keys.update(items)
        for items in c.get("del", {}).values():
            keys.update(items)
        keys.update(c.get("fix", []))
    # Vérification de licence : texte de divulgation (affiché via tr(variable), 1er lancement + Paramètres)
    from ..licensing import DISCLOSURE_TEXT
    keys.add(DISCLOSURE_TEXT)
    return {k.strip() for k in keys if k.strip()}


def tr_like_strings(path: Path, func: str) -> set[str]:
    """Chaînes littérales « texte » d'une fonction (libellés de l'inventaire)."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    fn = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == func)
    out = set()
    for node in ast.walk(fn):
        if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "row" and node.args:
            a = node.args[0]
            if isinstance(a, ast.Constant) and isinstance(a.value, str):
                out.add(a.value.strip())
        if isinstance(node, ast.Call) and getattr(node.func, "attr", None) == "append":
            for a in node.args:
                if isinstance(a, ast.Tuple) and a.elts and isinstance(a.elts[0], ast.Constant):
                    out.add(str(a.elts[0].value).strip())
        if isinstance(node, ast.Dict):  # {True: "Activé", False: "Désactivé"}
            for v in node.values:
                if isinstance(v, ast.Constant) and isinstance(v.value, str):
                    out.add(v.value.strip())
        if isinstance(node, ast.IfExp):
            for v in (node.body, node.orelse):
                if isinstance(v, ast.Constant) and isinstance(v.value, str) and v.value.strip():
                    out.add(v.value.strip())
    return {s for s in out if any(c.isalpha() for c in s)}


def all_keys() -> set[str]:
    keys = set()
    for py in PACKAGE.rglob("*.py"):
        if "__pycache__" not in py.parts:
            keys |= tr_literals(py)
    return keys | display_keys()


def missing() -> dict[str, list[str]]:
    keys = all_keys()
    out = {}
    for code in LANGUAGES:
        if code == SOURCE:
            continue
        try:
            cat = json.loads((LOCALES_DIR / f"{code}.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            cat = {}
        out[code] = sorted(k for k in keys if k not in cat and k not in UNIVERSAL)
    return out


if __name__ == "__main__":
    if "--keys" in sys.argv:
        print(json.dumps(sorted(all_keys()), ensure_ascii=False, indent=1))
    else:
        for code, keys in missing().items():
            print(f"{code}: {len(keys)} manquante(s)")
