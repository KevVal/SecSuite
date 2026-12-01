"""Configuration commune : répertoire de données utilisateur et secrets (.env).

Les données (coffre-fort, whitelist, quarantaine) ne sont JAMAIS stockées dans le
dépôt de code, mais dans le profil utilisateur :
  - Windows : %APPDATA%\\SecuritySuiteAIO
  - Linux/macOS : ~/.local/share/security-suite-aio
La variable d'environnement SECSUITE_DATA_DIR permet de surcharger ce chemin.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

APP_NAME = "SecuritySuiteAIO"
USER_AGENT = "SecuritySuiteAIO-prototype/0.1"

# Racine du dépôt (Mon_AV) : prototype-python/secsuite/config.py -> parents[2]
REPO_ROOT = Path(__file__).resolve().parents[2]
# Dossier du prototype (contient run_gui.py, rules/) : parents[1]
PROTO_ROOT = Path(__file__).resolve().parents[1]

# Exécutable gelé (PyInstaller) : les ressources embarquées sont dans sys._MEIPASS.
FROZEN = getattr(sys, "frozen", False)
BASE_DIR = Path(getattr(sys, "_MEIPASS", PROTO_ROOT)) if FROZEN else PROTO_ROOT


def app_dir() -> Path:
    """Dossier du programme visible par l'utilisateur : celui de Mon_AV.exe, ou la racine du dépôt (Mon_AV)."""
    return Path(sys.executable).resolve().parent if FROZEN else REPO_ROOT


def app_dirs() -> list[Path]:
    """Dossiers où l'utilisateur dépose tor\\, vpn\\, .env : celui de l'exe puis ses deux parents
    (prototype-python\\dist\\Mon_AV.exe → prototype-python → Mon_AV), sans doublon."""
    base = app_dir()
    out = []
    for d in [base, *list(base.parents)[:2], REPO_ROOT]:
        if d not in out:
            out.append(d)
    return out


def rules_dir() -> Path:
    """Répertoire des règles YARA (embarqué dans l'exe, ou prototype-python/rules en dev)."""
    return BASE_DIR / "rules"


def is_installed() -> bool:
    """L'exe tourne-t-il depuis un emplacement d'INSTALLATION (Program Files) ? La copie installée a alors ses
    propres données, distinctes de la copie de développement lancée depuis le dossier projet."""
    if not FROZEN or os.name != "nt":
        return False
    try:
        here = str(Path(sys.executable).resolve()).lower()
    except OSError:
        return False
    for var in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"):
        base = os.environ.get(var)
        if base and here.startswith(str(Path(base).resolve()).lower()):
            return True
    return False


def data_dir() -> Path:
    override = os.environ.get("SECSUITE_DATA_DIR")
    if override:
        path = Path(override)
    elif os.name == "nt":
        # La copie INSTALLÉE utilise un dossier à part : sur la machine de l'auteur, elle ne partage pas le coffre
        # / le 2FA / la clé de signature de la copie de développement (dossier projet).
        name = APP_NAME + ("-Installed" if is_installed() else "")
        path = Path(os.environ.get("APPDATA", Path.home())) / name
    else:
        path = Path.home() / ".local" / "share" / "security-suite-aio"
    path.mkdir(parents=True, exist_ok=True)
    return path


def releases_dir() -> Path:
    """Dossier de dépôt des mises à jour LOCALES, PARTAGÉ par toutes les copies (test sans hébergement) : la copie
    de développement y « Déploie », la copie installée l'interroge."""
    base = Path(os.environ.get("APPDATA", Path.home())) if os.name == "nt" else Path.home()
    path = base / (APP_NAME + "-Releases")
    path.mkdir(parents=True, exist_ok=True)
    return path


def vault_path() -> Path:
    return data_dir() / "vault.json"


def whitelist_path() -> Path:
    return data_dir() / "whitelist.json"


def twofa_path() -> Path:
    """Coffre 2FA chiffré (comptes TOTP), séparé du coffre de mots de passe."""
    return data_dir() / "twofa.json"


def exclusions_path() -> Path:
    return data_dir() / "scan-exclusions.json"


def scan_cache_path() -> Path:
    return data_dir() / "scan-cache.json"


def quarantine_dir() -> Path:
    return data_dir() / "quarantine"


def reports_dir() -> Path:
    """Dossier des rapports d'analyse (historique). Créé à la demande."""
    path = data_dir() / "reports"
    path.mkdir(parents=True, exist_ok=True)
    return path


def logos_dir() -> Path:
    return data_dir() / "logos"


def webcheck_dir() -> Path:
    path = data_dir() / "webcheck"
    path.mkdir(parents=True, exist_ok=True)
    return path


def network_dir() -> Path:
    path = data_dir() / "network"
    path.mkdir(parents=True, exist_ok=True)
    return path


def env_path() -> Path | None:
    """Premier fichier .env trouvé dans app_dirs(), sinon None."""
    return next((d / ".env" for d in app_dirs() if (d / ".env").is_file()), None)


def load_dotenv(path: Path | None = None) -> None:
    """Charge un fichier .env minimal (CLE=valeur) sans écraser l'environnement existant.

    Recherché à côté de Mon_AV.exe (puis dans ses dossiers parents) : dans l'exe, __file__ pointe vers
    le dossier temporaire de PyInstaller, où aucun .env n'existe."""
    path = path or env_path()
    if not path or not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip("'\""))


def get_secret(name: str) -> str | None:
    load_dotenv()
    value = os.environ.get(name)
    return value or None
