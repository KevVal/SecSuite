"""Pré-requis externes : ce qu'il faut télécharger, pourquoi, et comment le relier au programme.

Chaque entrée sait se détecter (sans rien modifier) et donne son lien de téléchargement officiel
ainsi qu'un guide pas à pas avec les VRAIS chemins de l'utilisateur (dossier de Mon_AV.exe).
Sans Tk : affiché par la page Accueil (ui/pages/home.py).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .. import config
from ..i18n import tr

# États : found (détecté) · missing (manque pour une fonction) · optional (facultatif, non installé)


@dataclass
class Prereq:
    key: str
    name: str
    feature: str                 # fonction de la suite qui en dépend
    why: str                     # pourquoi c'est nécessaire
    url: str                     # page de téléchargement officielle
    steps: list[str]             # guide « comment le faire communiquer avec le programme »
    detect: Callable[[], str | None]   # détail (version, chemin…) si présent, None sinon
    optional: bool = False
    diagnose: Callable[[], list] | None = None   # indicateurs détaillés (prérequis), affichés dans le guide


@dataclass
class Status:
    prereq: Prereq
    found: bool
    detail: str = ""

    @property
    def state(self) -> str:
        return "found" if self.found else ("optional" if self.prereq.optional else "missing")


# ------------------------------------------------------------------------------------ détections
def _npcap() -> str | None:
    from ..network.capture.sources import npcap_version, reset_npcap
    reset_npcap()
    v = npcap_version()
    return tr("version {v}", v=v) if v else None


def _tor() -> str | None:
    from ..network.tor import find_tor
    p = find_tor()
    return str(p) if p else None


def _wireguard() -> str | None:
    from ..network.vpn import find_wireguard
    p = find_wireguard()
    return str(p) if p else None


def _openvpn() -> str | None:
    from ..network.vpn import find_openvpn
    p = find_openvpn()
    return str(p) if p else None


def _lhm() -> str | None:
    import urllib.request
    from ..pcinfo.sensors import LHM_URL
    try:
        with urllib.request.urlopen(LHM_URL, timeout=0.5):
            return tr("serveur web actif ({url})", url=LHM_URL.rsplit("/", 1)[0])
    except OSError:
        return None


def _sandbox() -> str | None:
    from .sandbox import SANDBOX_EXE, available
    return str(SANDBOX_EXE) if available() else None


def _sandbox_diagnose() -> list:
    from .sandbox import requirements
    return requirements()


def _yara() -> str | None:
    try:
        import yara  # type: ignore
    except ImportError:
        return None
    return tr("version {v}", v=getattr(yara, "__version__", "?"))


def _secret(name: str) -> Callable[[], str | None]:
    def detect() -> str | None:
        return tr("clé trouvée dans {path}", path=config.env_path()) if config.get_secret(name) else None
    return detect


# ------------------------------------------------------------------------------------ catalogue
def catalog(app: Path | None = None) -> list[Prereq]:
    d = str(app or config.app_dir())
    return [
        Prereq("npcap", "Npcap", tr("Analyse du trafic"),
               tr("Pilote de capture réseau (celui de Wireshark). Il permet de voir toutes les trames : Ethernet, "
                  "ARP, IPv6 et le trafic local (127.0.0.1). Sans lui, la capture passe par les sockets bruts de "
                  "Windows : administrateur obligatoire, pas d'en-têtes Ethernet, réception parfois filtrée."),
               "https://npcap.com/#download",
               [tr("Téléchargez « Npcap installer » (dernière version) sur npcap.com."),
                tr("Installez-le avec les options par défaut ; cochez « Support loopback traffic » pour voir le "
                   "trafic local."),
                tr("Rien à copier : le programme le trouve tout seul dans C:\\Windows\\System32\\Npcap."),
                tr("Analyse du trafic → « Re-détecter » (ou relancez l'application) : la pastille passe au vert.")],
               _npcap),
        Prereq("tor", "Tor (Expert Bundle)", tr("Réseau & VPN → Proxy & Tor, kill switch « Tor »"),
               tr("Le démon Tor fait passer votre trafic par le réseau Onion (3 relais chiffrés) : votre adresse IP "
                  "réelle est masquée aux sites visités. Le proxy SOCKS de la suite peut terminer sa chaîne par Tor."),
               "https://www.torproject.org/download/tor/",
               [tr("Téléchargez « Windows (x86_64) » dans la section « Tor Expert Bundle »."),
                tr("Ouvrez l'archive et copiez le CONTENU de son dossier « tor » dans {dir}\\tor (tor.exe doit se "
                   "trouver ici : {dir}\\tor\\tor.exe).", dir=d),
                tr("Réseau & VPN → Proxy & Tor → « Démarrer » : la barre d'amorçage monte à 100 %."),
                tr("Variante : si Tor Browser est installé, son tor.exe est aussi détecté.")],
               _tor),
        Prereq("wireguard", "WireGuard", tr("Réseau & VPN → VPN, kill switch « VPN »"),
               tr("Client VPN officiel WireGuard : il crée l'interface réseau virtuelle (tunnel chiffré) utilisée "
                  "par les profils .conf de votre fournisseur VPN (Proton, Mullvad…)."),
               "https://www.wireguard.com/install/",
               [tr("Téléchargez et installez « WireGuard for Windows »."),
                tr("Placez les fichiers .conf de votre fournisseur VPN dans {dir}\\vpn : ils sont importés "
                   "automatiquement (ou Réseau & VPN → VPN → « Importer »).", dir=d),
                tr("Réseau & VPN → VPN : sélectionnez le profil → « Connecter » (invite UAC)."),
                tr("Puis Kill switch & pare-feu → mode VPN → « Activer » pour bloquer toute fuite si le VPN tombe.")],
               _wireguard),
        Prereq("openvpn", "OpenVPN", tr("Réseau & VPN → VPN (profils .ovpn)"),
               tr("Nécessaire uniquement si votre fournisseur ne propose que des profils .ovpn (sinon préférez "
                  "WireGuard, plus rapide)."),
               "https://openvpn.net/community-downloads/",
               [tr("Installez « OpenVPN 2.6 » (édition Community, Windows 64 bits)."),
                tr("Placez vos fichiers .ovpn dans {dir}\\vpn (importés automatiquement).", dir=d),
                tr("Lancez l'application en administrateur (OpenVPN doit rester attaché à l'application), puis "
                   "Réseau & VPN → VPN → « Connecter ».")],
               _openvpn, optional=True),
        Prereq("sandbox", "Windows Sandbox", tr("Antivirus → analyse approfondie : exécution isolée"),
               tr("Un Windows jetable et isolé, effacé à la fermeture : on peut y lancer un fichier suspect sans risque "
                  "pour vos données (cookies, mots de passe, documents). Fourni avec Windows Pro, à activer."),
               "https://learn.microsoft.com/windows/security/application-security/application-isolation/"
               "windows-sandbox/windows-sandbox-install",
               [tr("Nécessite Windows 10/11 Pro, Entreprise ou Éducation, et la virtualisation activée dans le BIOS "
                   "(Intel VT-x / AMD-V)."),
                tr("Rapport d'analyse approfondie → « Activer Windows Sandbox » (invite UAC), ou : Paramètres Windows → "
                   "« Activer ou désactiver des fonctionnalités Windows » → cocher « Windows Sandbox »."),
                tr("Redémarrez le PC."),
                tr("Rapport d'analyse approfondie → « Lancer dans Windows Sandbox » : le fichier est copié seul, en "
                   "lecture seule, réseau coupé par défaut.")],
               _sandbox, optional=True, diagnose=_sandbox_diagnose),
        Prereq("lhm", "LibreHardwareMonitor", tr("Mon PC : températures, puissance, ventilateurs"),
               tr("Windows ne donne pas les températures ni la puissance du processeur, de la carte mère et des "
                  "SSD. LibreHardwareMonitor les lit et les publie sur un petit serveur web local que la suite "
                  "interroge (127.0.0.1:8085, jamais exposé à Internet)."),
               "https://github.com/LibreHardwareMonitor/LibreHardwareMonitor/releases",
               [tr("Téléchargez le .zip de la dernière version et extrayez-le, par exemple dans {dir}\\"
                   "LibreHardwareMonitor.", dir=d),
                tr("Lancez LibreHardwareMonitor.exe en administrateur."),
                tr("Menu Options → « Remote Web Server » → « Run » (port 8085 par défaut)."),
                tr("Conseillé : Options → « Start Minimized » et « Run On Windows Startup »."),
                tr("Mon PC affiche alors les températures et la puissance en direct.")],
               _lhm, optional=True),
        Prereq("vt", tr("Clé API VirusTotal"), tr("Antivirus : analyse par 70 moteurs"),
               tr("Envoie l'empreinte SHA-256 (jamais le fichier) à VirusTotal pour connaître l'avis de ~70 "
                  "antivirus. Gratuit : 4 requêtes par minute."),
               "https://www.virustotal.com/gui/my-apikey",
               [tr("Créez un compte gratuit sur virustotal.com, puis ouvrez la page « API key »."),
                tr("Copiez {dir}\\.env.example en {dir}\\.env (ou créez ce fichier) à côté de Mon_AV.exe.", dir=d),
                tr("Ajoutez la ligne : VT_API_KEY=votre_clé"),
                tr("Relancez l'application : Accueil → Antivirus affiche la couche VirusTotal.")],
               _secret("VT_API_KEY"), optional=True),
        Prereq("hibp", tr("Clé API Have I Been Pwned"), tr("Identité : recherche d'e-mail dans les fuites"),
               tr("Sans clé, l'adresse e-mail est vérifiée via XposedOrNot (gratuit). La clé HIBP (payante) ajoute "
                  "la base Have I Been Pwned. Les mots de passe, eux, sont toujours vérifiés sans clé (k-anonymat)."),
               "https://haveibeenpwned.com/API/Key",
               [tr("Achetez une clé sur haveibeenpwned.com/API/Key."),
                tr("Dans {dir}\\.env, ajoutez la ligne : HIBP_API_KEY=votre_clé", dir=d),
                tr("Relancez l'application.")],
               _secret("HIBP_API_KEY"), optional=True),
        Prereq("yara", "YARA", tr("Antivirus : règles de détection"),
               tr("Moteur de règles utilisé par les analystes pour reconnaître les familles de logiciels "
                  "malveillants. Inclus dans Mon_AV.exe ; à installer seulement si vous lancez la version Python."),
               "https://pypi.org/project/yara-python/",
               [tr("Version .exe : déjà inclus, rien à faire."),
                tr("Version Python : pip install yara-python, puis relancez."),
                tr("Vos propres règles .yar vont dans prototype-python\\rules.")],
               _yara, optional=config.FROZEN),
    ]


def check_all(items: list[Prereq] | None = None) -> list[Status]:
    out = []
    for p in items or catalog():
        try:
            detail = p.detect()
        except Exception:  # une détection défaillante ne doit jamais casser l'accueil
            detail = None
        out.append(Status(p, detail is not None, detail or ""))
    return out
