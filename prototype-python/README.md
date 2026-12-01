# prototype-python — Prototype fonctionnel

Version Python des modules de Phase 1 et 2, en attendant le `core-engine` Rust.

```
secsuite/
├── config.py        # dossier de données (%APPDATA%), lecture du .env
├── scanner/         # ≈ core-engine/scanner-yara   : whitelist, SHA-256, YARA, VirusTotal
├── vault/           # ≈ core-engine/password-vault : Argon2id + AES-256-GCM, migration, robustesse
├── darkweb/         # ≈ core-engine/darkweb-monitor: HIBP k-Anonymity, e-mail (XposedOrNot/HIBP), carte/NIR locaux
├── quarantine/      # quarantaine chiffrée, restauration, suppression
├── system/          # API Windows : élévation UAC, SeBackupPrivilege, ouverture/suppression robuste
├── webcheck/        # sites fiables / arnaques : flux OpenPhish + Phishing.Database, heuristiques, .onion v3
├── network/         # ≈ core-engine/network-gateway : SOCKS5 multi-hop, Tor, VPN, kill switch, pare-feu
├── pcinfo/          # Mon PC : inventaire/HWID (CIM), capteurs (psutil, PDH, nvidia-smi, LHM), processus
├── guides/          # contenu des guides pratiques
├── ui/              # ≈ desktop-ui                  : interface Tkinter
│   ├── theme.py     #   palette, polices, icônes (Segoe Fluent Icons)
│   ├── widgets.py   #   menu latéral, cartes, bouclier, dialogues, notifications
│   ├── state.py     #   état partagé (coffre déverrouillé, dernière analyse)
│   └── pages/       #   accueil, antivirus, coffre-fort, identité, réseau, paramètres
└── cli.py           # ligne de commande
rules/               # règles YARA (*.yar)
tests/               # tests unitaires (unittest)
```

## Installation

```powershell
cd prototype-python
python -m pip install -r requirements.txt
```

## Utilisation

```powershell
python run_gui.py                              # interface graphique
python -m secsuite scan C:\chemin\fichier.exe  # scan (VirusTotal si VT_API_KEY dans ..\.env)
python -m secsuite scan C:\dossier --offline
python -m secsuite whitelist add-hash <sha256>
python -m secsuite vault add | list [--show] | generate
python -m secsuite darkweb
python -m secsuite migrate-legacy              # importe _archive/legacy-data/coffre_fort.dat
python -m secsuite mac list                    # cartes réseau + MAC actuelle / origine / usine
python -m secsuite mac set "Wi-Fi" random      # change la MAC (sauvegarde auto, administrateur)
python -m secsuite mac restore "Wi-Fi"         # restaure l'adresse d'origine
python -m secsuite mac restore-all
```

## Tests

```powershell
python -m unittest discover -s tests -v
```

## Construire `Mon_AV.exe` (exe unique)

```powershell
python -m pip install pyinstaller
python -m PyInstaller Mon_AV.spec --noconfirm --clean
```

Produit `dist\Mon_AV.exe` : un exécutable unique, sans console, regroupant toutes les
fonctionnalités de l'interface (antivirus, coffre-fort, identité, sites web, réseau & VPN,
**changeur d'adresse MAC**, Mon PC, guides, paramètres).

L'exe tourne **sans droits administrateur** et s'élève à la demande (menu latéral →
« Relancer en administrateur »), requis pour le changeur de MAC, le kill switch et le
pare-feu. Les règles YARA et les traductions sont embarquées ; les données utilisateur
restent dans `%APPDATA%\SecuritySuiteAIO`.
