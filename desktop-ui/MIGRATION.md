# Migration Tkinter → Tauri (sans big-bang)

Principe : les deux interfaces coexistent. Une page n'est retirée de Tkinter qu'une fois **à parité** dans Tauri
(mêmes fonctions, mêmes textes traduits, mêmes garde-fous). L'interface Tauri ne tourne JAMAIS en administrateur :
ce qui exige des droits passe par le core-engine (IPC, `docs/ipc.md`) ; ce qui n'en exige pas peut appeler un crate
Rust directement dans le processus de l'interface.

## Correspondance des pages

Même liste et même ordre que `prototype-python/secsuite/ui/app.py` (`NAV`) — vérifié par `src/ui.test.ts`.

| # | Page (clé) | Module(s) Python | Exécution côté Tauri | Actions IPC nécessaires | Statut |
|---|---|---|---|---|---|
| 1 | Accueil (`home`) | `ui/pages/home.py`, `ui/status.py` | interface + IPC | `core.hello`, `core.ping` (+ état des modules) | ✅ première version (état du moteur) |
| 2 | Guides (`guides`) | `guides/` | interface (contenu `hardware.json` généré par `python -m secsuite.guides.export_json`) ; **schéma « Composants du PC » = rendu 2D/3D WebGL (Three.js), bascule 2D/3D, étiquettes flottantes cliquables** (remplace le Canvas Tkinter) | — | ✅ première version (schéma 3D + fiches ; « Dans votre PC » attend le crate `hardware-inventory`) |
| 3 | Paramètres (`settings`) | `ui/pages/settings.py`, `system/autostart.py` | interface ; démarrage auto HKCU sans droits | `core.autostart_admin` (option « toujours administrateur ») | à faire (étape 3) |
| 4 | Coffre-fort (`vault`) | `vault/` | interface — crate `password-vault` (déjà en Rust, format v1 identique) | — (données de l'utilisateur, aucun droit) | à faire (étape 4) |
| 5 | Identité (`identity`) | `darkweb/` | interface (HTTPS, e-mail seulement : règles de confidentialité inchangées) | — | à faire |
| 6 | Sites web (`web`) | `webcheck/` | interface (listes publiques, ~150 Mo : chargement en arrière-plan) | — | à faire |
| 7 | Antivirus (`scan`) | `scanner/` | IPC — crate `scanner-yara` dans le service | `scanner.scan_file` ✅, `scanner.scan_paths` + événements de progression, `whitelist.*`, `exclusions.*` | à faire |
| 8 | Quarantaine (`quarantine`) | `quarantine/` | IPC (déplacement / chiffrement de fichiers protégés) | `quarantine.add/restore/delete/list` | à faire |
| 9 | Mon PC (`pc`) | `pcinfo/` | inventaire : crate `hardware-inventory` ; actions processus : IPC | `process.*` (mêmes refus que `procactions.py` : csrss, lsass… jamais) | à faire |
| 10 | Réseau & VPN (`network`) | `network/` | IPC — crates `network-gateway`, `nic-mac` | `killswitch.*`, `vpn.*`, `mac.*`, `firewall.block/unblock` | à faire |
| 11 | Menaces actives (`threat`) | `network/threat.py` | IPC (capture Npcap dans le service) | `threat.status/respond` + événements | à faire |
| 12 | Analyse du trafic (`traffic`) | `network/capture/` | IPC + flux de paquets | `capture.*` + flux | à faire (la plus lourde) |

## Ordre retenu

Du plus simple au plus sensible : pages sans droits d'abord (2 à 6), puis celles qui passent par le service (7 à 12).
Pour chaque page servie par le core-engine, la migration de l'action IPC se fait AVANT la page : l'action est ajoutée
au service (liste blanche + tests), branchée dans Tkinter à la place de la tâche UAC (`system/elevated.py`, repli UAC
si `CoreUnavailable`), puis seulement la page Tauri est écrite.

## Ce qu'il manque au protocole IPC

- **Événements** (progression d'une analyse, alerte de menace, état du kill switch) : trames serveur → client non
  sollicitées, ou interrogation `job.status`. À décider avant l'Antivirus.
- **Service Windows** : `secsuite-core` tourne pour l'instant en console ; enveloppe service (SCM) + installation.

## Règles communes

- Textes : `tr("texte français")` avec les catalogues de `prototype-python/secsuite/i18n/locales` (source unique) ;
  `src/ui.test.ts` échoue si un texte n'est pas traduit dans les 7 langues.
- Pas de style en ligne ni de script externe (CSP stricte) ; pas de plugin Tauri shell / fs / http sans revue.
- Mêmes invites de risque que `ui/risk.py` avant chaque bascule, mêmes bascules vert / rouge.
