# IPC sécurisé `desktop-ui` ↔ `core-engine`

Objectif (CLAUDE.md §5.2) : l'interface tourne **sans** droits administrateur ; tout ce qui exige des droits
passe par le `core-engine` (service SYSTEM) via un canal local authentifié, avec une **liste blanche
d'actions** — jamais d'exécution de commande arbitraire.

```
desktop-ui / UI Tkinter (utilisateur standard)
        │  \\.\pipe\SecuritySuiteAIO.core   (trames JSON préfixées par leur longueur)
        ▼
core-engine (SYSTEM) ── Dispatcher ── liste blanche d'actions ── crates (scanner_yara, network_gateway…)
```

## 1. Transport : Named Pipe Windows

| Mesure | Pourquoi |
|---|---|
| `FILE_FLAG_FIRST_PIPE_INSTANCE` à la création | si un autre processus a déjà pris le nom (usurpation du serveur), le service refuse de démarrer au lieu de partager le nom |
| `PIPE_REJECT_REMOTE_CLIENTS` + ACE de refus `NU` (connexions réseau) | aucun accès depuis une autre machine |
| DACL explicite (SDDL) : `SY` et `BA` accès complet, utilisateurs autorisés lecture/écriture, rien d'autre | le descripteur par défaut d'un tube donne la lecture à « Tout le monde » |
| Authentification du **client** par `ImpersonateNamedPipeClient` → SID du jeton | pas de course sur un PID réutilisé ; refus si le SID n'est pas autorisé |
| Authentification du **serveur** par le client : `GetNamedPipeServerProcessId` → jeton élevé ou SYSTEM | une application non administrateur qui ouvrirait un faux tube du même nom est détectée |
| Trames limitées à 1 Mio, délai de lecture, nombre de clients borné | pas d'épuisement mémoire ni de blocage du service |

Droits des clients : `0x12018b` (lecture / écriture de données, attributs, synchronisation) — surtout PAS
`GENERIC_WRITE`, qui inclut `FILE_CREATE_PIPE_INSTANCE` : un programme utilisateur pourrait sinon créer sa
propre instance du tube et intercepter les clients du service. Les clients ouvrent donc le tube avec
`0x00100183` (un `open()` Python ou un `CreateFile(GENERIC_READ|GENERIC_WRITE)` est refusé). Vérifié par
`core-engine/ipc/tests/e2e.rs::client_rights_cannot_create_pipe_instances`.

Autorisés par défaut : en production `IU` (utilisateurs connectés interactivement) ; en développement et en
test, le seul SID de l'utilisateur courant. Limite du mode développement : le serveur tourne alors sous le
compte de l'utilisateur, qui garde le contrôle total du tube (nécessaire pour créer les instances suivantes) ;
la séparation complète n'existe qu'avec le service SYSTEM. Le mode développement (serveur non élevé accepté par le client)
n'existe que si on le demande explicitement (`allow_unelevated_server=True`).

Unix (plus tard, Linux) : socket de domaine Unix `0600` dans `/run/secsuite/`, `SO_PEERCRED` pour l'identité.

## 2. Protocole

Trame = longueur (u32 little-endian) + JSON UTF-8. Une requête, une réponse, dans l'ordre.

```json
→ {"v": 1, "id": 7, "action": "scanner.scan_file", "params": {"path": "C:\\Users\\a\\Downloads\\x.exe"}}
← {"v": 1, "id": 7, "ok": true, "result": {"verdict": "unknown", "sha256": "…", "source": "signatures", …}}
← {"v": 1, "id": 7, "ok": false, "error": {"code": "invalid_params", "message": "Paramètre inattendu : cmd"}}
```

Première trame obligatoire : `core.hello` (`{"proto": 1, "client": "tkinter"}`). Le serveur répond avec sa
version, le SID authentifié et la liste des actions disponibles. Toute autre trame avant le `hello` est refusée.

Codes d'erreur : `bad_frame`, `too_large`, `unauthenticated`, `unknown_action`, `invalid_params`,
`denied`, `not_found`, `failed`, `busy`.

## 3. Liste blanche d'actions

Chaque action = nom fixe + validation stricte des paramètres (clés attendues seulement, types, chemins
absolus) + gestionnaire Rust. Aucune action ne prend une commande, un script ou un chemin d'exécutable à
lancer. Ajouter une action = l'enregistrer dans `ipc::actions::registry()` ET dans le test qui fige la liste.

Squelette actuel :

| Action | Paramètres | Rôle |
|---|---|---|
| `core.hello` | `proto`, `client` | poignée de main (obligatoire) |
| `core.ping` | — | vivacité, version |
| `scanner.hash_file` | `path` (absolu) | SHA-256 |
| `scanner.scan_file` | `path` (absolu) | analyse (`scanner_yara`, whitelist + exclusions + cache du dossier de données) |

Prochaines actions (migration progressive, une par une, depuis `system/elevated.py`) : kill switch,
blocage d'application, WireGuard, MAC, actions processus, riposte aux menaces. Tant qu'une action n'est pas
servie par le core-engine, l'UI garde le chemin actuel (tâche élevée via UAC).

## 4. Côté UI

- Python (prototype) : `secsuite/ipc/client.py` — `CoreClient.connect()` vérifie le serveur, fait le
  `hello`, puis `call(action, **params)`. Exceptions : `CoreUnavailable` (service absent → repli UAC),
  `CoreRefused` (erreur métier, avec `code`).
- Tauri (plus tard) : même protocole depuis Rust (`ipc::client`).

## 5. Tests

- Rust (`core-engine/ipc`) : trames (limites, JSON invalide), dispatcher (action inconnue, paramètre
  inattendu, chemin relatif, `hello` obligatoire), ACL (SDDL), bout en bout sur un tube au nom unique.
- Python : trames, et bout en bout avec le binaire `secsuite-core` s'il est compilé (sinon test ignoré).
- Le service réel (SYSTEM) se teste en VM : `sc create`, puis l'UI non administrateur.
