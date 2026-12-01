# core-engine — Service principal (Rust)

Service en arrière-plan (droits SYSTEM/root). Expose une API IPC (Named Pipe avec ACL / Unix socket)
à `desktop-ui`, qui tourne, lui, sans privilèges.

| Module | Phase | Équivalent prototype Python (déjà fonctionnel) |
|---|---|---|
| `platform/` | — | crate partagé : `data_dir`, journal, horodatage, aléa CNG, exécution de commandes |
| `scanner-yara/` | 1 | ✅ **porté en Rust** (whitelist, exclusions, cache, SHA-256, YARA via yara-x) — VirusTotal et analyse approfondie restent côté Python |
| `password-vault/` | 2 | ✅ **porté en Rust** (compatible avec `prototype-python/secsuite/vault/`) |
| `darkweb-monitor/` | 2 | `prototype-python/secsuite/darkweb/` |
| `network-gateway/` | 3 | ✅ **porté en Rust** (proxy/Tor/WireGuard/kill switch) — cf. `prototype-python/secsuite/network/` |
| `nic-mac/` | 3 | changeur d'adresse MAC + sauvegarde/restauration (nouveau, porté depuis MacVault) |
| `ipc/` | — | canal sécurisé UI ↔ service (Named Pipe + ACL, liste blanche d'actions) + binaire `secsuite-core` — cf. `docs/ipc.md` |
| `hardware-inventory/` | 2+ | inventaire HWID lecture seule + moniteur d'intégrité — cf. `prototype-python/secsuite/pcinfo/` |

Statut : workspace Cargo en place ; `password-vault`, `network-gateway`, `nic-mac`, `hardware-inventory` et
`scanner-yara` portés en Rust. Build/tests : `cargo test` depuis ce dossier.

Ces crates n'exposent que la **logique** (pas d'interface graphique) : `desktop-ui`, ou l'IPC du
`core-engine`, les appellera. `network-gateway`, `nic-mac` et `hardware-inventory` écrivent dans le
registre / le pare-feu et requièrent donc les droits administrateur à l'exécution ; ils stockent leurs
données de travail sous `%APPDATA%\SecuritySuiteAIO\` (conventions de `secsuite/config.py`).

Le portage du coffre-fort reprend **le même format de fichier** (voir `docs/architecture.md`)
afin que les coffres créés par le prototype restent lisibles.
