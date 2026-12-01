# scanner-yara

Moteur d'analyse de fichiers (Phase 1) — portage de `prototype-python/secsuite/scanner/`
(`engine.py`, `whitelist.py`, `exclusions.py`, `cache.py`, `batch.py`).

## Ce qui est porté

| Rust | Python | Rôle |
|---|---|---|
| `Scanner::scan_file` | `Scanner.scan_file` | ordre de décision : whitelist chemin → SHA-256 (ou cache) → whitelist empreinte → blocklist → règles |
| `Whitelist` | `whitelist.py` | `whitelist.json` (`sha256`, `paths`) |
| `Exclusions` | `exclusions.py` | `scan-exclusions.json` (`folders`, `patterns`), exclusions intégrées (quarantaine) |
| `ScanCache` | `cache.py` | `scan-cache.json` version 1 |
| `FileStamp` / `stamp()` | `os.stat` | taille, `mtime_ns`, n° de fichier NTFS — mêmes valeurs que Python |
| `iter_files` | `batch.iter_files` | parcours élagué, sans liens ni jonctions |
| `scan_many` | `batch.scan_many` | parallèle borné (≤ 4 fils), arrêt au fichier près |
| `fnmatch` | `fnmatch.fnmatch` (Windows) | motifs `*`, `?`, `[a-z]`, `[!…]` |
| `RuleEngine` + `yara::YaraRules` (feature `yara`) | `yara-python` | un espace de noms par fichier de règles |
| `rules_fingerprint` | `engine.rules_fingerprint` | invalide le cache quand les règles changent |

Verdicts et sources sont les mêmes chaînes que le prototype (`"whitelisted"`, `"whitelist:sha256"`,
`"yara+signatures"`…). Les détails restent en français : l'interface les traduit à l'affichage.

## Compatibilité Python ↔ Rust

`tests/compat.rs` relit des fichiers écrits par Python (`tests/fixtures/python_*.json`, tables
`fnmatch_cases.json`, `norm_cases.json`, `exclusion_cases.json`, `rules_fingerprint.txt`) et écrit
`rust_*.json`, relus par `prototype-python/tests/test_scanner.py` (`RustCompatTests`).
Pour régénérer les fixtures Python après un changement de format (depuis `core-engine/scanner-yara`) :
`python tests/gen_fixtures.py ../../prototype-python tests/fixtures`, puis `cargo test -p scanner_yara`
(réécrit aussi les `rust_*.json`).

Vérification sur fichiers réels : `cargo run -p scanner_yara --example scan -- --stamp <fichiers>` donne les mêmes
(taille, mtime_ns, ino) que `os.stat` ; un `scan-cache.json` écrit par Python est repris par Rust sans relecture.

## Ce qui reste côté Python (temporairement)

- **VirusTotal** (`virustotal.py`) : client réseau à porter avec l'IPC (la clé reste dans `.env`, jamais dans le
  core-engine sans canal sécurisé). Sans YARA ni VirusTotal, le verdict Rust est `unknown`, jamais `clean`.
- **Analyse approfondie** (`deep.py`, `pe.py`) : archives, macros, PE, signature Authenticode (WinVerifyTrust).
- **Quarantaine** (`quarantine/`) et **progression** (`batch.Progress`, calcul d'affichage côté UI).
- **Fichiers verrouillés en exclusivité** : verdict `locked` ; seul le minifilter (phase 4) les lira.

## Build et tests

```
cargo test -p scanner_yara                    # moteur factice : rapide
cargo test -p scanner_yara --features yara    # vrai moteur yara-x (premier build long : plusieurs minutes)
```

Note : le profil release est en `panic = "abort"` ; la protection « un plantage sur un fichier n'arrête pas
l'analyse » de `scan_many` ne vaut donc qu'en profil debug / test.
