# Architecture — état réel et décisions

## Vue d'ensemble

```
desktop-ui (sans privilèges) ──IPC (Named Pipe ACL / Unix socket)──► core-engine (SYSTEM/root)
                                                                        │
                                          ┌─────────────────────────────┼──────────────────────┐
                                    scanner-yara              password-vault          network-gateway
                                          ▲                                            darkweb-monitor
                                          │ cache whitelist (mémoire partagée)
                                    kernel-driver (Ring 0)  ◄── preboot-env (avant l'OS, lecture seule)
```

Aujourd'hui, seul `prototype-python/` contient du code exécutable. Il reproduit les modules
`scanner-yara`, `password-vault` et `darkweb-monitor` avec les mêmes découpages et règles,
pour valider les fonctionnalités avant le portage en Rust.

## Format du coffre-fort (v1) — contrat à conserver lors du portage Rust

Fichier JSON unique (`%APPDATA%\SecuritySuiteAIO\vault.json`) :

```json
{
  "format": "secsuite-vault",
  "version": 1,
  "kdf": { "name": "argon2id", "iterations": 3, "memory_cost": 65536, "lanes": 4, "salt": "<b64 16 o>" },
  "cipher": { "name": "aes-256-gcm" },
  "nonce": "<b64 12 o, nouveau à chaque sauvegarde>",
  "ciphertext": "<b64 : AES-GCM(clé, JSON {entries:{site:{user,password,note,url,favorite,reprompt}}, cards:{libellé:{holder,number,expiry,cvv,note,favorite,reprompt}}, notes:{titre:{content,favorite,reprompt,updated}}})>"
}
```

- Clé = Argon2id(mot de passe maître, sel, paramètres ci-dessus), 32 octets. `memory_cost` est en KiB.
- AAD = JSON canonique (`sort_keys`, séparateurs compacts) des champs `format`, `version`, `kdf`, `cipher`.
  → toute modification de l'en-tête (ex. affaiblir les paramètres KDF) est détectée.
- Le sel est stocké dans le fichier (plus de `sel.dat` séparé).
- `cards` est optionnel à la lecture (coffres antérieurs) ; Python et Rust le réécrivent toujours. Numéro sans espaces, expiration `MM/AA`, validation Luhn.
- `notes` et les champs `url`, `favorite`, `reprompt`, `updated` sont optionnels à la lecture (valeurs par défaut : vide / `false`) ; Python et Rust les réécrivent toujours. Les champs inconnus sont ignorés à la lecture (Python) — ne pas en ajouter sans mettre à jour les deux implémentations, sinon Rust les perdrait à la réécriture.
- `reprompt` (« mot de passe du coffre-fort requis ») est un contrôle d'interface : le contenu reste chiffré avec la même clé que le reste du coffre. La vérification re-dérive Argon2id et compare en temps constant (`Vault.verify_master` / `Vault::verify_master`).
- Fixtures croisées : `python_v1.json` (format d'origine), `python_v1_notes.json` (avec notes et options), `rust_v1.json` (écrit par `cargo run --example write_fixture`).
- Écriture atomique (fichier temporaire + `os.replace`).

## Import depuis d'autres gestionnaires (`secsuite/vault/importers.py`)

Norton Password Manager, KeePassXC/KeePass, NordPass, Bitwarden (CSV + JSON non chiffré), LastPass, 1Password, Dashlane, Proton Pass, Chrome/Edge/Brave, Firefox, et tout CSV aux colonnes usuelles (`,` `;` ou tabulation, UTF-8/UTF-16/cp1252).
- La ligne d'en-tête est recherchée dans les 15 premières lignes (Norton la précède d'un bloc de métadonnées) ; les colonnes sont associées par nom, jamais par position.
- Classement par ligne : type déclaré, puis contenu (numéro valide au contrôle de Luhn → carte). Corbeille KeePass, dossiers et identités ignorés.
- Garde-fou : un numéro de carte n'est jamais laissé dans un champ affiché en clair (titre, identifiant, URL, titulaire) : il y est masqué (`•••• 1234`) et la valeur d'origine est conservée dans la note chiffrée.
- Fusion : jamais d'écrasement ; doublons exacts ignorés ; homonymes suffixés (`Darty (b@x.fr)`).

## Logos des sites (`secsuite/vault/favicons.py`)

Opt-in. Le logo est demandé **directement au site** (page d'accueil puis `/favicon.ico`), jamais à un service tiers (Google S2, DuckDuckGo) qui recevrait la liste des comptes. Seul le domaine est utilisé ; IP, réseaux locaux et redirections non HTTPS sont refusés ; images décodées par Pillow avec limites de taille. Cache : `%APPDATA%\SecuritySuiteAIO\logos\<sha256(domaine)>.png`, échecs mémorisés 7 jours. Sans logo : monogramme coloré.

## Ordre de décision du scanner (CLAUDE.md §5.3)

1. Whitelist par chemin → aucune lecture du fichier
2. SHA-256
3. Whitelist par empreinte
4. Blocklist de signatures SHA-256
5. Règles YARA (`prototype-python/rules/*.yar`)
6. VirusTotal (recherche par empreinte uniquement, aucun envoi de fichier)

Sans couche 5 ni 6, le verdict est `unknown`, jamais `clean`.

## Écarts connus vs CLAUDE.md (à traiter)

| Exigence | Statut |
|---|---|
| Rust pour core-engine | En cours : `password-vault`, `network-gateway`, `nic-mac`, `hardware-inventory`, `scanner-yara`, `ipc` portés (workspace `core-engine/`) |
| IPC sécurisé UI ↔ engine | Squelette fonctionnel (`core-engine/ipc`, binaire `secsuite-core`, client `secsuite/ipc`) — voir `docs/ipc.md` ; l'UI Tkinter n'y passe pas encore (tâches élevées UAC en attendant) |
| Whitelist Authenticode | Non implémenté (WinVerifyTrust n'est utilisé que par l'analyse approfondie pour abaisser la gravité) |
| Mode Zéro Confiance | Non implémenté |
| Heuristique comportementale | Non implémenté (nécessite kernel-driver) |
| Quarantaine | Prototype Python (`secsuite/quarantine/`, fichiers chiffrés et restaurables) ; pas encore en Rust |
