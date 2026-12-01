# Security Suite AIO

Suite de cybersécurité tout-en-un : antivirus, coffre-fort de mots de passe, surveillance des fuites,
passerelle VPN/Proxy/Tor, puis protection Ring 0 et Pre-Boot. Cahier des charges : [CLAUDE.md](CLAUDE.md).

## Installation (Windows)

Téléchargez **`SecSuite_install.exe`** depuis la page
[**Releases**](https://github.com/KevVal/SecSuite/releases/latest) et lancez-le (installation dans
`C:\Program Files\SecSuite`). L'application se **met à jour automatiquement** ensuite.

> Les exécutables ne sont pas dans le code source : ils sont publiés en pièces jointes des *Releases*.

## État d'avancement

| Phase | Module | Statut |
|---|---|---|
| 1 | Scanner (whitelist, signatures, YARA, VirusTotal) | ✅ prototype Python |
| 2 | Coffre-fort (Argon2id + AES-256-GCM) | ✅ Python + ✅ Rust (`core-engine/password-vault`) |
| 1 | Quarantaine / suppression, accès fichiers en mode administrateur | ✅ prototype Python |
| 2 | Surveillance identité (mot de passe, e-mail ; carte/NIR vérifiés localement) | ✅ prototype Python |
| 2+ | Vérificateur de sites (phishing clearweb + .onion), guides, « Mon PC » | ✅ prototype Python |
| 3 | Proxy SOCKS5 multi-hop, Tor, WireGuard/OpenVPN, kill switch, pare-feu applicatif | ✅ prototype Python + ✅ Rust (`core-engine/network-gateway`) |
| 3 | Changeur d'adresse MAC (sauvegarde/restauration) | ✅ Rust (`core-engine/nic-mac`) |
| 2+ | Inventaire matériel (HWID) lecture seule + moniteur d'intégrité | ✅ Rust (`core-engine/hardware-inventory`) + Python (`pcinfo`) |
| 4 | Pilote noyau / Pre-Boot | ⏳ bloqué : WDK non installé, tests en VM obligatoires |
| — | Portage Rust (`core-engine`) + UI Tauri (`desktop-ui`) | ⏳ en cours : `password-vault`, `network-gateway`, `nic-mac`, `hardware-inventory` portés |

## Arborescence

```
preboot-env/       Pre-OS lecture seule (Phase 4)
kernel-driver/     Pilote Ring 0 / eBPF (Phase 4)
core-engine/       Service Rust (cible)
desktop-ui/        UI Tauri (cible)
prototype-python/  ← code fonctionnel actuel
docs/              architecture, audit
_archive/          scripts d'origine + ancien coffre-fort (non versionné)
```

Démarrage rapide : voir [prototype-python/README.md](prototype-python/README.md).
