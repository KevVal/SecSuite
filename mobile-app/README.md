# Security Suite AIO — application mobile compagnon (2FA)

> **État : amorce (structure).** Ce dossier pose les bases d'une application mobile **Android / iOS** compagnon
> du gestionnaire 2FA du bureau. Il n'est pas encore une application finie : la logique TOTP est fonctionnelle,
> l'UI est minimale, et les projets natifs (Android Studio / Xcode) sont générés par la CLI Tauri (voir plus bas).

## Pourquoi Tauri 2

Le bureau (`desktop-ui/`) est déjà en **Tauri 2 + React 19 + Vite + TypeScript**. Tauri 2 sait cibler **Android
et iOS** avec le même code web, d'où le même socle ici. Le cœur 2FA (TOTP RFC 6238) est réécrit en TypeScript
dans `src/totp.ts` et produit **exactement les mêmes codes** que le moteur Python du bureau
(`prototype-python/secsuite/twofa/totp.py`) — vecteurs RFC 6238 vérifiés des deux côtés.

## Fonctionnement cible

- Importer un compte 2FA en **scannant le QR `otpauth://`** affiché par l'app bureau (page 2FA → « Afficher le
  QR »), ou en collant l'URI / la clé.
- Afficher les codes à 6 chiffres avec le décompte de 30 s, comme Google Authenticator.
- Stockage **local et chiffré** sur l'appareil (Keystore Android / Keychain iOS via un plugin de stockage sécurisé).
  Les secrets ne quittent jamais le téléphone ; aucune synchronisation cloud.

## Prérequis

- Node 18+, Rust (stable), et la CLI Tauri : `npm i -g @tauri-apps/cli`
- **Android** : Android Studio + SDK/NDK, variables `ANDROID_HOME` et `NDK_HOME`.
- **iOS** (macOS uniquement) : Xcode + outils en ligne de commande.

## Démarrer

```bash
cd mobile-app
npm install

# Web (aperçu rapide de l'UI dans le navigateur)
npm run dev

# Générer les projets natifs (une seule fois)
npm run tauri android init
npm run tauri ios init         # macOS uniquement

# Lancer sur un appareil / émulateur
npm run tauri android dev
npm run tauri ios dev          # macOS uniquement

# Construire les paquets (APK/AAB, IPA)
npm run tauri android build
npm run tauri ios build
```

## À faire (feuille de route)

- [ ] Scanner de QR via la caméra (plugin `tauri-plugin-barcode-scanner`).
- [ ] Stockage chiffré réel (plugin de stockage sécurisé, dérivation Argon2id comme le bureau).
- [ ] Verrouillage biométrique (empreinte / Face ID).
- [ ] Icône et écran de démarrage.

## Sécurité

Même principe que le bureau : secrets chiffrés localement, jamais transmis. Le code source de ce dossier ne
contient **aucun** secret réel ; les exemples utilisent les vecteurs de test publics de la RFC 6238.
