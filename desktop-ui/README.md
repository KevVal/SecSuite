# desktop-ui — Interface principale (Tauri 2 + React/TypeScript)

Tourne **sans** droits administrateur et ne parle qu'au `core-engine` via IPC (`docs/ipc.md`).
L'interface Tkinter du prototype (`prototype-python/secsuite/ui/`) reste l'interface complète tant que les pages
ne sont pas migrées : voir [MIGRATION.md](MIGRATION.md).

Statut : squelette + page **Accueil** (état du moteur de protection via IPC).

## Structure

```
desktop-ui/
├── src/              React : App (barre latérale), pages/, i18n.ts (catalogues partagés), core.ts (commandes Tauri)
├── src-tauri/        Rust : commandes qui relaient au core-engine (crate ../../core-engine/ipc), config, capacités
└── MIGRATION.md      correspondance des 12 pages Tkinter et ordre de migration
```

## Sécurité

- CSP stricte (`tauri.conf.json`) : pas de script ni de style en ligne, pas de ressource externe.
- Capacités minimales (`src-tauri/capabilities/default.json`) : `core:default` seulement, aucun plugin shell / fs / http.
- Les commandes Rust n'exécutent rien elles-mêmes : elles appellent le service par le tube sécurisé, qui vérifie
  l'utilisateur et sa liste blanche d'actions. Le client refuse un serveur non élevé (sauf en développement, voir
  ci-dessous).
- Installation par utilisateur (NSIS `currentUser`), manifeste `asInvoker` : jamais d'élévation.

## Développer

```
npm install
npm test                    # vitest : i18n (chaque texte traduit dans les 7 langues), état du moteur, liste des pages
npm run tauri dev           # interface + rechargement à chaud
cd src-tauri && cargo test  # commandes Rust (dont un échange réel avec un serveur IPC de test)
```

Pour voir l'Accueil « connecté » sans installer le service : lancer un serveur de développement puis l'interface
avec les deux variables (prises en compte en version debug UNIQUEMENT, ignorées en release) :

```
cd ../core-engine && cargo run -p ipc --bin secsuite-core -- --dev --pipe \\.\pipe\SecuritySuiteAIO.dev
set SECSUITE_CORE_DEV=1
set SECSUITE_CORE_PIPE=\\.\pipe\SecuritySuiteAIO.dev
npm run tauri dev
```
