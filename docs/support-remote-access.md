# Support & Assistance IT + Accès distant — architecture et jalons

Document de conception. Deux sujets liés, décidés ensemble le 10/12/2026 :

1. **Alignement UI** : le design du prototype Websim habille l'**UI Tauri locale**
   (`desktop-ui/`). On n'ajoute **ni compte, ni portail cloud** : la promesse « 100 % local,
   sans compte » reste le contrat.
2. **Module Support & Assistance IT** : formulaire de ticket + rapport de diagnostic
   **anonymisé**, chat temps réel, et **accès distant consenti** (pas un RAT silencieux).
   Les écrans Websim « Appareils » et « Analyse à distance » sont réinterprétés **ici**, dans
   le cadre d'un accès distant explicitement autorisé par l'utilisateur.

> Statut : conception. Aucune ligne de code réseau/distant n'est écrite avant les décisions
> **Jalon 0** (§7). La première brique codable sans décision externe est le **rapport de
> diagnostic** (§3.A), 100 % local et hors-ligne.

---

## 1. Principes directeurs (non négociables)

- **Pas de RAT silencieux.** Aucune prise de contrôle ne démarre sans action humaine sur la
  machine assistée. Toute session distante affiche une **bannière permanente** et un **bouton
  d'arrêt d'urgence** qui coupe tout immédiatement.
- **Consentement explicite, par session.** Un **code OTP/PIN** à usage unique est généré sur la
  machine assistée et communiqué hors bande (de vive voix) à l'opérateur. Pas de code = pas de
  session. Le code expire (5 min) et ne vaut que pour **une** session.
- **Deux modes distincts** : **observation seule** (l'opérateur voit, ne pilote pas) et
  **contrôle** (clavier/souris). Le passage observation → contrôle exige une **ré-autorisation**
  sur la machine assistée.
- **Journalisation complète.** Début/fin de session, identité opérateur, mode, et chaque bascule
  observation↔contrôle sont écrits localement (`data_dir/support/sessions/*.jsonl`), visibles par
  l'utilisateur, jamais effaçables par l'opérateur distant.
- **Rapport de diagnostic anonymisé.** Il contient l'état des protections et des anomalies, **jamais** :
  mots de passe, contenu du coffre, fichiers personnels, e-mails, **ni HWID** (cf. règle de
  confidentialité du dépôt). Seule exception déjà en vigueur ailleurs : l'e-mail n'est envoyé
  qu'à HIBP/XposedOrNot, et ce **n'est pas** le cas ici — le rapport ne porte aucun e-mail.
- **Séparation des privilèges maintenue.** L'UI reste non-admin. Toute action système passe par la
  liste blanche `TASKS` (`system/elevated.py`) via UAC. **Aucune tâche n'exécute de commande
  arbitraire** — l'accès distant n'est donc **pas** une tâche élevée « shell ».

---

## 2. Séparation stricte UI / moteur d'audit / actions

Reprend l'architecture existante, sans nouvelle voie de privilège :

| Couche | Rôle | Dans le module Support |
|---|---|---|
| **UI** (Tkinter aujourd'hui, Tauri demain), non-admin | Affiche, demande le consentement, montre la bannière & le bouton stop | Page « Support », dialogues de consentement |
| **Moteur d'audit** (lecture seule) | Produit des faits, ne modifie rien | `support/diagnostic.py` réutilise `health.py`, `prereqs.py`, `status.py`, journaux d'anomalies |
| **Actions** (UAC + sauvegarde + logs) | Uniquement via `TASKS`, chacune validant ses paramètres | Démarrage d'un moteur distant **signé** (Quick Assist / RDP Shadow), jamais un shell |

---

## 3. Module Support & Assistance IT

Nouveau paquet `secsuite/support/` (sans Tk dans la logique, testable), page `ui/pages/support_page.py`.

### A. Rapport de diagnostic anonymisé — `support/diagnostic.py` *(première brique)*

- **Pur, sans Tk, sans réseau, hors-ligne.** Assemble un rapport à partir de sources **déjà
  locales** :
  - État des protections : `system/health.py` (`HealthFacts` → `evaluate_protections`).
  - Composants externes : `system/prereqs.py` (`check_all` — présence Npcap/Tor/WireGuard…,
    **pas** les clés API, juste « configuré oui/non »).
  - Version de l'OS (édition + build, via les lectures déjà faites par `sandbox.requirements`
    / `pcinfo`), version de la suite (`version.__version__`).
  - Anomalies récentes : compteurs/étiquettes des alertes (menaces actives, comportement,
    FIM), **sans chemins personnels** — seulement le type et la gravité.
- **Liste d'autorisation de champs (allow-list), pas de masquage a posteriori.** Le rapport se
  construit en n'ajoutant **que** des champs explicitement autorisés (dataclass figée + test).
  Tout le reste est exclu par construction. Interdits testés : mot de passe, chemin sous le profil
  utilisateur, e-mail, numéro de série / HWID, nom de machine, IP publique.
- **Sortie** : JSON + rendu lisible ; l'utilisateur **voit le contenu exact avant** tout envoi, et
  l'envoi est manuel (copier / joindre au ticket). Aucune transmission automatique.
- **Point d'entrée UI** : bouton « Générer un rapport de diagnostic » dans « Santé de la suite »
  et dans la page Support. Invite de risque `support_report` (faible) avant génération d'un rapport
  destiné à être partagé.

### B. Formulaire de ticket

- Champs : catégorie, description libre, **case à cocher** « joindre le rapport de diagnostic »
  (désactivée par défaut, aperçu obligatoire).
- Transport : à décider en Jalon 0 (e-mail `mailto:` local sans backend, **ou** POST vers le hub
  §4 si on l'héberge). Le mode sans backend (`mailto:` + rapport en pièce jointe) ne demande
  **aucune** décision d'hébergement et peut servir de v1.

### C. Chat temps réel

- **WebSocket sur TLS (WSS)** vers le hub (§4). Indicateur de disponibilité opérateur.
- Côté client : un seul canal sortant, pas d'écoute entrante (aucun port ouvert sur la machine
  assistée). Messages chiffrés en transit (TLS) ; **pas** de données perso dedans par conception
  (le chat sert la coordination, pas le transfert de secrets).
- Dépendance : nécessite le hub → **Jalon 2**, pas avant la décision d'hébergement.

### D. Accès distant — **enveloppe autour d'un moteur signé** (Option B retenue)

On **n'écrit pas** de pile WebRTC/capture d'écran maison. On **pilote un moteur de bureau distant
déjà signé et présent sous Windows** :

- **Quick Assist** (Windows 10/11) ou **RDP Shadow** (`mstsc /shadow`) selon disponibilité
  d'édition — diagnostic de prérequis façon `sandbox.requirements()`.
- Le module Support **orchestre** le consentement et la journalisation **autour** du moteur :
  1. L'utilisateur clique « Autoriser une assistance » → génération **OTP** locale + affichage.
  2. La bannière permanente + bouton stop s'arment.
  3. Le lancement du moteur signé se fait via une **tâche élevée dédiée** (`support-remote`) à
     **commande fixe** (exécutable système connu, chemin absolu validé, **aucun paramètre
     arbitraire**) — même modèle que la tâche `enable-sandbox` (dism, commande fixe).
  4. Fin de session / bouton stop → arrêt du moteur + clôture du journal.
- Mode **observation seule** vs **contrôle** : porté par les options du moteur choisi (RDP Shadow
  a un mode `control`/view-only). Le passage au contrôle = ré-autorisation locale.
- **Ce qu'on ne fait pas** : pas de démarrage sans présence locale, pas de persistance, pas de
  service qui écoute, pas de reconnexion automatique, pas d'installation d'un pilote d'affichage.

---

## 4. Le hub (serveur) — à concevoir entièrement

Nécessaire **uniquement** pour le chat temps réel (C) et, éventuellement, l'appairage opérateur.
**Pas** nécessaire pour A (diagnostic, local) ni B (accès distant via moteur Windows, qui a son
propre canal).

- **Pile proposée** : Rust (`axum` + `tokio-tungstenite`), **WSS/TLS obligatoire**.
- **Rôle minimal** : relais de présence opérateur + salon de chat par ticket. **Zéro** stockage de
  données perso ; messages éphémères (pas de persistance longue), rétention à décider (§7).
- **Pas d'auth par compte utilisateur final** (fidèle au « sans compte ») : appairage par
  identifiant de ticket + OTP court-vécu.
- **Isolation** : le hub ne peut **jamais** déclencher une action sur la machine assistée ; il ne
  fait que transporter du texte. Toute prise de contrôle reste gouvernée par §3.D côté client.

---

## 5. Refonte UI Tauri — mapping du design Websim

Le design (`style.css` : thème sombre, variables `--accent/--accent2`, composants cartes/chips/
switch) alimente `desktop-ui/` selon `desktop-ui/MIGRATION.md`. Correspondance des écrans Websim :

| Écran Websim | Devient, dans l'UI locale |
|---|---|
| Landing (6 modules, outil fuite, générateur) | Argument produit — déjà couvert par les vraies pages |
| Tableau de bord | Accueil (état moteur + `status.py`/`health.py`) |
| Résultats d'analyse | Page Historique (`scanner/history.py`) |
| Paramètres AV (planif, temps réel, exclusions) | Pages Planification / Protection temps réel / Exclusions |
| Coffre-fort | Page Coffre (local, **pas** « secrets via navigateur ») |
| **Appareils / Analyse à distance** | **Page Support** (§3) — accès distant consenti |
| **Login / Mon compte / Licence** | **Supprimés** (sans compte ; licence liée à la machine) |

CSP stricte, capacités `core:default` seulement, commandes Rust = relais IPC (règles
`desktop-ui` du dépôt). Les catalogues i18n restent la source unique du prototype (7 langues).

---

## 6. Contraintes de sécurité (récapitulatif, à respecter dans tout le module)

- Rapport anonymisé : **allow-list** de champs, jamais mdp / fichiers perso / e-mail / **HWID** /
  nom de machine. Aperçu avant tout partage. Envoi manuel.
- Accès distant : consentement + OTP par session, bannière + bouton stop permanents, observation
  vs contrôle avec ré-autorisation, journalisation locale inaltérable.
- Pas de tâche élevée « commande arbitraire » : `support-remote` a une **commande fixe**,
  paramètres validés, et doit entrer dans `test_whitelist_is_closed` (mise à jour consciente).
- Toute nouvelle bascule (autoriser l'assistance, démarrer le chat) a son entrée dans `ui/risk.py`
  (`RISKS`), renforcée sur réseau public.
- Chat : TLS obligatoire, aucun port entrant ouvert côté client, aucune donnée perso par
  conception.
- Tests : moteur distant **jamais** réellement piloté en test (runner factice, comme le pare-feu /
  netsh) ; diagnostic testé sur faits fabriqués ; serveur de chat testé sur boucle locale.

---

## 7. Décisions requises — **Jalon 0** (bloquent C et D en production)

1. **Hébergement du hub** : service managé (coût, RGPD) **ou** rester sans backend (ticket par
   `mailto:`, chat reporté) ? Sans décision, on livre A + un ticket `mailto:` qui ne dépend de
   rien.
2. **Rétention / RGPD** : durée de vie des messages de chat et des tickets, mentions légales,
   responsable de traitement. Nécessaire **avant** d'exposer le hub.
3. **Certificat de signature de code** : nécessaire pour signer `secsuite-core` / l'installeur et
   pour que la tâche `support-remote` soit perçue comme fiable. Impacte aussi la limite connue
   `verify_signature` (Authenticode embarqué uniquement).

---

## 8. Plan par jalons

- **Jalon 1 — Diagnostic local (aucune décision externe).**
  `support/diagnostic.py` (allow-list, pur, testé) + bouton dans « Santé de la suite » + page
  Support (lecture seule) + formulaire de ticket en mode `mailto:` + rapport en aperçu. Invite de
  risque `support_report`. 7 langues. Tests d'allow-list (champs interdits).
- **Jalon 2 — Chat (après décision §7.1/§7.2).**
  Hub Rust `axum`/WSS, client chat, indicateur de présence opérateur. Tests boucle locale.
- **Jalon 3 — Accès distant consenti (après décision §7.3).**
  Enveloppe Quick Assist / RDP Shadow : OTP, bannière + bouton stop, modes observation/contrôle,
  journal inaltérable, tâche élevée `support-remote` à commande fixe. Runner factice en test.
- **Jalon 4 — Refonte UI Tauri.**
  Portage page par page du design Websim selon `desktop-ui/MIGRATION.md` ; suppression des écrans
  compte/licence ; page Support intégrée.

Ordre recommandé : **1 → 4 → 2 → 3** (livrer la valeur locale et le nouveau look d'abord ; le chat
et l'accès distant attendent les décisions Jalon 0).
