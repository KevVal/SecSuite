# Installeur et mises à jour automatiques

Ce document explique comment **distribuer** Security Suite AIO et comment les utilisateurs **reçoivent
automatiquement** tes mises à jour. Le système est volontairement **sécurisé** : seule une mise à jour **signée
avec ta clé privée** est acceptée par les installations existantes.

## 1. L'installeur `SecSuite_install.exe`

- Construit avec `prototype-python/installer/SecSuite_install.spec` (il **embarque** `Mon_AV.exe`).
- À l'exécution, il demande l'élévation (UAC) et installe dans **`C:\Program Files\SecSuite`**, crée les
  raccourcis **Menu Démarrer** et **Bureau**, et enregistre l'entrée **« Ajouter/Supprimer des programmes »**
  (désinstallation via `SecSuite_uninstall.exe /uninstall`).

### Construire l'installeur

```bash
cd prototype-python
python -m PyInstaller Mon_AV.spec --noconfirm --clean            # 1) construit l'app -> dist/Mon_AV.exe
python -m PyInstaller installer/SecSuite_install.spec --noconfirm --clean   # 2) construit l'installeur
# -> dist/SecSuite_install.exe (à partager)
```

## 2. Le système de mise à jour (modèle « pull » + signature)

Chaque installation interroge un **manifeste JSON** (`latest.json`) que **tu publies**. Le manifeste annonce la
dernière version, l'URL de l'exécutable, son empreinte **SHA-256** et une **signature Ed25519**. L'app :

1. télécharge le manifeste ;
2. **vérifie la signature** avec la clé **publique** embarquée (une mise à jour non signée par **ta** clé privée
   est refusée) ;
3. si une version plus récente est annoncée, télécharge l'exe et **vérifie son SHA-256** ;
4. remplace l'exe et relance.

Rien n'est téléchargé chez les utilisateurs **tant que tu n'as pas déployé** (c.-à-d. mis à jour le manifeste).

### Avec GitHub Releases (automatisé — recommandé pour « tous les PC »)

Le bouton **« Déployer »** peut **téléverser tout seul** sur GitHub, et les installations tirent depuis la
dernière release. Mise en place :

1. **Crée un dépôt GitHub** (il peut être public ou privé si les releases sont accessibles) — ex. `emili/secsuite`.
2. **Renseigne le dépôt** dans `secsuite/updater/settings.py` :
   ```python
   GITHUB_REPO = "emili/secsuite"   # ou variable d'environnement SECSUITE_GITHUB_REPO
   ```
   Dès que c'est défini, les URLs de mise à jour pointent vers
   `https://github.com/emili/secsuite/releases/latest/download/…` (figé dans l'app distribuée).
3. **Colle ta clé PUBLIQUE** dans `PUBLIC_KEY` (voir la génération de clés ci-dessous).
4. **Crée un jeton d'accès** GitHub (*Settings → Developer settings → Personal access tokens*) avec le droit
   **Contents : Read and write** sur ce dépôt. Dans l'app : **Mises à jour → Déploiement → Jeton d'accès GitHub**
   → colle-le → « Enregistrer le jeton » (il reste **local**, jamais dans l'app distribuée).
5. **Reconstruis** l'app (`SecSuite.exe`) et l'installeur, puis distribue `SecSuite_install.exe`.

**Publier (tous les PC se mettent à jour) :** incrémente `secsuite/version.py`, reconstruis `SecSuite.exe`, puis
**Mises à jour → Déployer** (nouvelle version + nouveautés). L'app signe, crée la release `v<version>` et y
**téléverse** le manifeste + l'exe. Les installations la détectent et s'installent automatiquement.

### Mise en place (une seule fois)

1. **Génère ta paire de clés** (garde la privée secrète) :
   ```bash
   cd prototype-python
   python tools/gen_update_keys.py
   # -> écrit la clé PRIVÉE dans %APPDATA%\SecuritySuiteAIO\update_signing_key.pem
   # -> affiche la clé PUBLIQUE (base64)
   ```
2. **Renseigne `secsuite/updater/settings.py`** (ou via variables d'environnement / `.env`) :
   - `PUBLIC_KEY` = la clé publique affichée ;
   - `MANIFEST_URL` = l'URL du `latest.json` (ex. une release GitHub :
     `https://github.com/<toi>/<repo>/releases/latest/download/latest.json`) ;
   - `DOWNLOAD_BASE` = la base où sera l'exe (ex.
     `https://github.com/<toi>/<repo>/releases/latest/download`).
3. **Reconstruis** l'app et l'installeur, puis distribue `SecSuite_install.exe`.

### Publier une mise à jour

1. Modifie le code, **incrémente** `secsuite/version.py` (ex. `0.16.0` → `0.17.0`), reconstruis `Mon_AV.exe`.
2. Dans l'app, ouvre **Mises à jour → « Déployer la mise à jour »** (visible car ta clé privée est présente) :
   renseigne la nouvelle version et les nouveautés, clique. Cela écrit `latest.json` **signé** + l'exe renommé.
3. **Téléverse** `latest.json` et l'exe à l'URL `DOWNLOAD_BASE` (ex. nouvelle release GitHub).
4. Les installations existantes détecteront la nouvelle version au prochain démarrage (ou via « Vérifier les
   mises à jour ») et l'installeront.

## 3. Tester en LOCAL, sans rien partager

Tu peux faire se mettre à jour **ta propre copie installée** depuis ton PC, sans internet :

1. Mets `MANIFEST_URL` sur un **chemin local** / `file://`, par ex. le `latest.json` d'un dossier de sortie :
   ```
   SECSUITE_UPDATE_URL=file:///C:/Users/<toi>/AppData/Roaming/SecuritySuiteAIO/releases/latest.json
   ```
   (la signature reste vérifiée → même niveau de sécurité).
2. Incrémente la version, reconstruis `Mon_AV.exe`, puis **Mises à jour → Déployer** avec le **Dossier de sortie**
   = ce dossier `releases`.
3. La copie installée (dans `C:\Program Files\SecSuite`) détectera la nouvelle version et se mettra à jour
   (élévation UAC demandée pour écrire dans Program Files).

> **Réponse à la question fréquente :** lancer/modifier l'app **depuis le dossier projet** ne met PAS à jour la
> copie installée toute seule. La copie installée se met à jour uniquement quand un **manifeste plus récent** est
> disponible à l'URL configurée — donc quand tu cliques **« Déployer »** (en local ou en ligne). C'est voulu :
> les gens ne téléchargent qu'à chaque **déploiement**, pas à chaque modification.

## Sécurité — à retenir

- La clé **privée** ne quitte jamais ta machine et n'est **jamais** incluse dans l'app distribuée.
- Si quelqu'un compromet ton hébergeur ou intercepte le trafic, il **ne peut pas** pousser de mise à jour :
  sans ta clé privée, la signature est invalide et l'app refuse.
- L'exe téléchargé est **vérifié par SHA-256** (annoncé dans le manifeste signé) avant d'être appliqué.
