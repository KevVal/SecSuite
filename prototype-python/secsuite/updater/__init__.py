"""Mises à jour automatiques sécurisées.

Principe : l'application interroge un MANIFESTE JSON publié par l'auteur (ex. sur GitHub Releases). Le manifeste
annonce la dernière version, l'URL du nouvel exécutable, son empreinte SHA-256 et une SIGNATURE Ed25519. L'app :
  1. télécharge le manifeste (HTTPS) ;
  2. VÉRIFIE la signature Ed25519 avec la clé PUBLIQUE embarquée (seul le détenteur de la clé privée peut publier
     une mise à jour acceptée → protège contre un manifeste falsifié / un hébergeur compromis) ;
  3. si une version plus récente est annoncée, télécharge l'exécutable et VÉRIFIE son SHA-256 ;
  4. applique la mise à jour (remplacement de l'exe, relance).

`manifest.py` (parsing, comparaison de versions, vérification) est PUR et testé. Le téléchargement et l'application
(Windows) sont isolés.
"""

from .manifest import (Manifest, ManifestError, is_newer, load_manifest, parse_version, should_update,
                       verify_signature)

__all__ = ["Manifest", "ManifestError", "is_newer", "load_manifest", "parse_version", "should_update",
           "verify_signature"]
