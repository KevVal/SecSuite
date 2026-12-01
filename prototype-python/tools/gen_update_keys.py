"""Génère la paire de clés Ed25519 pour signer les mises à jour (à exécuter UNE fois par l'auteur).

Usage :
    cd prototype-python
    python tools/gen_update_keys.py

- Écrit la clé PRIVÉE dans %APPDATA%\\SecuritySuiteAIO\\update_signing_key.pem (NE JAMAIS la partager / committer).
- Affiche la clé PUBLIQUE (base64) à coller dans secsuite/updater/settings.py (PUBLIC_KEY) — elle, est publique.
"""

import base64
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (Encoding, NoEncryption, PrivateFormat, PublicFormat)

from secsuite.updater.settings import signing_key_path


def main() -> None:
    path = signing_key_path()
    if path.exists():
        print(f"Une clé existe déjà : {path}\nSupprime-la d'abord si tu veux en régénérer une (ATTENTION : "
              "les installations existantes ne reconnaîtront plus les nouvelles signatures).")
        return
    priv = Ed25519PrivateKey.generate()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(priv.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    try:
        path.chmod(0o600)
    except OSError:
        pass
    pub_b64 = base64.b64encode(
        priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode("ascii")
    print("Clé privée écrite (garde-la secrète) :", path)
    print("\n=== Clé PUBLIQUE à coller dans secsuite/updater/settings.py (PUBLIC_KEY) ===")
    print(pub_b64)


if __name__ == "__main__":
    main()
