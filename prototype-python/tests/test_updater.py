# -*- coding: utf-8 -*-
import base64
import json
import os
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

from secsuite.updater import deploy
from secsuite.updater.manifest import (Manifest, ManifestError, is_newer, load_manifest, parse_version,
                                       should_update, verify_signature)
from secsuite.updater import apply as apply_mod


def _keypair():
    priv = Ed25519PrivateKey.generate()
    pub_b64 = base64.b64encode(priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()
    return priv, pub_b64


class VersionTests(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(parse_version("1.2.3"), (1, 2, 3))
        self.assertEqual(parse_version("v0.15.0"), (0, 15, 0))
        self.assertEqual(parse_version(""), ())

    def test_is_newer(self):
        self.assertTrue(is_newer("0.16.0", "0.15.0"))
        self.assertTrue(is_newer("1.0.0", "0.99.0"))
        self.assertFalse(is_newer("0.15.0", "0.15.0"))
        self.assertFalse(is_newer("0.14.9", "0.15.0"))


class SignatureRoundtripTests(unittest.TestCase):
    def test_sign_then_verify(self):
        priv, pub = _keypair()
        m = deploy.build_signed_manifest("0.16.0", "https://x/a.exe", "a" * 64, priv, notes="corrige X")
        self.assertTrue(verify_signature(m, pub))
        man = load_manifest(json.dumps(m), pub)      # exige la signature → ne lève pas
        self.assertEqual(man.version, "0.16.0")

    def test_tampered_manifest_rejected(self):
        priv, pub = _keypair()
        m = deploy.build_signed_manifest("0.16.0", "https://x/a.exe", "a" * 64, priv)
        m["url"] = "https://evil/malware.exe"        # falsification après signature
        self.assertFalse(verify_signature(m, pub))
        with self.assertRaises(ManifestError):
            load_manifest(json.dumps(m), pub)

    def test_wrong_key_rejected(self):
        priv, _ = _keypair()
        _, other_pub = _keypair()
        m = deploy.build_signed_manifest("0.16.0", "https://x/a.exe", "a" * 64, priv)
        self.assertFalse(verify_signature(m, other_pub))

    def test_unsigned_required_key(self):
        with self.assertRaises(ManifestError):
            load_manifest(json.dumps({"version": "1.0.0", "url": "https://x/a.exe", "sha256": "b" * 64}), "pub")

    def test_https_and_sha_validation(self):
        with self.assertRaises(ManifestError):
            load_manifest(json.dumps({"version": "1", "url": "http://x/a.exe", "sha256": "b" * 64}))
        with self.assertRaises(ManifestError):
            load_manifest(json.dumps({"version": "1", "url": "https://x/a.exe", "sha256": "xyz"}))


class ShouldUpdateTests(unittest.TestCase):
    def test_min_version_gate(self):
        m = Manifest(version="1.0.0", url="https://x", sha256="a" * 64, min_version="0.9.0")
        self.assertTrue(should_update(m, "0.9.0"))
        self.assertFalse(should_update(m, "0.8.0"))     # saut trop grand
        self.assertFalse(should_update(Manifest("1.0.0", "https://x", "a" * 64), "1.0.0"))


class DeployTests(unittest.TestCase):
    def test_deploy_produces_signed_manifest_and_exe(self):
        priv, pub = _keypair()
        with tempfile.TemporaryDirectory() as d:
            exe = Path(d) / "Mon_AV.exe"
            exe.write_bytes(b"BINARY-CONTENT")
            key = Path(d) / "key.pem"
            key.write_bytes(priv.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
            out = Path(d) / "release"
            res = deploy.deploy(exe, "0.16.0", "https://host/dl", out, key, notes="nouveautés")
            self.assertTrue(res.manifest_path.exists())
            self.assertTrue((out / "SecSuite-0.16.0.exe").exists())
            man = json.loads(res.manifest_path.read_text(encoding="utf-8"))
            self.assertTrue(verify_signature(man, pub))
            self.assertEqual(man["url"], "https://host/dl/SecSuite-0.16.0.exe")
            self.assertEqual(man["sha256"], deploy.sha256_file(exe))


class GitHubPublishTests(unittest.TestCase):
    def _files(self):
        d = tempfile.mkdtemp()
        man = Path(d) / "latest.json"
        man.write_text('{"version":"0.17.0"}', encoding="utf-8")
        exe = Path(d) / "SecSuite-0.17.0.exe"
        exe.write_bytes(b"NEW")
        return man, exe

    def test_publish_creates_release_and_uploads(self):
        from secsuite.updater import github
        calls = []

        def http(method, url, token, data=None, content_type=None):
            calls.append((method, url))
            if method == "GET":
                return 404, {"message": "Not Found"}          # pas de release existante
            if method == "POST" and url.endswith("/releases"):
                return 201, {"id": 42, "assets": [], "html_url": "https://github.com/me/repo/releases/tag/v0.17.0"}
            if "uploads.github.com" in url:
                return 201, {"browser_download_url": url}
            return 200, {}

        man, exe = self._files()
        html = github.publish("me/repo", "tok", "0.17.0", man, exe, http=http)
        self.assertEqual(html, "https://github.com/me/repo/releases/tag/v0.17.0")
        # 1 GET (release), 1 POST (create), 2 POST (uploads exe + manifest)
        self.assertEqual(sum(1 for m, u in calls if "uploads.github.com" in u), 2)
        self.assertTrue(any(m == "POST" and u.endswith("/releases") for m, u in calls))

    def test_publish_replaces_existing_asset(self):
        from secsuite.updater import github
        deleted = []

        def http(method, url, token, data=None, content_type=None):
            if method == "GET":   # release existe déjà, avec un asset de même nom
                return 200, {"id": 7, "html_url": "https://x",
                             "assets": [{"id": 99, "name": "SecSuite-0.17.0.exe"}]}
            if method == "DELETE":
                deleted.append(url)
                return 204, b""
            return 201, {"browser_download_url": "u"}

        man, exe = self._files()
        github.publish("me/repo", "tok", "0.17.0", man, exe, http=http)
        self.assertTrue(any("assets/99" in u for u in deleted))   # ancien asset supprimé avant téléversement

    def test_publish_validates(self):
        from secsuite.updater import github
        man, exe = self._files()
        with self.assertRaises(github.GitHubError):
            github.publish("norepo", "tok", "0.17.0", man, exe, http=lambda *a, **k: (200, {}))
        with self.assertRaises(github.GitHubError):
            github.publish("me/repo", "", "0.17.0", man, exe, http=lambda *a, **k: (200, {}))


class ApplyTests(unittest.TestCase):
    def test_apply_swaps_exe(self):
        with tempfile.TemporaryDirectory() as d:
            target = Path(d) / "Mon_AV.exe"
            target.write_bytes(b"OLD")
            new = Path(d) / "staged.exe"
            new.write_bytes(b"NEW")
            apply_mod.apply_update(new, target)
            self.assertEqual(target.read_bytes(), b"NEW")
            self.assertFalse(new.exists())
            self.assertTrue(Path(str(target) + ".old").exists())
            apply_mod.cleanup_old(target)
            self.assertFalse(Path(str(target) + ".old").exists())


if __name__ == "__main__":
    unittest.main()
