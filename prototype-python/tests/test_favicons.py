"""Logos des sites : sélection du domaine, garde-fous réseau, décodage et cache (aucune requête réelle)."""

import io
import os
import tempfile
import time
import unittest
import urllib.request
from pathlib import Path

from secsuite.vault import favicons


def _png(size=32, color=(200, 30, 30, 255)) -> bytes:
    from PIL import Image
    out = io.BytesIO()
    Image.new("RGBA", (size, size), color).save(out, "PNG")
    return out.getvalue()


class _Resp:
    def __init__(self, body: bytes, url: str, ctype: str):
        self._b, self._u, self.headers = io.BytesIO(body), url, {"Content-Type": ctype}

    def read(self, n=-1):
        return self._b.read(n)

    def geturl(self):
        return self._u

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class _FakeOpener:
    def __init__(self, routes):
        self.routes, self.requested = routes, []

    def open(self, req, timeout=None):
        url = req.full_url
        self.requested.append(url)
        if url not in self.routes:
            raise OSError("404")
        body, ctype = self.routes[url]
        return _Resp(body, url, ctype)


class DomainTests(unittest.TestCase):
    def test_domain_from_url_then_name(self):
        self.assertEqual(favicons.domain_for("Amazon", "https://www.amazon.fr/ap/signin?x=1"), "amazon.fr")
        self.assertEqual(favicons.domain_for("netflix.com"), "netflix.com")
        self.assertIsNone(favicons.domain_for("Amazon"), "un simple nom n'est pas un domaine")
        self.assertIsNone(favicons.domain_for("Emilie - 06 00 00 00 00"))

    def test_private_targets_refused(self):
        for host in ("localhost", "192.168.1.1", "10.0.0.1", "nas.local", "box.lan", "[::1]", "printer"):
            self.assertIsNone(favicons.domain_for(host), host)

    def test_only_domain_is_used(self):
        # Ni identifiant (user@), ni chemin, ni requête ne sont transmis
        self.assertEqual(favicons.domain_for("x", "https://user:pw@login.example.com/secret?token=abc"),
                         "login.example.com")


@unittest.skipUnless(favicons.PILLOW_OK, "Pillow absent")
class FetchTests(unittest.TestCase):
    def test_prefers_declared_icon(self):
        html = b'<html><head><link rel="icon" href="/static/i.svg"><link rel="apple-touch-icon" href="/t.png"></head></html>'
        op = _FakeOpener({"https://example.com/": (html, "text/html"),
                          "https://example.com/t.png": (_png(180), "image/png")})
        png = favicons.fetch_icon("example.com", op)
        self.assertTrue(png.startswith(b"\x89PNG"))
        self.assertNotIn("https://example.com/static/i.svg", op.requested, "SVG ignoré")

    def test_falls_back_to_favicon_ico(self):
        from PIL import Image
        ico = io.BytesIO()
        Image.new("RGBA", (32, 32), (0, 0, 255, 255)).save(ico, "ICO")
        op = _FakeOpener({"https://example.com/favicon.ico": (ico.getvalue(), "image/x-icon")})
        self.assertIsNotNone(favicons.fetch_icon("example.com", op))

    def test_garbage_and_http_links_rejected(self):
        html = b'<link rel="icon" href="http://example.com/x.png">'
        op = _FakeOpener({"https://example.com/": (html, "text/html"),
                          "https://example.com/favicon.ico": (b"pas une image", "image/x-icon")})
        self.assertIsNone(favicons.fetch_icon("example.com", op))
        self.assertNotIn("http://example.com/x.png", op.requested)

    def test_never_requests_private_host(self):
        op = _FakeOpener({})
        self.assertIsNone(favicons.fetch_icon("127.0.0.1", op))
        self.assertEqual(op.requested, [])

    def test_redirect_to_http_or_private_refused(self):
        h = favicons._SafeRedirect()
        req = urllib.request.Request("https://example.com/")
        for target in ("http://example.com/", "https://192.168.0.1/", "https://intranet.local/"):
            self.assertIsNone(h.redirect_request(req, None, 302, "Found", {}, target), target)


class CacheTests(unittest.TestCase):
    def test_positive_and_negative_cache(self):
        with tempfile.TemporaryDirectory() as d:
            cache = favicons.LogoCache(Path(d))
            calls = []

            def fetcher(dom):
                calls.append(dom)
                return b"PNGDATA" if dom == "ok.example" else None
            self.assertEqual(cache.fetch_missing(["ok.example", "ko.example"], fetcher), 1)
            self.assertEqual(cache.get("ok.example"), b"PNGDATA")
            # Deuxième passage : rien n'est redemandé (échec mémorisé 7 jours)
            cache.fetch_missing(["ok.example", "ko.example"], fetcher)
            self.assertEqual(sorted(calls), ["ko.example", "ok.example"])
            # Le nom des fichiers ne révèle pas le domaine en clair
            self.assertFalse(any("example" in f.name for f in Path(d).iterdir()))
            neg = next(Path(d).glob("*.none"))
            old = time.time() - favicons.NEGATIVE_TTL - 10
            os.utime(neg, (old, old))
            self.assertTrue(cache.needs_fetch("ko.example"))
            self.assertEqual(cache.clear(), 2)


if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(favicons.PILLOW_OK, "Pillow absent")
class WwwFallbackTests(unittest.TestCase):
    def test_tries_www_when_bare_domain_fails(self):
        html = b'<link rel="icon" href="/i.png" sizes="64x64">'
        op = _FakeOpener({"https://www.example.com/": (html, "text/html"),
                          "https://www.example.com/i.png": (_png(64), "image/png")})
        self.assertIsNotNone(favicons.fetch_icon("example.com", op))
        self.assertEqual(op.requested[:2], ["https://example.com/", "https://www.example.com/"])

    def test_apple_touch_icon_fallback(self):
        op = _FakeOpener({"https://www.example.com/apple-touch-icon.png": (_png(180), "image/png")})
        self.assertIsNotNone(favicons.fetch_icon("example.com", op))

    def test_blocked_site_returns_none(self):  # ex. protection anti-robots (403 partout)
        self.assertIsNone(favicons.fetch_icon("example.com", _FakeOpener({})))
