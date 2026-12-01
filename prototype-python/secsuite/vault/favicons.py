"""Récupération des logos (favicons) des sites du coffre-fort.

Choix de confidentialité : le logo est demandé DIRECTEMENT au site concerné (sa page d'accueil puis
/favicon.ico), jamais à un service tiers (Google S2, DuckDuckGo icons…) qui recevrait la liste
complète des sites où l'utilisateur possède un compte. Seul le nom de domaine est utilisé :
aucun identifiant ni chemin d'URL n'est transmis. Fonction désactivée par défaut (opt-in).

Cache : %APPDATA%\\SecuritySuiteAIO\\logos\\<sha256(domaine)>.png (PNG 64×64 normalisé).
Les échecs sont mémorisés 7 jours (fichier .none) pour ne pas recontacter le site à chaque ouverture.
"""

from __future__ import annotations

import hashlib
import io
import ipaddress
import re
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from html.parser import HTMLParser
from pathlib import Path

from ..config import USER_AGENT

try:
    from PIL import Image
    PILLOW_OK = True
except ImportError:  # pragma: no cover
    PILLOW_OK = False

MAX_HTML = 512 * 1024
MAX_ICON = 512 * 1024
TIMEOUT = 6
NEGATIVE_TTL = 7 * 86400
ICON_SIZE = 64

_LABEL = r"(?!-)[a-z0-9-]{1,63}(?<!-)"
_DOMAIN_RE = re.compile(rf"^(?=.{{1,253}}$){_LABEL}(?:\.{_LABEL})*\.[a-z][a-z0-9-]{{1,62}}$")
_LOCAL_SUFFIXES = (".local", ".lan", ".home", ".internal", ".localhost", ".corp", ".intranet", ".arpa")


def domain_for(site: str, url: str = "") -> str | None:
    """Domaine public à interroger (URL de l'entrée en priorité, sinon le nom du site), ou None."""
    for candidate in (url, site):
        c = (candidate or "").strip().lower()
        if not c or " " in c:
            continue
        if "://" not in c:
            c = "https://" + c
        try:
            host = urllib.parse.urlsplit(c).hostname or ""
        except ValueError:
            continue
        host = host.rstrip(".")
        if host.startswith("www."):
            host = host[4:]
        if is_public_hostname(host):
            return host
    return None


def is_public_hostname(host: str) -> bool:
    if not host or host == "localhost" or host.endswith(_LOCAL_SUFFIXES):
        return False
    try:
        ipaddress.ip_address(host)
        return False  # adresse IP littérale : jamais de requête
    except ValueError:
        pass
    return bool(_DOMAIN_RE.match(host))


class _IconLinks(HTMLParser):
    """Collecte les <link rel="icon" | "apple-touch-icon"> de la page."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[int, str]] = []

    def handle_starttag(self, tag, attrs):
        if tag != "link":
            return
        a = {k.lower(): (v or "") for k, v in attrs}
        rel = a.get("rel", "").lower().split()
        href = a.get("href", "").strip()
        if not href or not ({"icon", "apple-touch-icon", "apple-touch-icon-precomposed"} & set(rel)):
            return
        if href.lower().endswith(".svg") or "svg" in a.get("type", ""):
            return  # SVG non affichable par Tk/Pillow
        sizes = [int(n) for n in re.findall(r"(\d+)x\d+", a.get("sizes", ""))]
        score = max(sizes) if sizes else (180 if "apple-touch-icon" in " ".join(rel) else 32)
        # Préférer ~64-192 px : ni trop petit (flou), ni énorme
        self.links.append((-abs(min(score, 256) - 128), href))


class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse les redirections vers http://, une IP ou un nom de réseau local."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parts = urllib.parse.urlsplit(newurl)
        if parts.scheme != "https" or not is_public_hostname((parts.hostname or "").rstrip(".")):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _opener():
    return urllib.request.build_opener(_SafeRedirect())


def _get(opener, url: str, limit: int) -> tuple[bytes, str, str] | None:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
    try:
        with opener.open(req, timeout=TIMEOUT) as resp:
            data = resp.read(limit + 1)
            if len(data) > limit:
                data = data[:limit] if "html" in resp.headers.get("Content-Type", "") else b""
            return data, resp.geturl(), resp.headers.get("Content-Type", "")
    except (OSError, ValueError):
        return None


def to_png(data: bytes, size: int = ICON_SIZE) -> bytes | None:
    """Décode une image non fiable (ICO/PNG/JPEG/GIF/WebP) et la normalise en PNG carré."""
    if not PILLOW_OK or not data:
        return None
    try:
        with Image.open(io.BytesIO(data)) as probe:
            if probe.width * probe.height > 4096 * 4096:
                return None  # bombe de décompression
            probe.verify()
        img = Image.open(io.BytesIO(data))
        img.load()
        if img.width < 8 or img.height < 8:
            return None
        img = img.convert("RGBA")
        img.thumbnail((size, size), Image.Resampling.LANCZOS)
        canvas = Image.new("RGBA", (size, size), (0, 0, 0, 0))
        canvas.paste(img, ((size - img.width) // 2, (size - img.height) // 2), img)
        out = io.BytesIO()
        canvas.save(out, "PNG")
        return out.getvalue()
    except Exception:
        return None


def fetch_icon(domain: str, opener=None) -> bytes | None:
    """PNG normalisé du logo de `domain`, ou None. Bloquant : à appeler hors du thread UI."""
    if not is_public_hostname(domain):
        return None
    opener = opener or _opener()
    candidates: list[str] = []
    hosts = [domain] if domain.startswith("www.") else [domain, f"www.{domain}"]
    for host in hosts:  # certains sites ne répondent que sur www.
        page = _get(opener, f"https://{host}/", MAX_HTML)
        if not page:
            continue
        if "html" in page[2].lower():
            parser = _IconLinks()
            try:
                parser.feed(page[0].decode("utf-8", errors="replace"))
            except Exception:
                pass
            for _, href in sorted(parser.links, reverse=True):
                absolute = urllib.parse.urljoin(page[1], href)
                if urllib.parse.urlsplit(absolute).scheme == "https":
                    candidates.append(absolute)
        hosts = [(urllib.parse.urlsplit(page[1]).hostname or host).rstrip(".")]
        break
    for host in hosts:  # emplacements conventionnels
        candidates += [f"https://{host}/favicon.ico", f"https://{host}/apple-touch-icon.png"]
    seen = set()
    for url in candidates:
        if url in seen:
            continue
        seen.add(url)
        host = (urllib.parse.urlsplit(url).hostname or "").rstrip(".")
        if not is_public_hostname(host):
            continue
        got = _get(opener, url, MAX_ICON)
        png = to_png(got[0]) if got else None
        if png:
            return png
    return None


class LogoCache:
    def __init__(self, directory: Path):
        self.dir = Path(directory)

    def _base(self, domain: str) -> Path:
        return self.dir / hashlib.sha256(domain.encode("utf-8")).hexdigest()[:32]

    def get(self, domain: str) -> bytes | None:
        try:
            return self._base(domain).with_suffix(".png").read_bytes()
        except OSError:
            return None

    def needs_fetch(self, domain: str) -> bool:
        base = self._base(domain)
        if base.with_suffix(".png").is_file():
            return False
        neg = base.with_suffix(".none")
        try:
            return time.time() - neg.stat().st_mtime > NEGATIVE_TTL
        except OSError:
            return True

    def put(self, domain: str, png: bytes | None) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        base = self._base(domain)
        if png:
            base.with_suffix(".png").write_bytes(png)
            base.with_suffix(".none").unlink(missing_ok=True)
        else:
            base.with_suffix(".none").write_bytes(b"")

    def clear(self) -> int:
        n = 0
        if self.dir.is_dir():
            for f in self.dir.iterdir():
                if f.suffix in (".png", ".none"):
                    f.unlink(missing_ok=True)
                    n += 1
        return n

    def fetch_missing(self, domains, fetcher=fetch_icon, workers: int = 6) -> int:
        """Télécharge les logos absents du cache. Retourne le nombre de nouveaux logos."""
        todo = sorted({d for d in domains if d and self.needs_fetch(d)})
        if not todo:
            return 0
        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(lambda d: (d, fetcher(d)), todo))
        for d, png in results:
            self.put(d, png)
        return sum(1 for _, png in results if png)
