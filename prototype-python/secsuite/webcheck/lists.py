"""Bases de sites : fiables (intégrée + personnelle), arnaques (flux publics + personnelle), .onion.

Sources publiques téléchargées (mises en cache localement ; AUCUNE adresse vérifiée n'est envoyée) :
  - phishing : OpenPhish (URL exactes), Phishing.Database, Phishing Army (étendue)
  - logiciels malveillants : HaGeZi Threat Intelligence (malware, serveurs de commande, phishing)
  - arnaques : HaGeZi Fake (faux sites marchands, faux placements / trading, escroqueries)
  - sites reconnus : Tranco (classement de recherche des 100 000 sites les plus fréquentés, résistant à la
    manipulation) — popularité ≠ sécurité : c'est un signal positif, pas une garantie, et jamais appliqué aux
    hébergeurs de contenu utilisateur (github.io, blogspot…) où n'importe qui peut publier.
abuse.ch (URLhaus, ThreatFox) exige une clé depuis octobre 2026 : non intégré.
"""

from __future__ import annotations

import io
import json
import time
import urllib.error
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path

from ..config import USER_AGENT, webcheck_dir

@dataclass(frozen=True)
class Feed:
    url: str
    kind: str        # url | domain | tranco
    category: str    # phishing | malware | scam | popular
    label: str


FEEDS = {
    "openphish": Feed("https://openphish.com/feed.txt", "url", "phishing", "OpenPhish"),
    "phishing_database": Feed("https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/"
                              "master/phishing-domains-ACTIVE.txt", "domain", "phishing", "Phishing.Database"),
    "phishing_army": Feed("https://phishing.army/download/phishing_army_blocklist_extended.txt", "domain",
                          "phishing", "Phishing Army"),
    "hagezi_tif": Feed("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.medium-onlydomains.txt",
                       "domain", "malware", "HaGeZi Threat Intelligence"),
    "hagezi_fake": Feed("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/fake-onlydomains.txt",
                        "domain", "scam", "HaGeZi Fake"),
    # Traceurs publicitaires et télémétrie — pour le sinkhole DNS uniquement (liste « light » compacte, ~50 k).
    # N'entre PAS dans les catégories « dangereuses » du verdict d'un site (un traceur ne rend pas un site nuisible).
    "hagezi_light": Feed("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt",
                         "domain", "tracker", "HaGeZi Light (traceurs)"),
    "tranco": Feed("https://tranco-list.eu/top-1m.csv.zip", "tranco", "popular", "Tranco"),
}
TRANCO_TOP = 100_000
CATEGORIES = ("malware", "phishing", "scam")           # catégories « dangereuses » (verdict d'un site)
SINKHOLE_CATEGORIES = ("malware", "phishing", "scam", "tracker")   # bloquées par le sinkhole DNS
FEED_CATEGORIES = tuple(dict.fromkeys(f.category for f in FEEDS.values() if f.kind != "tranco"))

# Plateformes où n'importe qui publie sous un sous-domaine : jamais de bonus « site reconnu » pour ces sous-domaines
USER_CONTENT = {"github.io", "githubusercontent.com", "blogspot.com", "wordpress.com", "weebly.com", "wixsite.com",
                "netlify.app", "vercel.app", "pages.dev", "web.app", "firebaseapp.com", "glitch.me", "herokuapp.com",
                "000webhostapp.com", "azurewebsites.net", "appspot.com", "sharepoint.com", "notion.site",
                "carrd.co", "webflow.io", "framer.website", "godaddysites.com", "square.site", "jimdosite.com",
                "r2.dev", "ngrok.io", "ngrok-free.app", "replit.app", "ipfs.io", "dweb.link",
                "googleusercontent.com", "forms.gle", "telegra.ph", "canva.site"}
# Hôtes précis de domaines de confiance où le CONTENU est publié par n'importe qui (formulaires, pages, fichiers) :
# jamais « fiable » d'office (phishing hébergé chez Google, Microsoft, Dropbox…)
USER_CONTENT_HOSTS = {"sites.google.com", "docs.google.com", "drive.google.com", "script.google.com",
                      "storage.googleapis.com", "firebasestorage.googleapis.com", "forms.office.com",
                      "onedrive.live.com", "1drv.ms", "dropbox.com", "www.dropbox.com", "dl.dropboxusercontent.com",
                      "raw.githubusercontent.com", "gist.github.com", "pastebin.com", "discord.com", "cdn.discordapp.com"}

# Marques fréquemment usurpées → domaines légitimes enregistrés
BRANDS: dict[str, set[str]] = {
    "paypal": {"paypal.com", "paypal.fr", "paypal.me"},
    "amazon": {"amazon.com", "amazon.fr", "amazon.de", "amazon.co.uk", "amazon.es", "amazon.it", "amazonaws.com"},
    "apple": {"apple.com", "icloud.com"},
    "icloud": {"icloud.com"},
    "microsoft": {"microsoft.com", "microsoftonline.com", "live.com", "office.com", "outlook.com", "windows.com"},
    "outlook": {"outlook.com", "live.com", "office.com", "microsoft.com"},
    "office365": {"office.com", "microsoft.com"},
    "google": {"google.com", "google.fr", "gmail.com", "youtube.com", "googleapis.com"},
    "gmail": {"gmail.com", "google.com"},
    "facebook": {"facebook.com", "fb.com", "meta.com"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com"},
    "netflix": {"netflix.com"},
    "ameli": {"ameli.fr"},
    "impots": {"impots.gouv.fr"},
    "antai": {"antai.gouv.fr"},
    "laposte": {"laposte.fr", "laposte.net"},
    "colissimo": {"laposte.fr", "colissimo.fr"},
    "chronopost": {"chronopost.fr"},
    "leboncoin": {"leboncoin.fr"},
    "credit-agricole": {"credit-agricole.fr"},
    "creditagricole": {"credit-agricole.fr"},
    "bnpparibas": {"bnpparibas.com", "bnpparibas.fr"},
    "societegenerale": {"societegenerale.fr", "societegenerale.com"},
    "binance": {"binance.com"},
    "coinbase": {"coinbase.com"},
    "steam": {"steampowered.com", "steamcommunity.com"},
    "orange": {"orange.fr", "orange.com"},
}

TRUSTED_BUILTIN: set[str] = set().union(*BRANDS.values()) | {
    "service-public.fr", "cybermalveillance.gouv.fr", "cyber.gouv.fr", "cnil.fr", "caf.fr", "francetravail.fr",
    "wikipedia.org", "github.com", "mozilla.org", "torproject.org", "duckduckgo.com", "proton.me",
    "signal.org", "haveibeenpwned.com", "virustotal.com", "linkedin.com", "x.com", "reddit.com",
    "sfr.fr", "edf.fr", "free.fr", "bouyguestelecom.fr",
}
TRUSTED_SUFFIXES = (".gouv.fr",)  # enregistrement réservé à l'administration française


def parent_domains(host: str) -> list[str]:
    """« a.b.example.com » → ['a.b.example.com', 'b.example.com', 'example.com'] (pas le TLD seul)."""
    parts = [p for p in host.split(".") if p]
    return [".".join(parts[i:]) for i in range(len(parts) - 1)]

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "cutt.ly", "rebrand.ly", "shorturl.at", "rb.gy"}
SUSPICIOUS_TLDS = {"zip", "mov", "top", "xyz", "click", "tk", "ml", "ga", "cf", "gq", "buzz", "rest", "cam",
                   "icu", "monster", "cyou", "sbs", "lol", "quest"}


def _clean(entry: str) -> str:
    """Formats hosts (« 0.0.0.0 domaine »), adblock (« ||domaine^ ») ou joker (« *.domaine ») → domaine."""
    if " " in entry or "\t" in entry:
        entry = entry.split()[-1]
    return entry.strip("|^").removeprefix("*.").strip()


def _read_lines(path: Path) -> list[str]:
    if not path.is_file():
        return []
    out = []
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.split("#", 1)[0].strip().lower()
        if line:
            out.append(line)
    return out


class SiteLists:
    """Listes chargées une seule fois en mémoire (sets → recherche O(1))."""

    USER_FILES = ("trusted_domains", "scam_domains", "trusted_onions", "scam_onions")

    def __init__(self, root: Path | None = None):
        self.root = Path(root) if root else webcheck_dir()
        self.root.mkdir(parents=True, exist_ok=True)
        self.reload()

    def _file(self, name: str) -> Path:
        return self.root / f"{name}.txt"

    def reload(self) -> None:
        self.user = {name: set(_read_lines(self._file(name))) for name in self.USER_FILES}
        self.feed_urls: set[str] = set()
        self.cat_hosts: dict[str, set[str]] = {c: set() for c in FEED_CATEGORIES}
        self.popular: dict[str, int] = {}            # domaine → rang Tranco
        for name, feed in FEEDS.items():
            entries = _read_lines(self._file(f"feed_{name}"))
            if feed.kind == "tranco":
                self.popular = {d: i + 1 for i, d in enumerate(entries[:TRANCO_TOP])}
                continue
            target = self.cat_hosts[feed.category]
            for entry in entries:
                entry = _clean(entry)
                if not entry:
                    continue
                if feed.kind == "url":
                    self.feed_urls.add(entry.rstrip("/"))
                    entry = entry.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
                target.add(entry)

    @property
    def feed_hosts(self) -> set[str]:
        """Union des catégories (calculée à la demande : la garder en mémoire doublerait l'occupation)."""
        return set().union(*self.cat_hosts.values())

    def categories_of(self, *hosts: str) -> list[str]:
        """Catégories (malware, phishing, scam) où figure l'un des domaines donnés."""
        return [c for c in CATEGORIES if any(h in self.cat_hosts[c] for h in hosts if h)]

    def sinkhole_category(self, host: str) -> str | None:
        """Catégorie du sinkhole (malware/phishing/scam/tracker) pour `host` OU l'un de ses domaines parents
        (une entrée « tracker.com » bloque « ads.tracker.com »), ou None. Le TLD seul n'est jamais testé."""
        host = host.strip(".").lower()
        for name in parent_domains(host):
            for cat in SINKHOLE_CATEGORIES:
                if name in self.cat_hosts.get(cat, ()):  # tracker absent si le flux n'est pas téléchargé
                    return cat
        return None

    def rank(self, domain: str) -> int | None:
        return self.popular.get(domain)

    def feed_labels(self, category: str) -> list[str]:
        return [f.label for f in FEEDS.values() if f.category == category]

    # --- Listes personnelles ---------------------------------------------------
    def add(self, list_name: str, value: str, label: str = "") -> None:
        value = value.strip().lower()
        if not value:
            return
        with self._file(list_name).open("a", encoding="utf-8") as f:
            f.write(f"{value}{'  # ' + label if label else ''}\n")
        self.user[list_name].add(value)

    def remove(self, list_name: str, value: str) -> None:
        path = self._file(list_name)
        keep = [l for l in path.read_text(encoding="utf-8").splitlines()
                if l.split("#", 1)[0].strip().lower() != value.lower()] if path.is_file() else []
        path.write_text("\n".join(keep) + ("\n" if keep else ""), encoding="utf-8")
        self.user[list_name].discard(value.lower())

    def import_file(self, list_name: str, source: Path) -> int:
        new = [v for v in _read_lines(Path(source)) if v not in self.user[list_name]]
        for v in new:
            self.add(list_name, v)
        return len(new)

    # --- Flux publics ----------------------------------------------------------
    def meta(self) -> dict:
        p = self.root / "feeds.json"
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}

    def update_feeds(self, timeout: float = 90) -> dict:
        meta = self.meta()
        for name, feed in FEEDS.items():
            req = urllib.request.Request(feed.url, headers={"User-Agent": USER_AGENT})
            try:
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    raw = resp.read()
                if feed.kind == "tranco":  # zip « rang,domaine » : on garde le haut du classement
                    with zipfile.ZipFile(io.BytesIO(raw)) as z:
                        text = z.read(z.namelist()[0]).decode("utf-8", errors="ignore")
                    body = "\n".join(l.split(",", 1)[1].strip() for l in text.splitlines()[:TRANCO_TOP] if "," in l) + "\n"
                else:
                    body = raw.decode("utf-8", errors="ignore")
                self._file(f"feed_{name}").write_text(body, encoding="utf-8")
                meta[name] = {"updated": time.time(), "entries": body.count("\n"), "error": None}
            except (urllib.error.URLError, TimeoutError, OSError, zipfile.BadZipFile) as exc:
                meta.setdefault(name, {})["error"] = str(exc)
        (self.root / "feeds.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
        self.reload()
        return meta


def fetch_onion_location(domain: str, timeout: float = 15) -> str | None:
    """Adresse .onion officielle publiée par un site via l'en-tête HTTP `Onion-Location`."""
    url = domain if "://" in domain else f"https://{domain}"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT}, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        loc = resp.headers.get("Onion-Location")
    if not loc:
        return None
    host = loc.split("://", 1)[-1].split("/", 1)[0].lower()
    return host if host.endswith(".onion") else None
