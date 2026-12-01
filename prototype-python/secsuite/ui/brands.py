"""Base de logos intégrée : marques courantes (sites, services, banques, réseaux de cartes).

Aucun fichier image ni service tiers : chaque marque est décrite par ses couleurs, un sigle court
et quelques motifs dessinés (Mastercard, Google…) puis rendue localement par Pillow (secsuite.ui.logos).
Ce module ne dépend ni de Tk ni de Pillow : la recherche (find) est testable seule.

Ajouter une marque : une ligne dans _BRANDS
  (identifiant, nom affiché, fond, texte, sigle, alias (noms), domaines, motif spécial ou None)
Les alias sont comparés mot à mot (« Compte Amazon Prime » → amazon), les domaines par suffixe
(« accounts.google.com » → google). L'alias le plus long l'emporte (« Uber Eats » avant « Uber »).
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass


@dataclass(frozen=True)
class Brand:
    id: str
    name: str
    bg: str
    fg: str
    text: str
    aliases: tuple[str, ...]
    domains: tuple[str, ...]
    painter: str | None = None


_BRANDS = [
    # --- Google / Microsoft / Apple -------------------------------------------------------------
    ("google", "Google", "#ffffff", "#4285f4", "", ("google", "gmail", "google account"),
     ("google.com", "google.fr", "gmail.com", "accounts.google.com"), "google"),
    ("youtube", "YouTube", "#ff0000", "#ffffff", "", ("youtube", "youtube music"), ("youtube.com", "youtu.be"), "play"),
    ("microsoft", "Microsoft", "#ffffff", "#000000", "", ("microsoft", "office 365", "microsoft 365", "onedrive"),
     ("microsoft.com", "live.com", "office.com", "onedrive.com", "microsoftonline.com"), "microsoft"),
    ("outlook", "Outlook", "#0078d4", "#ffffff", "O", ("outlook", "hotmail", "msn"), ("outlook.com", "hotmail.com",
                                                                                      "hotmail.fr", "msn.com"), None),
    ("xbox", "Xbox", "#107c10", "#ffffff", "X", ("xbox", "xbox live", "game pass"), ("xbox.com",), None),
    ("minecraft", "Minecraft", "#5b8731", "#ffffff", "M", ("minecraft", "mojang"), ("minecraft.net", "mojang.com"), None),
    ("apple", "Apple", "#000000", "#ffffff", "A", ("apple", "icloud", "apple id", "itunes", "app store"),
     ("apple.com", "icloud.com"), None),
    # --- Réseaux sociaux / messageries ------------------------------------------------------------
    ("facebook", "Facebook", "#1877f2", "#ffffff", "f", ("facebook", "meta"), ("facebook.com", "fb.com", "meta.com"), None),
    ("instagram", "Instagram", "#e1306c", "#ffffff", "IG", ("instagram",), ("instagram.com",), None),
    ("whatsapp", "WhatsApp", "#25d366", "#ffffff", "W", ("whatsapp",), ("whatsapp.com",), None),
    ("messenger", "Messenger", "#0084ff", "#ffffff", "M", ("messenger",), ("messenger.com",), None),
    ("x", "X (Twitter)", "#000000", "#ffffff", "X", ("twitter", "x twitter", "x com"), ("x.com", "twitter.com"), None),
    ("tiktok", "TikTok", "#010101", "#25f4ee", "TT", ("tiktok", "tik tok"), ("tiktok.com",), None),
    ("snapchat", "Snapchat", "#fffc00", "#000000", "S", ("snapchat", "snap"), ("snapchat.com",), None),
    ("linkedin", "LinkedIn", "#0a66c2", "#ffffff", "in", ("linkedin",), ("linkedin.com",), None),
    ("reddit", "Reddit", "#ff4500", "#ffffff", "R", ("reddit",), ("reddit.com",), None),
    ("discord", "Discord", "#5865f2", "#ffffff", "D", ("discord",), ("discord.com", "discord.gg", "discordapp.com"), None),
    ("twitch", "Twitch", "#9146ff", "#ffffff", "T", ("twitch",), ("twitch.tv",), None),
    ("telegram", "Telegram", "#229ed9", "#ffffff", "T", ("telegram",), ("telegram.org", "t.me"), None),
    ("signal", "Signal", "#3a76f0", "#ffffff", "S", ("signal",), ("signal.org",), None),
    ("pinterest", "Pinterest", "#e60023", "#ffffff", "P", ("pinterest",), ("pinterest.com", "pinterest.fr"), None),
    ("bluesky", "Bluesky", "#1185fe", "#ffffff", "B", ("bluesky",), ("bsky.app",), None),
    ("mastodon", "Mastodon", "#6364ff", "#ffffff", "M", ("mastodon",), ("mastodon.social",), None),
    # --- Développement / productivité / IA --------------------------------------------------------
    ("github", "GitHub", "#24292f", "#ffffff", "GH", ("github",), ("github.com",), None),
    ("gitlab", "GitLab", "#fc6d26", "#ffffff", "GL", ("gitlab",), ("gitlab.com",), None),
    ("dropbox", "Dropbox", "#0061ff", "#ffffff", "D", ("dropbox",), ("dropbox.com",), None),
    ("zoom", "Zoom", "#2d8cff", "#ffffff", "Z", ("zoom",), ("zoom.us", "zoom.com"), None),
    ("slack", "Slack", "#4a154b", "#ffffff", "S", ("slack",), ("slack.com",), None),
    ("notion", "Notion", "#ffffff", "#000000", "N", ("notion",), ("notion.so", "notion.com"), None),
    ("adobe", "Adobe", "#fa0f00", "#ffffff", "A", ("adobe", "creative cloud", "photoshop"), ("adobe.com",), None),
    ("mozilla", "Mozilla", "#ff7139", "#ffffff", "M", ("mozilla", "firefox"), ("mozilla.org", "firefox.com"), None),
    ("proton", "Proton", "#6d4aff", "#ffffff", "P", ("proton", "protonmail", "proton mail", "proton vpn"),
     ("proton.me", "protonmail.com"), None),
    ("yahoo", "Yahoo", "#6001d2", "#ffffff", "Y!", ("yahoo",), ("yahoo.com", "yahoo.fr"), None),
    ("openai", "ChatGPT", "#10a37f", "#ffffff", "AI", ("openai", "chatgpt", "chat gpt"), ("openai.com", "chatgpt.com"), None),
    ("claude", "Claude", "#d97757", "#ffffff", "C", ("claude", "anthropic"), ("claude.ai", "anthropic.com"), None),
    ("ovh", "OVHcloud", "#000e9c", "#ffffff", "OVH", ("ovh", "ovhcloud"), ("ovh.com", "ovhcloud.com", "ovh.net"), None),
    # --- Streaming / musique ----------------------------------------------------------------------
    ("netflix", "Netflix", "#000000", "#e50914", "N", ("netflix",), ("netflix.com",), None),
    ("spotify", "Spotify", "#1db954", "#000000", "S", ("spotify",), ("spotify.com",), None),
    ("deezer", "Deezer", "#a238ff", "#ffffff", "D", ("deezer",), ("deezer.com",), None),
    ("disney", "Disney+", "#113ccf", "#ffffff", "D+", ("disney", "disney plus", "disneyplus"), ("disneyplus.com",), None),
    ("primevideo", "Prime Video", "#00a8e1", "#ffffff", "PV", ("prime video", "amazon prime video"),
     ("primevideo.com",), None),
    ("canalplus", "Canal+", "#000000", "#ffffff", "C+", ("canal", "canal plus", "canalplus", "mycanal"),
     ("canalplus.com", "mycanal.fr"), None),
    ("crunchyroll", "Crunchyroll", "#f47521", "#ffffff", "CR", ("crunchyroll",), ("crunchyroll.com",), None),
    ("appletv", "Apple TV+", "#000000", "#ffffff", "tv", ("apple tv", "apple tv plus"), ("tv.apple.com",), None),
    # --- Jeux vidéo ------------------------------------------------------------------------------
    ("steam", "Steam", "#171a21", "#c7d5e0", "S", ("steam", "valve"),
     ("steampowered.com", "steamcommunity.com", "store.steampowered.com"), None),
    ("epic", "Epic Games", "#2a2a2a", "#ffffff", "E", ("epic", "epic games", "epicgames", "fortnite"),
     ("epicgames.com", "fortnite.com"), None),
    ("ubisoft", "Ubisoft", "#000000", "#ffffff", "U", ("ubisoft", "uplay", "ubisoft connect"), ("ubisoft.com",), None),
    ("ea", "EA", "#ff4747", "#ffffff", "EA", ("ea", "electronic arts", "ea app", "origin"), ("ea.com", "origin.com"), None),
    ("battlenet", "Battle.net", "#148eff", "#ffffff", "B", ("battle net", "battlenet", "blizzard"),
     ("battle.net", "blizzard.com"), None),
    ("playstation", "PlayStation", "#0070d1", "#ffffff", "PS", ("playstation", "psn", "playstation network", "sony"),
     ("playstation.com", "sony.com", "sonyentertainmentnetwork.com"), None),
    ("nintendo", "Nintendo", "#e60012", "#ffffff", "N", ("nintendo", "nintendo switch"), ("nintendo.com", "nintendo.fr"), None),
    ("riot", "Riot Games", "#d13639", "#ffffff", "R", ("riot", "riot games", "league of legends", "valorant"),
     ("riotgames.com", "leagueoflegends.com"), None),
    ("gog", "GOG", "#86328a", "#ffffff", "GOG", ("gog", "gog galaxy"), ("gog.com",), None),
    ("rockstar", "Rockstar", "#fcaf17", "#000000", "R", ("rockstar", "rockstar games", "social club"),
     ("rockstargames.com",), None),
    ("roblox", "Roblox", "#000000", "#ffffff", "R", ("roblox",), ("roblox.com",), None),
    ("robertsspace", "Star Citizen", "#0c1a26", "#79c0e2", "SC", ("star citizen", "rsi", "roberts space industries"),
     ("robertsspaceindustries.com",), None),
    ("wemod", "WeMod", "#7a5af8", "#ffffff", "W", ("wemod",), ("wemod.com",), None),
    ("nexusmods", "Nexus Mods", "#d98f40", "#000000", "N", ("nexus mods", "nexusmods"), ("nexusmods.com",), None),
    # --- Achats / services ------------------------------------------------------------------------
    ("amazon", "Amazon", "#232f3e", "#ff9900", "a", ("amazon", "amazon prime", "aws"),
     ("amazon.com", "amazon.fr", "amazon.de", "amazon.co.uk", "aws.amazon.com"), None),
    ("paypal", "PayPal", "#003087", "#ffffff", "P", ("paypal",), ("paypal.com", "paypal.me"), None),
    ("ebay", "eBay", "#ffffff", "#e53238", "e", ("ebay",), ("ebay.com", "ebay.fr"), None),
    ("aliexpress", "AliExpress", "#e62e04", "#ffffff", "AE", ("aliexpress", "alibaba"), ("aliexpress.com",), None),
    ("temu", "Temu", "#fb7701", "#ffffff", "T", ("temu",), ("temu.com",), None),
    ("shein", "Shein", "#000000", "#ffffff", "S", ("shein",), ("shein.com",), None),
    ("leboncoin", "leboncoin", "#ff6e14", "#ffffff", "lbc", ("leboncoin", "le bon coin"), ("leboncoin.fr",), None),
    ("vinted", "Vinted", "#09b1ba", "#ffffff", "V", ("vinted",), ("vinted.fr", "vinted.com"), None),
    ("cdiscount", "Cdiscount", "#0051a2", "#ffffff", "C", ("cdiscount",), ("cdiscount.com",), None),
    ("fnac", "Fnac", "#e1a925", "#000000", "fnac", ("fnac",), ("fnac.com",), None),
    ("darty", "Darty", "#e30613", "#ffffff", "D", ("darty",), ("darty.com",), None),
    ("boulanger", "Boulanger", "#f15a22", "#ffffff", "B", ("boulanger",), ("boulanger.com",), None),
    ("ldlc", "LDLC", "#1b9ad6", "#ffffff", "LDLC", ("ldlc",), ("ldlc.com",), None),
    ("decathlon", "Decathlon", "#3643ba", "#ffffff", "D", ("decathlon",), ("decathlon.fr", "decathlon.com"), None),
    ("ikea", "IKEA", "#0058a3", "#ffda1a", "IKEA", ("ikea",), ("ikea.com",), None),
    ("booking", "Booking.com", "#003580", "#ffffff", "B.", ("booking", "booking com"), ("booking.com",), None),
    ("airbnb", "Airbnb", "#ff5a5f", "#ffffff", "A", ("airbnb",), ("airbnb.com", "airbnb.fr"), None),
    ("ubereats", "Uber Eats", "#06c167", "#000000", "UE", ("uber eats", "ubereats"), ("ubereats.com",), None),
    ("uber", "Uber", "#000000", "#ffffff", "U", ("uber",), ("uber.com",), None),
    ("deliveroo", "Deliveroo", "#00ccbc", "#ffffff", "D", ("deliveroo",), ("deliveroo.fr", "deliveroo.com"), None),
    ("blablacar", "BlaBlaCar", "#00aff5", "#ffffff", "B", ("blablacar",), ("blablacar.fr", "blablacar.com"), None),
    # --- Télécom / administration (FR) ------------------------------------------------------------
    ("orange", "Orange", "#ff7900", "#ffffff", "O", ("orange", "sosh"), ("orange.fr", "sosh.fr"), None),
    ("sfr", "SFR", "#e2001a", "#ffffff", "SFR", ("sfr", "red by sfr"), ("sfr.fr",), None),
    ("free", "Free", "#cd1e25", "#ffffff", "F", ("free", "free mobile", "freebox"), ("free.fr",), None),
    ("bouygues", "Bouygues Telecom", "#00295f", "#ffffff", "B", ("bouygues", "bouygues telecom", "b and you"),
     ("bouyguestelecom.fr",), None),
    ("ameli", "ameli", "#0c419a", "#ffffff", "am", ("ameli", "assurance maladie", "cpam"), ("ameli.fr",), None),
    ("impots", "impots.gouv", "#000091", "#ffffff", "€", ("impots", "impots gouv", "impot"), ("impots.gouv.fr",), None),
    ("franceconnect", "FranceConnect", "#000091", "#ffffff", "FC", ("franceconnect", "france connect"),
     ("franceconnect.gouv.fr",), None),
    ("caf", "CAF", "#0074bd", "#ffffff", "caf", ("caf",), ("caf.fr",), None),
    ("francetravail", "France Travail", "#1f2e5b", "#ffffff", "FT", ("france travail", "pole emploi"),
     ("francetravail.fr", "pole-emploi.fr"), None),
    ("laposte", "La Poste", "#ffcc00", "#003da5", "LP", ("la poste", "colissimo"), ("laposte.fr", "laposte.net"), None),
    ("sncf", "SNCF", "#0c131f", "#ffffff", "SNCF", ("sncf", "sncf connect", "ouigo"), ("sncf-connect.com", "sncf.com"), None),
    ("edf", "EDF", "#001a70", "#ff7d00", "EDF", ("edf",), ("edf.fr",), None),
    ("doctolib", "Doctolib", "#107aca", "#ffffff", "D", ("doctolib",), ("doctolib.fr",), None),
    # --- Réseaux de cartes ------------------------------------------------------------------------
    ("visa", "Visa", "#1a1f71", "#ffffff", "VISA", ("visa",), ("visa.com", "visa.fr"), None),
    ("mastercard", "Mastercard", "#252525", "#ffffff", "", ("mastercard", "master card"), ("mastercard.com",),
     "mastercard"),
    ("maestro", "Maestro", "#252525", "#ffffff", "", ("maestro",), (), "maestro"),
    ("amex", "American Express", "#2e77bc", "#ffffff", "AMEX", ("american express", "amex"),
     ("americanexpress.com",), None),
    ("cb", "Carte Bancaire (CB)", "#1b5f8c", "#ffffff", "CB", ("cb", "carte bleue", "carte bancaire cb"), (), None),
    ("discover", "Discover", "#ffffff", "#ff6000", "D", ("discover",), ("discover.com",), None),
    ("jcb", "JCB", "#0e4c96", "#ffffff", "JCB", ("jcb",), ("jcb.co.jp",), None),
    ("unionpay", "UnionPay", "#d10429", "#ffffff", "UP", ("unionpay", "union pay"), ("unionpayintl.com",), None),
    ("diners", "Diners Club", "#0079be", "#ffffff", "DC", ("diners", "diners club"), ("dinersclub.com",), None),
    # --- Crypto ----------------------------------------------------------------------------------
    ("coinbase", "Coinbase", "#0052ff", "#ffffff", "C", ("coinbase",), ("coinbase.com",), None),
    ("blockchain", "Blockchain.com", "#121d33", "#ffffff", "B", ("blockchain", "blockchain com"), ("blockchain.com",), None),
    ("binance", "Binance", "#181a20", "#f0b90b", "B", ("binance",), ("binance.com",), None),
    ("kraken", "Kraken", "#5741d9", "#ffffff", "K", ("kraken",), ("kraken.com",), None),
    ("cryptocom", "Crypto.com", "#103f68", "#ffffff", "CRO", ("crypto com", "cryptocom"), ("crypto.com",), None),
    ("ledger", "Ledger", "#000000", "#ffffff", "L", ("ledger", "ledger live"), ("ledger.com",), None),
    ("metamask", "MetaMask", "#f6851b", "#ffffff", "MM", ("metamask",), ("metamask.io",), None),
    ("bitpanda", "Bitpanda", "#27d17f", "#000000", "B", ("bitpanda",), ("bitpanda.com",), None),
    # --- Banques en ligne / néobanques ------------------------------------------------------------
    ("n26", "N26", "#36a18b", "#ffffff", "N26", ("n26",), ("n26.com",), None),
    ("revolut", "Revolut", "#191c1f", "#ffffff", "R", ("revolut",), ("revolut.com",), None),
    ("wise", "Wise", "#9fe870", "#163300", "W", ("wise", "transferwise"), ("wise.com",), None),
    ("lydia", "Sumeria (Lydia)", "#0f7cff", "#ffffff", "L", ("lydia", "sumeria"), ("lydia-app.com", "sumeria.eu"), None),
    ("boursobank", "BoursoBank", "#d2005a", "#ffffff", "B", ("boursorama", "boursobank", "bourso"),
     ("boursorama.com", "boursobank.com", "boursorama-banque.com"), None),
    ("fortuneo", "Fortuneo", "#2c8c3c", "#ffffff", "F", ("fortuneo",), ("fortuneo.fr",), None),
    ("hellobank", "Hello bank!", "#00a6d6", "#ffffff", "H!", ("hello bank", "hellobank"), ("hellobank.fr",), None),
    ("qonto", "Qonto", "#1d1d1b", "#ffffff", "Q", ("qonto",), ("qonto.com",), None),
    ("shine", "Shine", "#2a2aff", "#ffffff", "S", ("shine",), ("shine.fr",), None),
    ("nickel", "Nickel", "#000000", "#ffffff", "N", ("nickel", "compte nickel"), ("nickel.eu",), None),
    ("monzo", "Monzo", "#ff4f40", "#ffffff", "M", ("monzo",), ("monzo.com",), None),
    ("bunq", "bunq", "#2bc48a", "#ffffff", "b", ("bunq",), ("bunq.com",), None),
    ("traderepublic", "Trade Republic", "#000000", "#ffffff", "TR", ("trade republic", "traderepublic"),
     ("traderepublic.com",), None),
    ("klarna", "Klarna", "#ffb3c7", "#0b051d", "K.", ("klarna",), ("klarna.com",), None),
    ("orangebank", "Orange Bank", "#ff7900", "#000000", "OB", ("orange bank",), ("orangebank.fr",), None),
    ("mafrenchbank", "Ma French Bank", "#ff5a5a", "#ffffff", "MF", ("ma french bank",), ("mafrenchbank.fr",), None),
    # --- Banques traditionnelles ------------------------------------------------------------------
    ("bnp", "BNP Paribas", "#00965e", "#ffffff", "BNP", ("bnp", "bnp paribas"), ("bnpparibas.net", "mabanque.bnpparibas",
                                                                                  "bnpparibas.com"), None),
    ("socgen", "Société Générale", "#e60028", "#ffffff", "SG", ("societe generale", "socgen"),
     ("societegenerale.fr", "sg.fr"), None),
    ("creditagricole", "Crédit Agricole", "#00775a", "#ffffff", "CA", ("credit agricole",),
     ("credit-agricole.fr",), None),
    ("creditmutuel", "Crédit Mutuel", "#0062ac", "#ffffff", "CM", ("credit mutuel",), ("creditmutuel.fr",), None),
    ("cic", "CIC", "#0b2265", "#ffffff", "CIC", ("cic",), ("cic.fr",), None),
    ("lcl", "LCL", "#0d1e4a", "#ffd200", "LCL", ("lcl", "credit lyonnais"), ("lcl.fr",), None),
    ("banquepopulaire", "Banque Populaire", "#004b9b", "#ffffff", "BP", ("banque populaire",),
     ("banquepopulaire.fr",), None),
    ("caisseepargne", "Caisse d'Épargne", "#d6001c", "#ffffff", "CE", ("caisse d epargne", "caisse epargne"),
     ("caisse-epargne.fr",), None),
    ("labanquepostale", "La Banque Postale", "#003da5", "#ffcc00", "LBP", ("la banque postale", "banque postale"),
     ("labanquepostale.fr",), None),
    ("ing", "ING", "#ff6200", "#ffffff", "ING", ("ing", "ing direct"), ("ing.fr", "ing.com"), None),
    ("hsbc", "HSBC", "#db0011", "#ffffff", "HSBC", ("hsbc",), ("hsbc.fr", "hsbc.com"), None),
    ("axa", "AXA", "#00008f", "#ffffff", "AXA", ("axa", "axa banque"), ("axa.fr", "axa.com"), None),
]

BRANDS: tuple[Brand, ...] = tuple(Brand(*row) for row in _BRANDS)
_BY_ID = {b.id: b for b in BRANDS}


def _tokens(text: str) -> list[str]:
    s = unicodedata.normalize("NFKD", str(text)).encode("ascii", "ignore").decode().lower()
    return re.sub(r"[^a-z0-9]+", " ", s).split()


# Index : séquence de mots de l'alias → marque (l'alias le plus long gagne en cas de conflit)
_ALIASES: list[tuple[tuple[str, ...], Brand]] = sorted(
    ((tuple(_tokens(a)), b) for b in BRANDS for a in (b.aliases + (b.name,)) if _tokens(a)),
    key=lambda t: -len(" ".join(t[0])))
_COMPACT = {"".join(toks): b for toks, b in reversed(_ALIASES)}  # « battlenet », « boursobank »…


def get(brand_id: str) -> Brand | None:
    return _BY_ID.get(brand_id)


def _host(text: str) -> str | None:
    s = str(text or "").strip().lower()
    if not s or " " in s or "." not in s:
        return None
    s = re.sub(r"^[a-z][a-z0-9+.-]*://", "", s).split("/")[0].split("?")[0].split(":")[0].rstrip(".")
    return s[4:] if s.startswith("www.") else s


def match_domain(host: str) -> Brand | None:
    """Marque dont un domaine est `host` ou l'un de ses parents (accounts.google.com → google)."""
    host = _host(host) or ""
    best = None
    for b in BRANDS:
        for d in b.domains:
            if (host == d or host.endswith("." + d)) and (best is None or len(d) > best[0]):
                best = (len(d), b)
    return best[1] if best else None


def match_name(text: str) -> Brand | None:
    """Marque citée dans un libellé libre (« Compte Amazon Prime », « Carte N26 », « Battle.net »)."""
    toks = _tokens(text)
    if not toks:
        return None
    compact = "".join(toks)
    if compact in _COMPACT:
        return _COMPACT[compact]
    for alias, b in _ALIASES:
        n = len(alias)
        if any(tuple(toks[i:i + n]) == alias for i in range(len(toks) - n + 1)):
            return b
    for t in toks:  # un mot collé : « BoursoBank », « UberEats »
        if t in _COMPACT:
            return _COMPACT[t]
    return None


def find(*candidates: str | None) -> Brand | None:
    """Première marque trouvée parmi les candidats (URL, nom du site, libellé…), domaine d'abord."""
    for c in candidates:
        if not c:
            continue
        b = match_domain(c) if _host(c) else None
        if b is None:
            b = match_name(c)
        if b is not None:
            return b
    return None
