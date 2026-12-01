"""Import des exports d'autres gestionnaires de mots de passe.

Formats reconnus (détection automatique) :
  - Norton Password Manager (CSV, avec ou sans bloc d'en-tête « Format,Version,Product… »)
  - KeePassXC / KeePass (CSV)          - NordPass (CSV : identifiants, cartes, notes)
  - Bitwarden (CSV et JSON non chiffré) - LastPass (CSV, notes sécurisées et cartes incluses)
  - 1Password (CSV)                    - Dashlane (CSV)          - Proton Pass (CSV)
  - Chrome / Edge / Brave / Opera (CSV) - Firefox (CSV)
  - tout autre CSV dont les colonnes portent des noms usuels (nom, url, utilisateur, mot de passe…)

Le fichier n'est jamais interprété « à la position » : on retrouve la ligne d'en-tête, on associe
chaque colonne à un champ connu, puis on classe chaque ligne (identifiant / carte / note) d'après
son type déclaré ET son contenu. Garde-fou : un numéro de carte bancaire (contrôle de Luhn) n'est
jamais placé dans un champ affiché en clair (titre, identifiant, URL) — il y est masqué.

Rien n'est envoyé sur le réseau ; l'analyse se fait en mémoire, sans écrire le contenu sur disque.
"""

from __future__ import annotations

import codecs
import csv
import io
import json
import re
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path

from ..darkweb.identity import card_network, luhn_valid
from ..i18n import tr

MAX_FILE_BYTES = 50 * 1024 * 1024
HEADER_SCAN_ROWS = 15


# --- Éléments importés ------------------------------------------------------------
@dataclass
class ImportedLogin:
    title: str
    user: str = ""
    password: str = ""
    url: str = ""
    note: str = ""
    favorite: bool = False
    reprompt: bool = False


@dataclass
class ImportedCard:
    title: str
    holder: str = ""
    number: str = ""
    expiry: str = ""      # MM/AA ou vide
    cvv: str = ""
    note: str = ""
    favorite: bool = False
    reprompt: bool = False


@dataclass
class ImportedNote:
    title: str
    content: str = ""
    favorite: bool = False
    reprompt: bool = False


@dataclass
class ImportResult:
    source: str
    logins: list[ImportedLogin] = field(default_factory=list)
    cards: list[ImportedCard] = field(default_factory=list)
    notes: list[ImportedNote] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)    # « ligne N : raison »
    warnings: list[str] = field(default_factory=list)

    @property
    def total(self) -> int:
        return len(self.logins) + len(self.cards) + len(self.notes)


class ImportFormatError(Exception):
    """Fichier non reconnu ou illisible (message destiné à l'utilisateur)."""


# --- Outils texte ----------------------------------------------------------------
_PAN_RE = re.compile(r"(?<!\d)(?:\d[ \-]?){12,18}\d(?!\d)")


def mask_card_numbers(text: str) -> tuple[str, bool]:
    """Remplace tout numéro de carte valide (Luhn) par « •••• 1234 ». Retourne (texte, masqué ?)."""
    found = False

    def repl(m: re.Match) -> str:
        nonlocal found
        digits = re.sub(r"\D", "", m.group(0))
        if 13 <= len(digits) <= 19 and luhn_valid(digits):
            found = True
            return "•••• " + digits[-4:]
        return m.group(0)
    return _PAN_RE.sub(repl, text or ""), found


def _norm(name: str) -> str:
    """« User Name » → « username », « Numéro de carte » → « numerodecarte »."""
    s = unicodedata.normalize("NFKD", name or "").encode("ascii", "ignore").decode("ascii")
    return re.sub(r"[^a-z0-9]", "", s.lower())


_TRUE = {"1", "true", "yes", "y", "oui", "x", "on", "vrai", "*"}


def _bool(value: str) -> bool:
    return _norm(str(value)) in _TRUE or str(value).strip() == "*"


def _clean(value) -> str:
    return "" if value is None else str(value).replace("\r\n", "\n").strip()


# --- Correspondance colonnes → champs ----------------------------------------------
# Ordre = priorité (la première colonne trouvée l'emporte).
ALIASES: dict[str, tuple[str, ...]] = {
    "title": ("title", "name", "sitename", "itemname", "accountname", "account", "titre", "nom", "libelle",
              "site", "service", "entry"),
    "url": ("url", "loginuri", "loginurl", "website", "websiteaddress", "siteurl", "uri", "urls", "web",
            "link", "adresseweb", "adressedusite", "hostname", "origin"),
    "user": ("username", "loginusername", "loginname", "user", "login", "username1", "identifiant", "utilisateur",
             "nomdutilisateur", "email", "emailaddress", "courriel", "mail"),
    "password": ("password", "loginpassword", "motdepasse", "pass", "pwd", "passwd", "secret"),
    "note": ("notes", "note", "extra", "comments", "comment", "remarques", "remarque", "description", "memo"),
    "totp": ("totp", "logintotp", "otpauth", "otpsecret", "otp", "2fa", "authenticatorkey"),
    "group": ("group", "folder", "grouping", "groupe", "dossier", "vault", "path", "collection"),
    "favorite": ("favorite", "fav", "favori", "favoris", "favourite", "starred"),
    "reprompt": ("reprompt", "secure", "passwordreprompt", "requiremasterpassword", "vaultpasswordrequired"),
    "type": ("type", "itemtype", "recordtype", "kind", "category"),
    "holder": ("cardholdername", "cardholder", "nameoncard", "holder", "titulaire", "nomdutitulaire",
               "cardowner"),
    "number": ("cardnumber", "ccnumber", "creditcardnumber", "numerodecarte", "numerocarte", "pan"),
    "cvv": ("cvc", "cvv", "cvv2", "securitycode", "cardsecuritycode", "verificationnumber", "cryptogramme"),
    "expiry": ("expirydate", "expirationdate", "expiry", "expiration", "exp", "validthru", "cardexpiration",
               "dateexpiration", "datedexpiration"),
    "exp_month": ("expmonth", "expirymonth", "expirationmonth", "cardexpirationmonth", "moisexpiration"),
    "exp_year": ("expyear", "expiryyear", "expirationyear", "cardexpirationyear", "anneeexpiration"),
}
_ALIAS_INDEX = {alias: (fld, prio) for fld, aliases in ALIASES.items() for prio, alias in enumerate(aliases)}
# Colonnes qui, seules, ne suffisent pas à reconnaître un en-tête (trop génériques)
_WEAK = {"name", "type", "category", "kind", "description", "entry", "path", "secure", "web", "exp", "pass",
         "account", "site", "service", "user", "login", "mail", "origin", "pan", "secret"}

# Signatures (colonnes normalisées) → nom du gestionnaire
SIGNATURES: list[tuple[str, set[str]]] = [
    ("Norton Password Manager", {"itemtype", "sitename", "loginurl"}),
    ("Norton Password Manager", {"loginurl", "username", "title"}),
    ("NordPass", {"cardholdername", "cardnumber", "additionalurls"}),
    ("NordPass", {"additionalurls", "username", "note"}),
    ("KeePassXC / KeePass", {"group", "title", "username", "lastmodified"}),
    ("KeePass 2", {"account", "loginname", "website"}),
    ("Bitwarden", {"loginuri", "loginusername", "loginpassword"}),
    ("LastPass", {"grouping", "extra", "fav"}),
    ("Firefox", {"httprealm", "formactionorigin"}),
    ("1Password", {"otpauth", "archived"}),
    ("Dashlane", {"username2", "otpsecret"}),
    ("Proton Pass", {"createtime", "modifytime", "vault"}),
    ("Chrome / Edge / Brave", {"name", "url", "username", "password", "note"}),
    ("Chrome / Edge / Brave", {"name", "url", "username", "password"}),
]

_CARD_TYPES = {"creditcard", "card", "paymentcard", "carte", "cartebancaire", "cartedecredit", "bankcard",
               "payment", "wallet", "debitcard", "cc"}
_NOTE_TYPES = {"note", "notes", "securenote", "securenotes", "notesecurisee", "memo", "text"}
_LOGIN_TYPES = {"login", "logins", "password", "passwords", "identifiant", "motdepasse", "website", "web",
                "account", "credential", "credentials", ""}
_SKIP_TYPES = {"folder": "dossier", "identity": "identité", "identities": "identité", "address": "adresse",
               "contact": "contact", "passkey": "clé d'accès (passkey)", "bankaccount": "compte bancaire",
               "document": "document", "file": "fichier joint", "sshkey": "clé SSH"}


# --- Lecture du fichier -------------------------------------------------------------
def _decode(raw: bytes) -> str:
    for bom, enc in ((codecs.BOM_UTF8, "utf-8-sig"), (codecs.BOM_UTF16_LE, "utf-16"), (codecs.BOM_UTF16_BE, "utf-16")):
        if raw.startswith(bom):
            return raw.decode(enc)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("cp1252", errors="replace")  # exports Excel français


def _delimiter(text: str) -> str:
    sample = "\n".join(text.splitlines()[:HEADER_SCAN_ROWS])
    counts = {d: sample.count(d) for d in (",", ";", "\t")}
    return max(counts, key=counts.get) if any(counts.values()) else ","


def _map_header(row: list[str]) -> tuple[dict[str, int], int]:
    """{champ: index de colonne} + nombre de colonnes « fortes » reconnues."""
    best: dict[str, tuple[int, int]] = {}
    strong = 0
    for idx, name in enumerate(row):
        n = _norm(name)
        if n not in _ALIAS_INDEX:
            continue
        fld, prio = _ALIAS_INDEX[n]
        if n not in _WEAK:
            strong += 1
        if fld not in best or prio < best[fld][1]:
            best[fld] = (idx, prio)
    return {f: i for f, (i, _) in best.items()}, strong


def _find_header(rows: list[list[str]]) -> tuple[int, dict[str, int]]:
    """Cherche la ligne d'en-tête dans les premières lignes (Norton ajoute un bloc de métadonnées)."""
    best = (-1, {}, 0)
    for i, row in enumerate(rows[:HEADER_SCAN_ROWS]):
        mapping, strong = _map_header(row)
        usable = len(mapping) >= 2 and ({"password", "number", "note", "url", "user"} & mapping.keys())
        score = len(mapping) + strong
        if usable and (strong or len(mapping) >= 3) and score > best[2]:
            best = (i, mapping, score)
    if best[0] < 0:
        raise ImportFormatError(tr("Aucune ligne d'en-tête reconnue : le fichier doit contenir des colonnes telles que "
                                "« name / title », « url », « username », « password »."))
    return best[0], best[1]


def detect_source(header: list[str]) -> str:
    cols = {_norm(c) for c in header}
    for name, sig in SIGNATURES:
        if sig <= cols:
            return name
    return "CSV générique"


def load_file(path: str | Path) -> ImportResult:
    path = Path(path)
    size = path.stat().st_size
    if size > MAX_FILE_BYTES:
        raise ImportFormatError(tr("Fichier trop volumineux (50 Mo maximum)."))
    raw = path.read_bytes()
    if raw[:2] == b"PK":
        raise ImportFormatError(tr("Archive ZIP (ex. Dashlane, 1Password .1pux) : extrayez d'abord le fichier CSV."))
    text = _decode(raw)
    stripped = text.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        return parse_json(text)
    if stripped.startswith("<"):
        raise ImportFormatError(tr("Fichier XML/HTML non pris en charge : exportez au format CSV "
                                "(KeePass : Fichier › Exporter › CSV)."))
    return parse_csv(text)


# --- CSV ------------------------------------------------------------------------------
def parse_csv(text: str) -> ImportResult:
    rows = list(csv.reader(io.StringIO(text, newline=""), delimiter=_delimiter(text)))
    rows = [r for r in rows if any(c.strip() for c in r)]
    if not rows:
        raise ImportFormatError(tr("Le fichier est vide."))
    h, mapping = _find_header(rows)
    result = ImportResult(detect_source(rows[h]))
    for lineno, row in enumerate(rows[h + 1:], start=h + 2):
        rec = {f: _clean(row[i]) if i < len(row) else "" for f, i in mapping.items()}
        try:
            _classify(rec, lineno, result)
        except ValueError as exc:
            result.skipped.append(tr('ligne {lineno} : {exc}', lineno=lineno, exc=exc))
    return result


def _classify(rec: dict[str, str], lineno: int, result: ImportResult) -> None:
    group = rec.get("group", "")
    if re.search(r"recycle ?bin|corbeille|trash", group, re.I):
        result.skipped.append(tr('ligne {lineno} : élément de la corbeille ignoré', lineno=lineno))
        return
    kind = _norm(rec.get("type", ""))
    if kind in _SKIP_TYPES:
        result.skipped.append(tr('ligne {lineno} : type « {v} » non pris en charge', lineno=lineno, v=_SKIP_TYPES[kind]))
        return
    favorite, reprompt = _bool(rec.get("favorite", "")), _bool(rec.get("reprompt", ""))

    # LastPass : notes sécurisées (url = http://sn) et cartes dans « extra »
    if rec.get("url", "").lower().rstrip("/") == "http://sn":
        fields = _parse_lastpass_note(rec.get("note", ""))
        if fields.get("notetype", "").lower().replace(" ", "") in ("creditcard", "paymentcard"):
            rec = {**rec, "holder": fields.get("nameoncard", ""), "number": fields.get("number", ""),
                   "cvv": fields.get("securitycode", ""), "expiry": fields.get("expirationdate", ""),
                   "note": fields.get("notes", ""), "url": ""}
            kind = "creditcard"
        else:
            kind, rec = "note", {**rec, "url": ""}

    number = re.sub(r"[\s\-]", "", rec.get("number", ""))
    if kind in _CARD_TYPES or (number and luhn_valid(number) and not rec.get("password")):
        _add_card(rec, lineno, result, favorite, reprompt)
    elif kind in _NOTE_TYPES or (kind in _LOGIN_TYPES and not rec.get("password") and not rec.get("user")
                                 and not rec.get("url") and rec.get("note")):
        _add_note(rec, lineno, result, favorite, reprompt)
    else:  # identifiant (y compris les catégories libres : « Shopping », « Réseaux sociaux »…)
        _add_login(rec, lineno, result, favorite, reprompt)


def _parse_lastpass_note(extra: str) -> dict[str, str]:
    out, last = {}, None
    for line in extra.splitlines():
        m = re.match(r"^([A-Za-z][A-Za-z ]{1,30}):(.*)$", line)
        if m:
            last = _norm(m.group(1))
            out[last] = m.group(2).strip()
        elif last:
            out[last] += "\n" + line
    return out


class _Row:
    """Contexte d'une ligne : conserve les valeurs d'origine masquées pour les replacer dans la note."""

    def __init__(self, lineno: int, result: ImportResult):
        self.lineno, self.result, self.kept = lineno, result, []

    def visible(self, value: str, what: str) -> str:
        masked, found = mask_card_numbers(value)
        if found:
            self.result.warnings.append(tr("ligne {lineno} : numéro de carte détecté dans {what} — masqué (valeur d'origine conservée dans la note chiffrée)", lineno=self.lineno, what=what))
            self.kept.append(f"{what[0].upper()}{what[1:]} " + tr("d'origine : {value}", value=value))
        return masked

    def note(self, note: str) -> str:
        return "\n".join([note] * bool(note) + self.kept)


def _title_from(rec: dict[str, str], row: _Row, fallback: str) -> str:
    title = rec.get("title") or _host(rec.get("url", "")) or rec.get("user") or fallback
    return row.visible(" ".join(title.split()), tr("le titre"))[:200]


def _host(url: str) -> str:
    m = re.match(r"^(?:[a-z][a-z0-9+.\-]*://)?(?:[^@/]*@)?(?:www\.)?([^/:?#\s]+)", url.strip(), re.I)
    return m.group(1).lower() if m and "." in m.group(1) else ""


def _note_with_extras(rec: dict[str, str]) -> str:
    note = rec.get("note", "")
    if rec.get("totp"):
        note = (note + "\n" if note else "") + tr('TOTP : {v}', v=rec['totp'])
    return note


def _add_login(rec, lineno, result: ImportResult, favorite, reprompt) -> None:
    if not rec.get("password") and not rec.get("user"):
        if rec.get("note"):
            _add_note(rec, lineno, result, favorite, reprompt)
            return
        raise ValueError(tr("ni identifiant ni mot de passe"))
    row = _Row(lineno, result)
    title = _title_from(rec, row, tr('Identifiant {lineno}', lineno=lineno))
    user = row.visible(rec.get("user", ""), "l'identifiant")
    url = row.visible(rec.get("url", "").split("\n")[0].strip(), "l'URL")
    result.logins.append(ImportedLogin(title, user, rec.get("password", ""), url, row.note(_note_with_extras(rec)),
                                       favorite, reprompt))


def _add_note(rec, lineno, result: ImportResult, favorite, reprompt) -> None:
    content = _note_with_extras(rec)
    if rec.get("user") or rec.get("password"):
        extra = [tr('Identifiant : {v}', v=rec['user'])] if rec.get("user") else []
        extra += [tr('Mot de passe : {v}', v=rec['password'])] if rec.get("password") else []
        content = "\n".join(extra + ([content] if content else []))
    if not content:
        raise ValueError("note vide")
    row = _Row(lineno, result)
    title = _title_from(rec, row, tr('Note {lineno}', lineno=lineno))
    result.notes.append(ImportedNote(title, row.note(content), favorite, reprompt))


def normalize_expiry(value: str, month: str = "", year: str = "") -> str:
    """Accepte MM/AA, MM/AAAA, MM-AA, MM / AA, AAAA-MM, MMAA, ou mois + année séparés. Retourne MM/AA ou ""."""
    value = value.strip()
    m = (re.fullmatch(r"(\d{1,2})\s*[/\-. ]\s*(\d{2}|\d{4})", value)
         or re.fullmatch(r"(\d{2})(\d{2})", value))
    if m:
        mm, yy = m.group(1), m.group(2)
    elif (m := re.fullmatch(r"(\d{4})\s*[/\-.]\s*(\d{1,2})(?:[/\-.]\d{1,2})?", value)):
        yy, mm = m.group(1), m.group(2)
    elif month.strip() and year.strip():
        mm, yy = month.strip(), year.strip()
    else:
        return ""
    if not (mm.isdigit() and yy.isdigit() and 1 <= int(mm) <= 12 and len(yy) in (2, 4)):
        return ""
    return f"{int(mm):02d}/{yy[-2:]}"


def _add_card(rec, lineno, result: ImportResult, favorite, reprompt) -> None:
    number = re.sub(r"[\s\-]", "", rec.get("number", ""))
    if not number:  # numéro parfois rangé dans une colonne générique (ex. mot de passe)
        for k in ("password", "user", "note", "title"):
            m = _PAN_RE.search(rec.get(k, ""))
            if m and luhn_valid(re.sub(r"\D", "", m.group(0))):
                number = re.sub(r"\D", "", m.group(0))
                break
    if not number.isdigit() or not luhn_valid(number):
        raise ValueError(tr("carte bancaire sans numéro valide (contrôle de Luhn) — non importée"))
    expiry = normalize_expiry(rec.get("expiry", ""), rec.get("exp_month", ""), rec.get("exp_year", ""))
    cvv = rec.get("cvv", "").strip()
    if cvv and not re.fullmatch(r"\d{3,4}", cvv):
        result.warnings.append(tr('ligne {lineno} : CVV illisible — ignoré', lineno=lineno))
        cvv = ""
    missing = [n for n, v in (("expiration", expiry), ("CVV", cvv), ("titulaire", rec.get("holder"))) if not v]
    if missing:
        result.warnings.append(tr('ligne {lineno} : carte importée sans {v} (à compléter)', lineno=lineno, v=', '.join(missing)))
    row = _Row(lineno, result)
    title = row.visible(" ".join((rec.get("title") or f"{card_network(number)} •••• {number[-4:]}").split()),
                        tr("le nom de la carte"))[:200]
    holder = row.visible(" ".join(rec.get("holder", "").split()), tr("le titulaire"))
    # Le numéro lui-même est déjà dans le champ chiffré prévu : inutile de le recopier dans la note.
    row.kept = [k for k in row.kept if number not in re.sub(r"\D", "", k)]
    result.cards.append(ImportedCard(title, holder, number, expiry, cvv, row.note(_note_with_extras(rec)),
                                     favorite, reprompt))


# --- JSON (Bitwarden non chiffré) ----------------------------------------------------------
def parse_json(text: str) -> ImportResult:
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise ImportFormatError(tr('JSON invalide : {exc}', exc=exc)) from exc
    if isinstance(data, dict) and data.get("encrypted"):
        raise ImportFormatError(tr("Export chiffré : réexportez au format « JSON » non chiffré, importez-le, "
                                "puis supprimez le fichier."))
    if not (isinstance(data, dict) and isinstance(data.get("items"), list)):
        raise ImportFormatError(tr("JSON non reconnu (format Bitwarden attendu : objet avec une liste « items »)."))
    result = ImportResult("Bitwarden (JSON)")
    for n, item in enumerate(data["items"], start=1):
        if not isinstance(item, dict):
            continue
        name = _clean(item.get("name")) or tr('Élément {n}', n=n)
        notes = _clean(item.get("notes"))
        for f in item.get("fields") or []:
            if isinstance(f, dict) and f.get("name"):
                notes += ("\n" if notes else "") + f"{_clean(f.get('name'))} : {_clean(f.get('value'))}"
        rec = {"title": name, "note": notes, "favorite": "1" if item.get("favorite") else "",
               "reprompt": "1" if item.get("reprompt") else ""}
        t = item.get("type")
        try:
            if t == 1:
                login = item.get("login") or {}
                uris = [u.get("uri", "") for u in login.get("uris") or [] if isinstance(u, dict)]
                rec.update(user=_clean(login.get("username")), password=_clean(login.get("password")),
                           url=_clean(uris[0] if uris else ""), totp=_clean(login.get("totp")), type="login")
            elif t == 2:
                rec["type"] = "note"
            elif t == 3:
                card = item.get("card") or {}
                rec.update(type="card", holder=_clean(card.get("cardholderName")), number=_clean(card.get("number")),
                           cvv=_clean(card.get("code")), exp_month=_clean(card.get("expMonth")),
                           exp_year=_clean(card.get("expYear")))
            else:
                result.skipped.append(tr('élément {n} ({v}) : type non pris en charge (identité, clé SSH…)', n=n, v=name[:40]))
                continue
            _classify(rec, n, result)
        except ValueError as exc:
            result.skipped.append(tr('élément {n} : {exc}', n=n, exc=exc))
    return result


# --- Fusion dans le coffre -----------------------------------------------------------------
@dataclass
class MergeReport:
    logins: int = 0
    cards: int = 0
    notes: int = 0
    duplicates: int = 0


def _unique(name: str, taken, hint: str = "") -> str:
    if name not in taken:
        return name
    if hint and f"{name} ({hint})" not in taken:
        return f"{name} ({hint})"
    i = 2
    while f"{name} ({i})" in taken:
        i += 1
    return f"{name} ({i})"


def merge_into(vault, result: ImportResult) -> MergeReport:
    """Ajoute les éléments au coffre (sans jamais écraser l'existant). Les doublons exacts sont ignorés.

    N'enregistre pas : l'appelant appelle vault.save().
    """
    from .store import Card, Entry, SecureNote, now_iso
    rep = MergeReport()
    existing = {(e.user, e.password, e.url) for e in vault.entries.values()}
    for it in result.logins:
        if (it.user, it.password, it.url) in existing:
            rep.duplicates += 1
            continue
        existing.add((it.user, it.password, it.url))
        key = _unique(it.title, vault.entries, it.user)
        vault.entries[key] = Entry(it.user, it.password, it.note, it.url, it.favorite, it.reprompt)
        rep.logins += 1
    numbers = {c.number for c in vault.cards.values()}
    for it in result.cards:
        if it.number in numbers:
            rep.duplicates += 1
            continue
        numbers.add(it.number)
        key = _unique(it.title, vault.cards, "•••• " + it.number[-4:])
        vault.cards[key] = Card(it.holder, it.number, it.expiry, it.cvv, it.note, it.favorite, it.reprompt)
        rep.cards += 1
    contents = {n.content for n in vault.notes.values()}
    for it in result.notes:
        if it.content in contents:
            rep.duplicates += 1
            continue
        contents.add(it.content)
        key = _unique(it.title, vault.notes)
        vault.notes[key] = SecureNote(it.content, it.favorite, it.reprompt, now_iso())
        rep.notes += 1
    return rep
