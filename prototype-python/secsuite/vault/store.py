"""Coffre-fort (identifiants, cartes bancaires, notes) : modèle de données et persistance atomique.

Contenu chiffré (JSON) : {"entries": {site: Entry}, "cards": {libellé: Card}, "notes": {titre: SecureNote}}.
Les sections "cards" et "notes", ainsi que les champs ajoutés après coup (url, favorite, reprompt),
sont optionnels à la lecture : les coffres antérieurs restent lisibles. Le portage Rust
(core-engine/password-vault) lit et réécrit exactement les mêmes champs (voir docs/architecture.md).
"""

from __future__ import annotations

import hmac
import json
import os
import re
import secrets
import string
import tempfile
from dataclasses import asdict, dataclass, fields
from datetime import date, datetime
from pathlib import Path

from . import crypto
from .crypto import DEFAULT_KDF, KdfParams
from ..i18n import tr


@dataclass
class Entry:
    user: str
    password: str
    note: str = ""
    url: str = ""            # adresse de connexion (sert aussi à retrouver le logo du site)
    favorite: bool = False
    reprompt: bool = False   # « mot de passe du coffre-fort requis » pour voir/copier/modifier


@dataclass
class Card:
    holder: str           # nom et prénom tels qu'imprimés sur la carte
    number: str           # chiffres uniquement
    expiry: str           # MM/AA (peut être vide pour une carte importée incomplète)
    cvv: str
    note: str = ""
    favorite: bool = False
    reprompt: bool = False

    @property
    def masked(self) -> str:
        return "•••• " + self.number[-4:] if len(self.number) >= 4 else "••••"

    @property
    def grouped(self) -> str:
        """Numéro groupé par 4 (format American Express 4-6-5 géré)."""
        n = self.number
        if len(n) == 15 and n[:2] in ("34", "37"):
            return f"{n[:4]} {n[4:10]} {n[10:]}"
        return " ".join(n[i:i + 4] for i in range(0, len(n), 4))

    def is_expired(self, today: date | None = None) -> bool:
        m = re.fullmatch(r"(\d{2})/(\d{2})", self.expiry)
        if not m:
            return False
        month, year = int(m.group(1)), 2000 + int(m.group(2))
        today = today or date.today()
        return (year, month) < (today.year, today.month)


@dataclass
class SecureNote:
    content: str
    favorite: bool = False
    reprompt: bool = False
    updated: str = ""     # ISO 8601 (heure locale), purement informatif


def now_iso() -> str:
    return datetime.now().replace(microsecond=0).isoformat()


def _load(cls, data: dict):
    """Instancie une dataclass en ignorant les champs inconnus (coffre écrit par une version plus récente)."""
    known = {f.name for f in fields(cls)}
    return cls(**{k: v for k, v in data.items() if k in known})


def normalize_card(holder: str, number: str, expiry: str, cvv: str) -> tuple[str, str, str, str]:
    """Valide et normalise les champs d'une carte ; lève ValueError avec un message clair."""
    from ..darkweb.identity import luhn_valid
    holder = " ".join(holder.split())
    number = re.sub(r"[\s-]", "", number)
    if not holder:
        raise ValueError(tr("Le nom du titulaire est obligatoire."))
    if not number.isdigit() or not luhn_valid(number):
        raise ValueError(tr("Numéro de carte invalide (contrôle de Luhn)."))
    m = re.fullmatch(r"\s*(\d{1,2})\s*/\s*(\d{2}|\d{4})\s*", expiry)
    if not m or not 1 <= int(m.group(1)) <= 12:
        raise ValueError("Date d'expiration invalide (format MM/AA).")
    expiry = f"{int(m.group(1)):02d}/{m.group(2)[-2:]}"
    cvv = cvv.strip()
    if not re.fullmatch(r"\d{3,4}", cvv):
        raise ValueError(tr("Le CVV doit contenir 3 ou 4 chiffres."))
    return holder, number, expiry, cvv


class Vault:
    """Coffre-fort déverrouillé en mémoire. La clé dérivée n'est jamais écrite sur disque."""

    def __init__(self, path: Path, key: bytes, salt: bytes, params: KdfParams,
                 entries: dict[str, Entry] | None = None, cards: dict[str, Card] | None = None,
                 notes: dict[str, SecureNote] | None = None):
        self.path = Path(path)
        self._key = key
        self._salt = salt
        self._params = params
        self.entries: dict[str, Entry] = entries or {}
        self.cards: dict[str, Card] = cards or {}
        self.notes: dict[str, SecureNote] = notes or {}

    # --- Cycle de vie -----------------------------------------------------
    @classmethod
    def create(cls, path: Path, master_password: str, params: KdfParams = DEFAULT_KDF) -> "Vault":
        path = Path(path)
        if path.exists():
            raise FileExistsError(tr('Un coffre-fort existe déjà : {path}', path=path))
        salt = crypto.new_salt()
        vault = cls(path, crypto.derive_key(master_password, salt, params), salt, params)
        vault.save()
        return vault

    @classmethod
    def open(cls, path: Path, master_password: str) -> "Vault":
        path = Path(path)
        document = path.read_text(encoding="utf-8")
        _, salt, params = crypto.parse_header(document)
        key = crypto.derive_key(master_password, salt, params)
        raw = crypto.decrypt_document(key, document)
        data = json.loads(raw.decode("utf-8"))
        entries = {site: _load(Entry, f) for site, f in data.get("entries", {}).items()}
        cards = {label: _load(Card, f) for label, f in data.get("cards", {}).items()}
        notes = {title: _load(SecureNote, f) for title, f in data.get("notes", {}).items()}
        return cls(path, key, salt, params, entries, cards, notes)

    def verify_master(self, master_password: str) -> bool:
        """Vérifie le mot de passe maître (re-dérivation Argon2id, comparaison à temps constant).

        Sert à l'option « mot de passe du coffre-fort requis ». Coûteux (~0,5 s) : hors du thread UI.
        """
        try:
            candidate = crypto.derive_key(master_password, self._salt, self._params)
        except ValueError:
            return False
        return hmac.compare_digest(candidate, self._key)

    def save(self) -> None:
        payload = json.dumps({"entries": {s: asdict(e) for s, e in self.entries.items()},
                              "cards": {k: asdict(c) for k, c in self.cards.items()},
                              "notes": {t: asdict(n) for t, n in self.notes.items()}})
        document = crypto.encrypt_document(self._key, self._salt, self._params, payload.encode("utf-8"))
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # Écriture atomique : un crash ne laisse jamais un coffre à moitié écrit.
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".vault-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(document)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise

    def reload(self) -> None:
        """Relit le fichier et le déchiffre avec la clé déjà en mémoire (sans redemander le mot de passe).
        Permet de refléter une écriture faite par un autre composant (ex. ajout d'une note de clés de secours
        depuis la page 2FA). Sans effet si le fichier n'existe pas encore."""
        if not self.path.exists():
            return
        raw = crypto.decrypt_document(self._key, self.path.read_text(encoding="utf-8"))
        data = json.loads(raw.decode("utf-8"))
        self.entries = {site: _load(Entry, f) for site, f in data.get("entries", {}).items()}
        self.cards = {label: _load(Card, f) for label, f in data.get("cards", {}).items()}
        self.notes = {title: _load(SecureNote, f) for title, f in data.get("notes", {}).items()}

    # --- Identifiants -------------------------------------------------------
    def set(self, site: str, user: str, password: str, note: str = "", *, url: str | None = None,
            favorite: bool | None = None, reprompt: bool | None = None) -> None:
        """Ajoute ou remplace un identifiant. Les options laissées à None conservent leur valeur actuelle."""
        site = site.strip()
        if not site:
            raise ValueError(tr("Le nom du site est obligatoire."))
        old = self.entries.get(site, Entry("", ""))
        self.entries[site] = Entry(user=user, password=password, note=note or "",
                                   url=old.url if url is None else url.strip(),
                                   favorite=old.favorite if favorite is None else favorite,
                                   reprompt=old.reprompt if reprompt is None else reprompt)

    def delete(self, site: str) -> None:
        del self.entries[site]

    # --- Cartes bancaires -----------------------------------------------------
    def set_card(self, label: str, holder: str, number: str, expiry: str, cvv: str, note: str = "", *,
                 favorite: bool | None = None, reprompt: bool | None = None) -> Card:
        label = label.strip()
        if not label:
            raise ValueError(tr("Donnez un nom à la carte (ex. « Visa perso »)."))
        holder, number, expiry, cvv = normalize_card(holder, number, expiry, cvv)
        old = self.cards.get(label)
        card = self.cards[label] = Card(
            holder, number, expiry, cvv, note or "",
            favorite=(old.favorite if old else False) if favorite is None else favorite,
            reprompt=(old.reprompt if old else False) if reprompt is None else reprompt)
        return card

    def delete_card(self, label: str) -> None:
        del self.cards[label]

    # --- Notes sécurisées -------------------------------------------------------
    def set_note(self, title: str, content: str, *, favorite: bool | None = None,
                 reprompt: bool | None = None) -> SecureNote:
        title = title.strip()
        if not title:
            raise ValueError(tr("Donnez un titre à la note."))
        old = self.notes.get(title)
        note = self.notes[title] = SecureNote(
            content,
            favorite=(old.favorite if old else False) if favorite is None else favorite,
            reprompt=(old.reprompt if old else False) if reprompt is None else reprompt,
            updated=now_iso())
        return note

    def delete_note(self, title: str) -> None:
        del self.notes[title]

    # --- Commun -------------------------------------------------------------------
    KINDS = ("entries", "cards", "notes")

    def rename(self, kind: str, old: str, new: str) -> None:
        """Renomme un élément (kind = entries | cards | notes) sans perdre ses options."""
        items = getattr(self, kind)
        new = new.strip()
        if not new:
            raise ValueError(tr("Le nom ne peut pas être vide."))
        if new != old and new in items:
            raise ValueError(tr('« {new} » existe déjà.', new=new))
        items[new] = items.pop(old)

    def toggle_favorite(self, kind: str, key: str) -> bool:
        item = getattr(self, kind)[key]
        item.favorite = not item.favorite
        return item.favorite

    def favorites(self) -> list[tuple[str, str, object]]:
        """[(kind, clé, élément)] de tous les favoris, triés par nom."""
        out = [(kind, key, item) for kind in self.KINDS for key, item in getattr(self, kind).items() if item.favorite]
        return sorted(out, key=lambda t: t[1].lower())


# --- Générateur ---------------------------------------------------------------
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?"
CHARSETS = {
    "lower": string.ascii_lowercase,
    "upper": string.ascii_uppercase,
    "digits": string.digits,
    "symbols": SYMBOLS,
}


def charset_size(lower: bool = True, upper: bool = True, digits: bool = True, symbols: bool = True) -> int:
    flags = {"lower": lower, "upper": upper, "digits": digits, "symbols": symbols}
    return sum(len(CHARSETS[k]) for k, on in flags.items() if on)


def generate_password(length: int = 20, symbols: bool = True, *, lower: bool = True, upper: bool = True,
                      digits: bool = True) -> str:
    """Mot de passe aléatoire (module secrets) contenant au moins un caractère de chaque jeu choisi."""
    flags = {"lower": lower, "upper": upper, "digits": digits, "symbols": symbols}
    classes = [CHARSETS[k] for k, on in flags.items() if on]
    if not classes:
        raise ValueError(tr("Choisissez au moins un type de caractères."))
    if length < max(4, len(classes)):
        raise ValueError("Longueur minimale : 4 caractères.")
    if length > 256:
        raise ValueError("Longueur maximale : 256 caractères.")
    alphabet = "".join(classes)
    while True:
        pwd = "".join(secrets.choice(alphabet) for _ in range(length))
        if all(any(c in cls for c in pwd) for cls in classes):
            return pwd
