"""Guides pratiques de sécurité et de confidentialité."""

from ..i18n import tr
from .content import CATEGORIES as _CATEGORIES_FR
from .content import GUIDES as _GUIDES_FR


def texts(guide: dict) -> list[str]:
    """Tous les textes français d'un guide (pour l'inventaire des traductions)."""
    out = [guide["title"], guide["summary"], guide["category"]]
    for b in guide["blocks"]:
        if b[0] == "steps":
            out += [b[1], *b[2]]
        else:
            out.append(b[1])
    out += [label for label, _ in guide.get("links", [])]
    return out


def _localize(g: dict) -> dict:
    """Copie du guide dans la langue de l'interface (le contenu source reste en français)."""
    blocks = [(b[0], tr(b[1]), [tr(x) for x in b[2]]) if b[0] == "steps" else (b[0], tr(b[1])) for b in g["blocks"]]
    return {**g, "title": tr(g["title"]), "summary": tr(g["summary"]), "category": tr(g["category"]),
            "blocks": blocks, "links": [(tr(label), uri) for label, uri in g.get("links", [])]}


CATEGORIES = [tr(c) for c in _CATEGORIES_FR]
GUIDES = [_localize(g) for g in _GUIDES_FR]


def search(query: str = "", category: str | None = None) -> list[dict]:
    q = query.strip().lower()
    out = []
    for g in GUIDES:
        if category and g["category"] != category:
            continue
        if q:
            haystack = " ".join([g["title"], g["summary"]] + [
                " ".join(b[2]) if b[0] == "steps" else b[1] for b in g["blocks"]]).lower()
            if q not in haystack:
                continue
        out.append(g)
    return out


__all__ = ["CATEGORIES", "GUIDES", "search"]
