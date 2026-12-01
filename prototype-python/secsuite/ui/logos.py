"""Images des lignes du coffre-fort : étoile de favori + logo.

Ordre de priorité du logo :
  1. logo téléchargé (secsuite.vault.favicons : opt-in, demandé directement à chaque site) ;
  2. PNG personnel encodé en Base64 dans DICTIONNAIRE_LOGOS ;
  3. pastille de marque intégrée (secsuite.ui.brands : Google, Amazon, Steam, Visa, Mastercard, N26…) ;
  4. monogramme coloré (initiales).

Le logo (« tuile ») est calculé et mis en cache INDÉPENDAMMENT de l'étoile : basculer un favori
ne change que l'étoile, jamais le logo.
"""

from __future__ import annotations

import base64
import hashlib
import math
from io import BytesIO

from . import brands as B

try:
    from PIL import Image, ImageDraw, ImageFont, ImageTk
    PILLOW_OK = True
except ImportError:
    PILLOW_OK = False

# Logos personnels : {"domaine.tld": "<PNG en Base64>"}. Une entrée illisible est ignorée.
DICTIONNAIRE_LOGOS: dict[str, str] = {}


def normaliser_site(nom_site: str) -> str:
    return (str(nom_site).strip().lower()
            .replace("https://", "").replace("http://", "").replace("www.", "").rstrip("/"))


STAR_ON = (245, 179, 1, 255)
STAR_OFF = (110, 118, 138, 255)
MONO_COLORS = ["#5b7cfa", "#2fbf71", "#f2a33a", "#ef5350", "#a066f5", "#1fb3c8", "#e0679b", "#8a9a5b"]
STAR_W = 18          # largeur de la zone « étoile » (clic = favori)
GAP = 8
SS = 3               # sur-échantillonnage pour un rendu lissé

_photo_cache: dict[tuple, object] = {}
_tile_cache: dict[tuple, object] = {}


def clear_cache() -> None:
    _photo_cache.clear()
    _tile_cache.clear()


def _builtin(site: str) -> bytes | None:
    texte = DICTIONNAIRE_LOGOS.get(normaliser_site(site))
    try:
        return base64.b64decode(texte) if texte else None
    except ValueError:
        return None


def initials(name: str) -> str:
    words = [w for w in "".join(c if c.isalnum() else " " for c in name).split() if w]
    if not words:
        return "?"
    if len(words) == 1:
        return words[0][:2].upper()
    return (words[0][0] + words[1][0]).upper()


def _font(px: int):
    for name in ("segoeuib.ttf", "arialbd.ttf", "DejaVuSans-Bold.ttf"):
        try:
            return ImageFont.truetype(name, px)
        except OSError:
            continue
    return ImageFont.load_default()


def _rgb(hex_color: str) -> tuple[int, int, int]:
    h = hex_color.lstrip("#")
    return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)


def _centered_text(d, px: int, text: str, fill, max_w: float = 0.78, max_h: float = 0.56) -> None:
    size = int(px * (0.62 if len(text) == 1 else 0.5))
    while True:
        f = _font(size)
        box = d.textbbox((0, 0), text, font=f)
        w, h = box[2] - box[0], box[3] - box[1]
        if (w <= px * max_w and h <= px * max_h) or size <= 6:
            break
        size -= max(1, size // 12)
    d.text(((px - w) / 2 - box[0], (px - h) / 2 - box[1]), text, font=f, fill=fill)


def _monogram(name: str, px: int) -> "Image.Image":
    color = MONO_COLORS[int(hashlib.sha256(name.lower().encode()).hexdigest(), 16) % len(MONO_COLORS)]
    img = Image.new("RGBA", (px, px), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.ellipse((0, 0, px - 1, px - 1), fill=color)
    text = initials(name)
    f = _font(int(px * (0.42 if len(text) > 1 else 0.5)))
    box = d.textbbox((0, 0), text, font=f)
    d.text(((px - (box[2] - box[0])) / 2 - box[0], (px - (box[3] - box[1])) / 2 - box[1]), text, font=f,
           fill="white")
    return img


# --- Motifs dessinés des pastilles de marque ----------------------------------------------------
def _paint_google(d, px):
    m, w = px * 0.2, px * 0.14
    box = (m, m, px - m, px - m)
    for start, end, color in ((0, 45, "#4285f4"), (45, 140, "#34a853"), (140, 220, "#fbbc05"),
                              (220, 318, "#ea4335")):
        d.arc(box, start, end, fill=color, width=int(w))
    d.rectangle((px / 2, px / 2 - w / 2, px - m - 1, px / 2 + w / 2), fill="#4285f4")


def _paint_microsoft(d, px):
    m, g = px * 0.2, px * 0.04
    c = (px - 2 * m - g) / 2
    for i, color in enumerate(("#f25022", "#7fba00", "#00a4ef", "#ffb900")):
        x, y = m + (i % 2) * (c + g), m + (i // 2) * (c + g)
        d.rectangle((x, y, x + c, y + c), fill=color)


def _two_circles(img, px, left, right, middle):
    r, cy = px * 0.24, px / 2
    lx, rx = px / 2 - r * 0.55, px / 2 + r * 0.55
    a = Image.new("L", img.size, 0)
    ImageDraw.Draw(a).ellipse((lx - r, cy - r, lx + r, cy + r), fill=255)
    b = Image.new("L", img.size, 0)
    ImageDraw.Draw(b).ellipse((rx - r, cy - r, rx + r, cy + r), fill=255)
    from PIL import ImageChops
    img.paste(Image.new("RGBA", img.size, left), (0, 0), a)
    img.paste(Image.new("RGBA", img.size, right), (0, 0), b)
    img.paste(Image.new("RGBA", img.size, middle), (0, 0), ImageChops.multiply(a, b))


def _paint_play(d, px):
    w, h = px * 0.36, px * 0.4
    x0, y0 = px / 2 - w * 0.4, px / 2 - h / 2
    d.polygon([(x0, y0), (x0, y0 + h), (x0 + w, px / 2)], fill="white")


def _brand_tile(brand: "B.Brand", px: int) -> "Image.Image":
    img = Image.new("RGBA", (px, px), (0, 0, 0, 0))
    mask = Image.new("L", (px, px), 0)
    ImageDraw.Draw(mask).rounded_rectangle((0, 0, px - 1, px - 1), radius=int(px * 0.24), fill=255)
    img.paste(Image.new("RGBA", (px, px), _rgb(brand.bg) + (255,)), (0, 0), mask)
    d = ImageDraw.Draw(img)
    if brand.painter == "google":
        _paint_google(d, px)
    elif brand.painter == "microsoft":
        _paint_microsoft(d, px)
    elif brand.painter == "mastercard":
        _two_circles(img, px, "#eb001b", "#f79e1b", "#ff5f00")
    elif brand.painter == "maestro":
        _two_circles(img, px, "#ed0006", "#0099df", "#6c6bbd")
    elif brand.painter == "play":
        _paint_play(d, px)
    if brand.text:
        _centered_text(d, px, brand.text, brand.fg)
    if brand.bg.lower() in ("#ffffff", "#fff"):  # fond blanc : léger contour pour le thème sombre
        ImageDraw.Draw(img).rounded_rectangle((0, 0, px - 1, px - 1), radius=int(px * 0.24),
                                              outline=(210, 214, 222, 255), width=max(1, px // 22))
    return img


def tile(name: str, logo_png: bytes | None = None, brand: "B.Brand | None" = None, px: int = 66):
    """Image PIL carrée du logo (sans étoile) : PNG fourni > pastille de marque > monogramme."""
    if logo_png:
        ident = ("png", hashlib.sha256(logo_png).hexdigest())
    elif brand is not None:
        ident = ("brand", brand.id)
    else:
        ident = ("mono", name.lower())
    key = ident + (px,)
    if key in _tile_cache:
        return _tile_cache[key]
    img = None
    if logo_png:
        try:
            img = Image.open(BytesIO(logo_png)).convert("RGBA").resize((px, px), Image.Resampling.LANCZOS)
        except Exception:  # PNG corrompu → repli sur la marque / le monogramme
            img = None
            ident = ("brand", brand.id) if brand is not None else ("mono", name.lower())
    if img is None:
        img = _brand_tile(brand, px) if brand is not None else _monogram(name, px)
    _tile_cache[key] = (img, ident)
    return img, ident


def _star(draw, cx: float, cy: float, r: float, on: bool) -> None:
    pts = []
    for i in range(10):
        a = -math.pi / 2 + i * math.pi / 5
        rr = r if i % 2 == 0 else r * 0.45
        pts.append((cx + rr * math.cos(a), cy + rr * math.sin(a)))
    if on:
        draw.polygon(pts, fill=STAR_ON)
    else:
        draw.polygon(pts, outline=STAR_OFF, width=max(1, int(r / 5)))


def compose(name: str, logo_png: bytes | None, favorite: bool | None, size: int = 22,
            brand: "B.Brand | None" = None):
    """Image PIL [étoile][logo] d'une ligne (testable sans Tk). Retourne (image, identifiant du logo)."""
    star_w = STAR_W + GAP if favorite is not None else 0
    logo, ident = tile(name, logo_png, brand, size * SS)
    canvas = Image.new("RGBA", ((star_w + size) * SS, size * SS), (0, 0, 0, 0))
    if favorite is not None:
        _star(ImageDraw.Draw(canvas), STAR_W / 2 * SS, size / 2 * SS, 7.5 * SS, favorite)
    canvas.paste(logo, (star_w * SS, 0), logo)
    return canvas.resize((star_w + size, size), Image.Resampling.LANCZOS), ident


def row_image(name: str, logo_png: bytes | None, favorite: bool | None, size: int = 22,
              brand: "B.Brand | None" = None):
    """PhotoImage [étoile][logo] pour une ligne de Treeview, ou None sans Pillow / sans fenêtre Tk.

    favorite=None : pas d'étoile.
    """
    if not PILLOW_OK:
        return None
    _, ident = tile(name, logo_png, brand, size * SS)
    key = ident + (favorite, size)
    if key in _photo_cache:
        return _photo_cache[key]
    img, _ = compose(name, logo_png, favorite, size, brand)
    try:
        photo = ImageTk.PhotoImage(img)
    except Exception:  # pas de fenêtre Tk (tests)
        return None
    _photo_cache[key] = photo
    return photo


def logo_bytes(site: str, domain: str | None, cache) -> bytes | None:
    """Logo téléchargé (si le cache est fourni) puis logo personnel intégré, sinon None."""
    if domain and cache is not None:
        data = cache.get(domain)
        if data:
            return data
    return _builtin(domain or site)


def logo_pour(nom_site: str, taille: int = 45):
    """Compatibilité : PhotoImage du logo (personnel ou marque intégrée), ou None."""
    data, brand = _builtin(nom_site), B.find(nom_site)
    return row_image(nom_site, data, None, taille, brand) if (data or brand) else None
