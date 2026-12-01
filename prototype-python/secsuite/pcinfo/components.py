"""Composants du PC (CPU, mémoire, GPU…) : classement des capteurs, métriques épinglables, overlay.

Module sans Tk : la page « Mon PC » et la fenêtre épinglée (secsuite.ui.overlay) s'appuient dessus,
et tout ce qui est logique (classement, configuration, placement à l'écran) est testable seul.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field

from ..i18n import tr
from .sensors import Sensor

# (clé, titre, sections de l'inventaire matériel affichées dans la fiche détaillée)
COMPONENTS = [
    ("cpu", "Processeur", ("Processeur",)),
    ("ram", "Mémoire", ("Mémoire",)),
    ("gpu", "Carte graphique", ("Carte graphique",)),
    ("disk", "Disques", ("Stockage",)),
    ("net", "Réseau", ("Réseau",)),
    ("temp", "Températures & carte mère", ("Carte mère & BIOS",)),
]
TITLES = {k: t for k, t, _ in COMPONENTS}
SECTIONS = {k: s for k, _, s in COMPONENTS}

UNITS_FMT = {"%": "{:.0f} %", "MHz": "{:.0f} MHz", "GHz": "{:.2f} GHz", "°C": "{:.1f} °C", "W": "{:.1f} W",
             "Go": "{:.2f} Go", "Mo": "{:.0f} Mo", "Ko/s": "{:.1f} Ko/s", "Mo/s": "{:.2f} Mo/s", "RPM": "{:.0f} RPM",
             "V": "{:.3f} V"}


def fmt_value(v, unit: str) -> str:
    if v is None:
        return "—"
    out = UNITS_FMT.get(unit, "{:.2f} " + unit).format(v).strip()
    return out.replace(unit, tr(unit)) if unit in LOCAL_UNITS else out


LOCAL_UNITS = {"Go", "Mo", "Ko/s", "Mo/s"}  # unités françaises traduites à l'affichage (Go → GB)


# --- Nom court du matériel (en-tête des overlays et des fiches) -------------------------------------
_NOISE = [r"\((?:R|TM|C)\)", r"\b(?:CPU|Processor|Processeur)\b", r"@\s*[\d.]+\s*GHz", r"\bwith\s+Radeon.*$",
          r"\b\d+-Core\b", r"\bw/\s*Radeon.*$"]


def short_name(name: str) -> str:
    """« Intel(R) Core(TM) i9-9980XE CPU @ 3.00GHz » → « Intel Core i9 9980XE » (marque, gamme, niveau, modèle).
    « AMD Ryzen 7 5800H with Radeon Graphics » → « AMD Ryzen 7 5800H »."""
    s = str(name or "")
    for pat in _NOISE:
        s = re.sub(pat, " ", s, flags=re.I)
    s = re.sub(r"\b(i[3579])-(\w+)", r"\1 \2", s, flags=re.I)  # i9-9980XE → i9 9980XE
    return " ".join(s.split())


def component_model(component: str, inventory: dict | None) -> str:
    """Modèle affiché à côté du titre (« PROCESSEUR  Intel Core i5 10300H »), ou "" si inconnu."""
    inv = inventory or {}
    first = lambda key: (inv.get(key) or [{}])[0] or {}
    if component == "cpu":
        return short_name(first("cpu").get("Name", ""))
    if component == "gpu":
        gpus = [short_name(g.get("Name", "")) for g in inv.get("gpu") or []]
        dedicated = [g for g in gpus if re.search(r"nvidia|geforce|radeon rx|rtx|gtx|arc", g, re.I)]
        return (dedicated or gpus or [""])[0]
    if component == "ram":
        from .inventory import ram_vendor
        total = (inv.get("system") or {}).get("TotalPhysicalMemory")
        sticks = inv.get("ram") or []
        kind = RAM_KINDS.get((sticks[0] if sticks else {}).get("SMBIOSMemoryType"), "")
        speed = (sticks[0] if sticks else {}).get("ConfiguredClockSpeed") or ""
        size = f"{round(int(total) / 2**30)} {tr('Go')}" if total else ""
        brand = ram_vendor(sticks[0].get("Manufacturer"), sticks[0].get("PartNumber"))[0] if sticks else None
        return " ".join(str(x) for x in (size, kind, f"{speed} MT/s" if speed else "", brand) if x)
    if component == "disk":
        return short_name(first("disks").get("Model", ""))
    if component == "temp":
        b = inv.get("board") or {}
        return " ".join(f"{b.get('Manufacturer', '')} {b.get('Product', '')}".split())
    return ""


RAM_KINDS = {20: "DDR", 21: "DDR2", 24: "DDR3", 26: "DDR4", 34: "DDR5", 30: "LPDDR4", 35: "LPDDR5"}


# --- Classement des capteurs ---------------------------------------------------------------------
_FIXED = {"CPU": "cpu", "Mémoire": "ram", "Disques": "disk", "Réseau": "net", "Batterie": "temp"}
_KEYWORDS = [  # l'ordre compte : « Ryzen 7 … with Radeon Graphics » est un CPU
    ("cpu", ("cpu", "intel core", "ryzen", "processor", "xeon", "pentium", "celeron", "athlon", "threadripper",
             "epyc", "core ultra")),
    ("gpu", ("gpu", "nvidia", "geforce", "radeon", "rtx", "gtx", "intel arc", "graphics", "quadro")),
    ("ram", ("memory", "mémoire", "dimm", "ram")),
    ("disk", ("ssd", "hdd", "nvme", "disk", "disque", "samsung", "western digital", "wdc", "crucial", "kingston",
              "seagate", "toshiba", "sandisk", "sk hynix", "micron", "intel optane")),
    ("net", ("ethernet", "wi-fi", "wifi", "wireless", "network", "réseau", "realtek", "killer", "bluetooth")),
]


def classify(sensor: Sensor, inventory: dict | None = None) -> str:
    """Composant d'un capteur. Les groupes LibreHardwareMonitor portent le nom du matériel :
    on le compare à l'inventaire (modèle exact) puis à des mots-clés. Le reste → carte mère."""
    g = sensor.group
    if g in _FIXED:
        return _FIXED[g]
    if g.startswith("GPU"):
        return "gpu"
    low = g.lower()
    inv = inventory or {}
    for key, items, field_ in (("cpu", "cpu", "Name"), ("gpu", "gpu", "Name"), ("disk", "disks", "Model")):
        for item in inv.get(items) or []:
            name = str(item.get(field_) or "").lower().strip()
            if name and (name in low or low in name):
                return key
    for key, words in _KEYWORDS:
        if any(w in low for w in words):
            return key
    return "temp"


def sensors_for(component: str, sensors: list[Sensor], inventory: dict | None = None) -> list[Sensor]:
    """Capteurs à afficher dans la fiche d'un composant. La fiche « Températures » regroupe en plus
    toutes les températures, ventilateurs et tensions, quel que soit le matériel."""
    out = [s for s in sensors if classify(s, inventory) == component]
    if component == "temp":
        out += [s for s in sensors if s.kind in ("temperature", "fan", "voltage") and s not in out]
    return out


# --- Métriques épinglables -----------------------------------------------------------------------
@dataclass(frozen=True)
class Metric:
    id: str
    label: str        # libellé court affiché dans l'overlay
    component: str
    value: float | None
    unit: str
    maximum: float | None = 100   # échelle du mini-graphique (None = automatique)


def sensor_id(s: Sensor) -> str:
    """Identifiant stable. Le type en fait partie : LibreHardwareMonitor nomme « CPU Core #1 » à la fois
    une tension, une fréquence, une charge et une température du même processeur."""
    return f"s:{s.group}|{s.name}|{s.kind}"


KIND_TITLES = {"temperature": "Températures", "clock": "Fréquences", "load": "Charge", "power": "Puissance",
               "voltage": "Tensions", "fan": "Ventilateurs", "data": "Données", "throughput": "Débit",
               "other": "Autres"}


def tr_sensor(text: str) -> str:
    """Traduit un nom de capteur ou de groupe à l'affichage. Les noms restent en français dans les
    données (ils servent d'identifiants) ; « Charge thread #3 » → tr("Charge thread") + " #3"."""
    m = re.fullmatch(r"(.*?)( #\d+)", text)
    if m:
        return tr(m.group(1)) + m.group(2)
    m = re.fullmatch(r"(Occupation) (.+)", text)
    if m:
        return tr(m.group(1)) + " " + m.group(2)
    if text.startswith("GPU · "):
        return text
    return tr(text)


def sensor_label(s: Sensor) -> str:
    """Libellé court et sans ambiguïté pour l'overlay (« CPU Core #1 (temp.) »)."""
    suffix = {"temperature": "temp.", "clock": "fréq.", "voltage": "tension", "power": "puiss.",
              "load": "charge", "fan": "ventil."}.get(s.kind)
    name = tr_sensor(s.name)
    return f"{name} ({tr(suffix)})" if suffix and suffix not in s.name.lower() else name


def metrics(snap: dict, inventory: dict | None = None) -> list[Metric]:
    """Métriques synthétiques (identifiants stables d'une session à l'autre) + tous les capteurs bruts."""
    out: list[Metric] = []

    def add(mid, label, comp, value, unit, maximum=100):
        out.append(Metric(mid, tr(label) if not mid.startswith("s:") else label, comp, value, unit, maximum))

    add("cpu.load", "CPU", "cpu", snap.get("cpu_percent"), "%")
    add("cpu.clock", "CPU fréq.", "cpu", snap["cpu_mhz"] / 1000 if snap.get("cpu_mhz") else None, "GHz", None)
    add("cpu.temp", "CPU temp.", "cpu", snap.get("cpu_temp"), "°C")
    add("cpu.power", "CPU puiss.", "cpu", snap.get("cpu_power"), "W", None)
    ram = snap.get("ram")
    add("ram.load", "RAM", "ram", ram[2] if ram else None, "%")
    add("ram.used", "RAM utilisée", "ram", ram[0] / 2**30 if ram else None, "Go", ram[1] / 2**30 if ram else None)
    add("gpu.load", "GPU", "gpu", snap.get("gpu_percent"), "%")
    add("gpu.temp", "GPU temp.", "gpu", snap.get("gpu_temp"), "°C")
    add("gpu.power", "GPU puiss.", "gpu", snap.get("gpu_power"), "W", None)
    vram = {s.name: s.value for s in snap.get("sensors", []) if s.group.startswith("GPU") and s.unit == "Mo"}
    if vram.get("VRAM utilisée") is not None:
        add("gpu.vram", "VRAM", "gpu", vram["VRAM utilisée"] / 1024, "Go",
            (vram.get("VRAM totale") or 0) / 1024 or None)
    add("disk.read", "Disque lect.", "disk", (snap.get("disk_read") or 0) / 2**20, "Mo/s", None)
    add("disk.write", "Disque écr.", "disk", (snap.get("disk_write") or 0) / 2**20, "Mo/s", None)
    add("net.down", "Réseau ↓", "net", (snap.get("net_down") or 0) / 1024, "Ko/s", None)
    add("net.up", "Réseau ↑", "net", (snap.get("net_up") or 0) / 1024, "Ko/s", None)
    temps = [t for t in (snap.get("cpu_temp"), snap.get("gpu_temp")) if t is not None]
    add("temp.max", "Temp. max", "temp", max(temps) if temps else None, "°C")
    if snap.get("battery"):
        add("battery", "Batterie", "temp", snap["battery"][0], "%")
    for s in snap.get("sensors", []):
        add(sensor_id(s), sensor_label(s), classify(s, inventory), s.value, s.unit,
            100 if s.unit == "%" else 100 if s.kind == "temperature" else None)
    return out


DEFAULT_METRICS = {
    "cpu": ["cpu.load", "cpu.clock", "cpu.temp", "cpu.power"],
    "ram": ["ram.load", "ram.used"],
    "gpu": ["gpu.load", "gpu.temp", "gpu.power", "gpu.vram"],
    "disk": ["disk.read", "disk.write"],
    "net": ["net.down", "net.up"],
    "temp": ["cpu.temp", "gpu.temp", "temp.max"],
}


# --- Configuration d'un overlay épinglé ----------------------------------------------------------
FORMATS = {"list": "Liste", "line": "Ligne (horizontale)", "graphs": "Graphiques"}
POSITIONS = {"top-left": "En haut à gauche", "top": "En haut au centre", "top-right": "En haut à droite",
             "bottom-left": "En bas à gauche", "bottom": "En bas au centre", "bottom-right": "En bas à droite",
             "free": "Libre (déplacer à la souris)"}
BACKGROUNDS = {"dark": "Sombre", "black": "Noir", "transparent": "Transparent (texte seul)"}
REFRESH = (1.0, 2.0, 5.0)


def _clamp(v, lo, hi, default):
    try:
        return max(lo, min(hi, type(default)(v)))
    except (TypeError, ValueError):
        return default


@dataclass
class OverlayConfig:
    id: str = "overlay"
    title: str = "Mon PC"
    show_title: bool = True
    component: str = ""           # composant d'origine (un seul overlay par composant) ; "" = libre
    subtitle: str = ""            # modèle du matériel affiché après le titre (« Intel Core i5 10300H »)
    show_subtitle: bool = True
    metrics: list = field(default_factory=lambda: list(DEFAULT_METRICS["cpu"]))
    format: str = "list"
    position: str = "top-right"
    x: int = 0                    # utilisé seulement en position « libre »
    y: int = 0
    opacity: float = 0.85
    font_size: int = 10
    background: str = "dark"
    refresh: float = 2.0
    locked: bool = False          # empêche le déplacement à la souris
    click_through: bool = False   # les clics traversent l'overlay (Windows)

    @classmethod
    def from_dict(cls, d: dict | None) -> "OverlayConfig":
        """Relit une configuration enregistrée en corrigeant toute valeur invalide ou hors bornes."""
        base = cls()
        d = dict(d or {})
        c = cls(**{k: d[k] for k in asdict(base) if k in d})
        c.id = str(c.id or base.id)[:40]
        c.title = str(c.title or "")[:60]
        c.show_title = bool(c.show_title)
        if c.component not in TITLES:  # anciennes configurations : retrouvé d'après le titre
            c.component = next((k for k, t in TITLES.items() if t == c.title), "")
        c.subtitle = str(c.subtitle or "")[:80]
        c.show_subtitle = bool(c.show_subtitle)
        c.metrics = [str(m) for m in (c.metrics if isinstance(c.metrics, list) else []) if m][:40]
        c.format = c.format if c.format in FORMATS else base.format
        c.position = c.position if c.position in POSITIONS else base.position
        c.x, c.y = _clamp(c.x, -10000, 10000, 0), _clamp(c.y, -10000, 10000, 0)
        c.opacity = _clamp(c.opacity, 0.2, 1.0, 0.85)
        c.font_size = _clamp(c.font_size, 7, 28, 10)
        c.background = c.background if c.background in BACKGROUNDS else base.background
        c.refresh = min(REFRESH, key=lambda r: abs(r - _clamp(c.refresh, 0.5, 60.0, 2.0)))
        c.locked, c.click_through = bool(c.locked), bool(c.click_through)
        return c

    def to_dict(self) -> dict:
        return asdict(self)


def place(position: str, size: tuple[int, int], area: tuple[int, int, int, int], margin: int = 16,
          free_xy: tuple[int, int] = (0, 0)) -> tuple[int, int]:
    """Coordonnées (x, y) de l'overlay dans la zone de travail `area` = (gauche, haut, droite, bas)."""
    w, h = size
    left, top, right, bottom = area
    if position == "free":  # gardé visible même si l'écran a changé de résolution
        x, y = free_xy
        return max(left, min(x, right - w)), max(top, min(y, bottom - h))
    x = {"left": left + margin, "right": right - w - margin}.get(position.split("-")[-1], (left + right - w) // 2)
    y = top + margin if position.startswith("top") else bottom - h - margin
    return x, y
