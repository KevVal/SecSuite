"""Identité visuelle de la Security Suite AIO (thème sombre, accent indigo).

Toutes les couleurs, polices et icônes de l'interface sont définies ici.
"""

from __future__ import annotations

import sys
import tkinter as tk
import tkinter.font as tkfont
from tkinter import ttk

# --- Palette ---------------------------------------------------------------
BG = "#0f1420"          # fond de la zone principale
SIDEBAR = "#0a0e17"     # barre latérale
SURFACE = "#161c2a"     # cartes
SURFACE_2 = "#1e2536"   # champs, survol
BORDER = "#283146"
TEXT = "#e7eaf1"
MUTED = "#8b94a8"
# Contrastes vérifiés (WCAG AA, ≥ 4,5:1, cf. tests/test_theme.py) : texte coloré sur toutes les surfaces,
# texte blanc sur les boutons. Le survol ASSOMBRIT les boutons (l'éclaircir faisait chuter le contraste).
ACCENT = "#6887fa"        # texte, indicateurs, bordures
ACCENT_BG = "#4167f9"     # fond derrière du texte blanc (boutons, sélection)
ACCENT_HOVER = "#2f58f8"
START_BG, START_HOVER = "#1a854e", "#187947"
STOP_BG, STOP_HOVER = "#d43c38", "#c62f2b"
DANGER_SOFT_BG = "#3a1f24"
OK = "#2fbf71"
WARN = "#f2a33a"
DANGER = "#f05e5c"

STATUS_COLORS = {"ok": OK, "warn": WARN, "danger": DANGER, "info": ACCENT, "off": MUTED}

# --- Icônes (Segoe Fluent Icons / MDL2 sous Windows, repli texte ailleurs) ---
_GLYPHS = {
    "home": "", "scan": "", "vault": "", "identity": "",
    "network": "", "settings": "", "shield": "", "check": "",
    "warning": "", "error": "", "file": "", "folder": "",
    "copy": "", "add": "", "edit": "", "delete": "",
    "lock": "", "unlock": "", "key": "", "refresh": "",
    "stop": "", "view": "", "info": "",
}
_FALLBACK = {k: "" for k in _GLYPHS}

ICON_FONT_FAMILY: str | None = None
FONT_FAMILY = "Segoe UI"


def icon(name: str) -> str:
    return (_GLYPHS if ICON_FONT_FAMILY else _FALLBACK).get(name, "")


def font(size: int = 10, weight: str = "normal") -> tuple:
    return (FONT_FAMILY, size, weight)


def icon_font(size: int = 12) -> tuple:
    return (ICON_FONT_FAMILY or FONT_FAMILY, size)


def enable_hidpi() -> None:
    """Texte net sur écrans haute résolution (Windows)."""
    if sys.platform == "win32":
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass


def dark_titlebar(window: tk.Misc) -> bool:
    """Barre de titre Windows sombre (DWMWA_USE_IMMERSIVE_DARK_MODE) : sinon une bande blanche coiffe
    chaque fenêtre du thème sombre. Windows 10 20H1+ / 11 ; sans effet ailleurs."""
    if sys.platform != "win32":
        return False
    try:
        import ctypes
        hwnd = ctypes.windll.user32.GetParent(window.winfo_id()) or window.winfo_id()
        value = ctypes.c_int(1)
        for attr in (20, 19):   # 20 = Windows 11 / 10 20H1+, 19 = anciennes builds de Windows 10
            if ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, attr, ctypes.byref(value), ctypes.sizeof(value)) == 0:
                return True
    except Exception:
        pass
    return False


def install_dark_titlebars(root: tk.Tk) -> None:
    """Toutes les fenêtres (principale, dialogues, fiches) reçoivent la barre sombre à leur affichage."""
    done: set[str] = set()

    def on_map(event):
        w = event.widget
        key = str(w)
        if key in done or not isinstance(w, (tk.Tk, tk.Toplevel)):
            return
        done.add(key)
        try:
            if not w.overrideredirect():   # toasts, affichages épinglés : pas de barre de titre
                dark_titlebar(w)
        except tk.TclError:
            pass
    root.bind_class("Toplevel", "<Map>", on_map, add="+")
    root.bind("<Map>", on_map, add="+")


def apply(root: tk.Tk) -> None:
    global ICON_FONT_FAMILY, FONT_FAMILY
    families = set(tkfont.families(root))
    for fam in ("Segoe Fluent Icons", "Segoe MDL2 Assets"):
        if fam in families:
            ICON_FONT_FAMILY = fam
            break
    if "Segoe UI" not in families:
        FONT_FAMILY = "TkDefaultFont"

    root.configure(bg=BG)
    root.option_add("*Font", font(10))
    # Widgets Tk classiques créés sans couleurs explicites : curseur, sélection et menus restent lisibles
    for cls in ("Text", "Entry", "Listbox", "Spinbox"):
        root.option_add(f"*{cls}.background", SURFACE_2)
        root.option_add(f"*{cls}.foreground", TEXT)
        root.option_add(f"*{cls}.insertBackground", TEXT)
        root.option_add(f"*{cls}.selectBackground", ACCENT_BG)
        root.option_add(f"*{cls}.selectForeground", "white")
        root.option_add(f"*{cls}.highlightThickness", 0)
    root.option_add("*Menu.background", SURFACE_2)
    root.option_add("*Menu.foreground", TEXT)
    root.option_add("*Menu.activeBackground", ACCENT_BG)
    root.option_add("*Menu.activeForeground", "white")
    root.option_add("*Menu.relief", "flat")
    install_dark_titlebars(root)

    s = ttk.Style(root)
    s.theme_use("clam")
    s.configure(".", background=BG, foreground=TEXT, bordercolor=BORDER, focuscolor=ACCENT,
                lightcolor=SURFACE, darkcolor=SURFACE, troughcolor=SURFACE_2, font=font(10))

    # Boutons
    for name, bg, hover, fg in (
        ("Accent", ACCENT_BG, ACCENT_HOVER, "white"),
        ("Ghost", SURFACE_2, BORDER, TEXT),
        ("Danger", DANGER_SOFT_BG, "#4d262c", DANGER),
        # Bascules : vert = « Activer / Démarrer / Connecter », rouge = « Désactiver / Arrêter / Déconnecter »
        ("Start", START_BG, START_HOVER, "white"),
        ("Stop", STOP_BG, STOP_HOVER, "white"),
    ):
        s.configure(f"{name}.TButton", background=bg, foreground=fg, borderwidth=0,
                    padding=(16, 9), font=font(10, "bold"), relief="flat")
        s.map(f"{name}.TButton",
              background=[("disabled", SURFACE_2), ("pressed", hover), ("active", hover)],
              foreground=[("disabled", MUTED)])
    s.configure("Big.Accent.TButton", padding=(26, 13), font=font(11, "bold"))

    # Champs de saisie
    s.configure("TEntry", fieldbackground=SURFACE_2, foreground=TEXT, insertcolor=TEXT,
                bordercolor=BORDER, lightcolor=BORDER, darkcolor=BORDER, padding=8)
    s.map("TEntry", bordercolor=[("focus", ACCENT)], lightcolor=[("focus", ACCENT)])

    # Barre de progression
    s.configure("Accent.Horizontal.TProgressbar", background=ACCENT, troughcolor=SURFACE_2,
                bordercolor=SURFACE_2, lightcolor=ACCENT, darkcolor=ACCENT, thickness=6)

    # Tableaux
    s.configure("Treeview", background=SURFACE, fieldbackground=SURFACE, foreground=TEXT,
                bordercolor=SURFACE, rowheight=34, font=font(10), borderwidth=0)
    s.map("Treeview", background=[("selected", SURFACE_2)], foreground=[("selected", TEXT)])
    s.configure("Treeview.Heading", background=SURFACE, foreground=MUTED, relief="flat",
                font=font(9, "bold"), padding=(8, 8), borderwidth=0)
    s.map("Treeview.Heading", background=[("active", SURFACE_2)])
    s.layout("Treeview", [("Treeview.treearea", {"sticky": "nswe"})])
    s.layout("Compact.Treeview", [("Treeview.treearea", {"sticky": "nswe"})])
    s.configure("Compact.Treeview", background=SURFACE, fieldbackground=SURFACE, foreground=TEXT,
                bordercolor=SURFACE, rowheight=24, font=font(9), borderwidth=0)
    s.map("Compact.Treeview", background=[("selected", ACCENT_BG)], foreground=[("selected", "white")])

    for sb in ("TScrollbar", "Vertical.TScrollbar"):
        s.configure(sb, background=SURFACE_2, troughcolor=SURFACE, bordercolor=SURFACE,
                    arrowcolor=MUTED, lightcolor=SURFACE_2, darkcolor=SURFACE_2, gripcount=0, arrowsize=12)
        s.map(sb, background=[("pressed", BORDER), ("active", BORDER)],
              lightcolor=[("active", BORDER)], darkcolor=[("active", BORDER)])

    s.configure("TCombobox", fieldbackground=SURFACE_2, background=SURFACE_2, foreground=TEXT, arrowcolor=MUTED,
                bordercolor=BORDER, lightcolor=BORDER, darkcolor=BORDER, padding=6)
    s.map("TCombobox", fieldbackground=[("readonly", SURFACE_2)], foreground=[("readonly", TEXT)],
          selectbackground=[("readonly", SURFACE_2)], selectforeground=[("readonly", TEXT)])
    root.option_add("*TCombobox*Listbox.background", SURFACE_2)
    root.option_add("*TCombobox*Listbox.foreground", TEXT)
    root.option_add("*TCombobox*Listbox.selectBackground", ACCENT)
    s.configure("TRadiobutton", background=SURFACE, foreground=TEXT, indicatorbackground=SURFACE_2,
                indicatorforeground="white", focuscolor=SURFACE)
    s.map("TRadiobutton", background=[("active", SURFACE)], indicatorbackground=[("selected", ACCENT)])

    for cb, bg, fg in (("TCheckbutton", SURFACE, TEXT), ("Bg.TCheckbutton", BG, MUTED)):
        s.configure(cb, background=bg, foreground=fg, indicatorbackground=SURFACE_2,
                    indicatorforeground="white", indicatormargin=(0, 0, 8, 0), focuscolor=bg)
        s.map(cb, background=[("active", bg)],
              indicatorbackground=[("selected", ACCENT), ("active", BORDER)])
