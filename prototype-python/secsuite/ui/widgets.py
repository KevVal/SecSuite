"""Composants graphiques réutilisables (barre latérale, cartes, bouclier, boîtes de dialogue)."""

from __future__ import annotations

import os
import queue
import threading
import tkinter as tk
from tkinter import ttk
from typing import Callable

from . import theme as T
from ..i18n import tr


_RESULTS: "queue.Queue[tuple[tk.Misc, Callable, object]]" = queue.Queue()
_POLLING: set[str] = set()


def wheel_notches(accum: float, delta: float, step: float = 120.0) -> tuple[float, int]:
    """Convertit un delta de molette/pavé tactile en crans entiers.

    Une molette classique envoie delta = ±120 par cran. Un pavé tactile de précision
    (ordinateur portable) envoie des deltas PLUS PETITS et parfois FRACTIONNAIRES à chaque
    micro-geste : l'ancienne formule ``int(delta / 120)`` les tronquait à 0, donc rien ne
    défilait sans souris. On accumule donc le reliquat entre les événements et on ne défile
    que lorsque le total franchit un cran. Renvoie (nouvel accumulateur, nombre de crans signés).
    """
    accum += delta
    notches = int(accum / step)   # troncature vers 0 : garde le reste dans l'accumulateur
    accum -= notches * step
    return accum, notches


def _apply_wheel(canvas: tk.Misc, delta_str: str) -> None:
    """Fait défiler `canvas` d'après le delta BRUT (%D) d'un <MouseWheel>, lu côté Tcl.

    On lit la CHAÎNE brute (et non `event.delta`) car tkinter convertit %D via ``getint()`` et
    met ``delta = 0`` dès que le delta est FRACTIONNAIRE — ce que fait un pavé tactile haute
    résolution sous Tk 9. Résultat : sans cette lecture brute, aucun défilement au trackpad.
    """
    try:
        delta = float(delta_str)
    except (TypeError, ValueError):
        return
    accum, notches = wheel_notches(getattr(canvas, "_wheel_accum", 0.0), delta)
    canvas._wheel_accum = accum
    if notches:
        canvas.yview_scroll(-notches, "units")


# Classes de widgets qui gèrent EUX-MÊMES la molette (binding de classe Tcl) : on les laisse faire
# pour ne pas défiler deux fois (le widget natif ET la zone qui l'entoure).
_NATIVE_WHEEL = {"Treeview", "Listbox", "Text", "TCombobox", "Spinbox"}


def register_scroll_region(region: tk.Misc, canvas: tk.Misc) -> None:
    """Déclare que tout survol de `region` (ou d'un de ses descendants) fait défiler `canvas`.

    Le routage se fait par position du pointeur (voir install_global_wheel), pas par Enter/Leave :
    un <Leave> se déclenche aussi quand le pointeur passe du conteneur vers un ENFANT (NotifyInferior),
    ce qui débindait la molette dès qu'on survolait un élément plein-largeur comme ceux de la barre
    latérale → aucun défilement. Ici, chaque événement molette retrouve la zone réelle sous le pointeur.
    """
    region._wheel_canvas = canvas
    canvas._wheel_accum = getattr(canvas, "_wheel_accum", 0.0)


def _find_scroll_canvas(widget) -> "tk.Misc | None":
    """Remonte la hiérarchie depuis `widget` jusqu'à une zone déclarée scrollable ; renvoie son canvas."""
    while widget is not None:
        canvas = getattr(widget, "_wheel_canvas", None)
        if canvas is not None:
            return canvas
        widget = getattr(widget, "master", None)
    return None


def _canvas_under_pointer(root: tk.Misc, x, y) -> "tk.Misc | None":
    """Zone scrollable sous le pointeur (coords écran), ou None. Ignore les widgets natifs qui gèrent
    déjà le défilement eux-mêmes (Treeview/Listbox/Text…) pour ne pas défiler deux fois."""
    try:
        w = root.winfo_containing(int(x), int(y))
    except (TypeError, ValueError, tk.TclError):
        return None
    if w is None:
        return None
    try:
        if w.winfo_class() in _NATIVE_WHEEL:
            return None
    except tk.TclError:
        return None
    return _find_scroll_canvas(w)


def install_global_wheel(root: tk.Misc) -> None:
    """Installe le défilement molette ET pavé tactile, routé vers la zone scrollable réellement sous
    le pointeur (barre latérale repliable comprise), via un unique binding global.

    Deux événements distincts sous Tk 9 :
      * <MouseWheel>      : molette classique (delta ±120 par cran) — lecture du delta BRUT.
      * <TouchpadScroll>  : pavé tactile de PRÉCISION (ce que n'émet PAS <MouseWheel>). On décode
        (dx, dy) via tk::PreciseScrollDeltas et on défile comme les widgets natifs de Tk 9
        (throttle 1 événement sur 5 pour une vitesse cohérente avec eux).
    """
    def on_wheel(delta_str, x, y):
        canvas = _canvas_under_pointer(root, x, y)
        if canvas is not None:
            _apply_wheel(canvas, delta_str)

    def on_touchpad(serial, d_packed, x, y):
        try:
            if int(serial) % 5 != 0:          # même throttle que Treeview/Listbox/Text sous Tk 9
                return
            _dx, dy = root.tk.call("tk::PreciseScrollDeltas", d_packed)
            dy = int(dy)
        except (tk.TclError, ValueError, TypeError):
            return
        if dy == 0:
            return
        canvas = _canvas_under_pointer(root, x, y)
        if canvas is not None:
            canvas.yview_scroll(-dy, "units")

    cb_wheel = root.register(on_wheel)
    cb_touch = root.register(on_touchpad)
    root.tk.call("bind", "all", "<MouseWheel>", cb_wheel + " %D %X %Y")
    root.tk.call("bind", "all", "<TouchpadScroll>", cb_touch + " %# %D %X %Y")


def _win_clipboard_text() -> str | None:
    """Lit le texte du presse-papiers via l'API Windows (CF_UNICODETEXT). Repli quand Tk échoue à le récupérer
    (bug connu : `clipboard_get` demande un type que certaines sources, comme les navigateurs, ne fournissent pas)."""
    if os.name != "nt":
        return None
    import ctypes
    from ctypes import wintypes
    CF_UNICODETEXT = 13
    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32
    user32.OpenClipboard.argtypes = [wintypes.HWND]
    user32.GetClipboardData.restype = wintypes.HANDLE
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalLock.argtypes = [wintypes.HANDLE]
    kernel32.GlobalUnlock.argtypes = [wintypes.HANDLE]
    if not user32.OpenClipboard(None):
        return None
    try:
        if not user32.IsClipboardFormatAvailable(CF_UNICODETEXT):
            return None
        handle = user32.GetClipboardData(CF_UNICODETEXT)
        if not handle:
            return None
        ptr = kernel32.GlobalLock(handle)
        if not ptr:
            return None
        try:
            return ctypes.c_wchar_p(ptr).value
        finally:
            kernel32.GlobalUnlock(handle)
    finally:
        user32.CloseClipboard()


def _entry_clipboard_text(widget) -> str | None:
    """Texte du presse-papiers, robuste : Tk d'abord, puis repli API Windows si Tk ne renvoie rien."""
    for getter in (lambda: widget.clipboard_get(),
                   lambda: widget.selection_get(selection="CLIPBOARD")):
        try:
            text = getter()
            if text:
                return text
        except tk.TclError:
            continue
    return _win_clipboard_text()


def _entry_paste(widget) -> str:
    text = _entry_clipboard_text(widget)
    if text is None:
        return "break"
    try:
        if widget.selection_present():
            widget.delete("sel.first", "sel.last")
    except (tk.TclError, AttributeError):
        pass
    try:
        widget.insert("insert", text)
    except tk.TclError:
        pass
    return "break"


def _entry_copy(widget, cut: bool = False) -> str:
    try:
        sel = widget.selection_get()
    except tk.TclError:
        return "break"
    widget.clipboard_clear()
    widget.clipboard_append(sel)
    if cut:
        try:
            widget.delete("sel.first", "sel.last")
        except tk.TclError:
            pass
    return "break"


def _entry_select_all(widget) -> str:
    try:
        widget.selection_range(0, "end")
        widget.icursor("end")
    except tk.TclError:
        pass
    return "break"


def install_entry_context_menu(root: tk.Misc) -> None:
    """Copier/Coller FIABLE sur tous les champs de saisie (ttk.Entry, tk.Entry, ttk.Combobox) : menu clic droit
    + raccourcis, en lisant le presse-papiers à la main (indépendant du comportement par défaut de Tk, qui peut
    ne pas coller selon le clavier / la cible X). Posé une fois sur la fenêtre via les liaisons de classe."""
    menu = tk.Menu(root, tearoff=0)
    menu._target = None   # type: ignore[attr-defined]
    menu.add_command(label=tr("Couper"), command=lambda: _entry_copy(menu._target, cut=True))   # type: ignore[attr-defined]
    menu.add_command(label=tr("Copier"), command=lambda: _entry_copy(menu._target))              # type: ignore[attr-defined]
    menu.add_command(label=tr("Coller"), command=lambda: _entry_paste(menu._target))             # type: ignore[attr-defined]
    menu.add_separator()
    menu.add_command(label=tr("Tout sélectionner"), command=lambda: _entry_select_all(menu._target))  # type: ignore[attr-defined]

    def popup(event):
        w = event.widget
        try:
            w.focus_set()
        except tk.TclError:
            return
        menu._target = w   # type: ignore[attr-defined]
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            menu.grab_release()
        return "break"

    # Raccourcis BRUTS (Ctrl+V/C/X/A) liés à nos gestionnaires robustes, qui renvoient "break" → l'évènement
    # virtuel par défaut (<<Paste>>…) n'est PAS aussi déclenché, donc pas de double action. Le menu appelle les
    # mêmes fonctions directement. On couvre les variantes clavier (minuscule/majuscule, AZERTY).
    for cls in ("TEntry", "Entry", "TCombobox"):
        root.bind_class(cls, "<Button-3>", popup)
        for seq in ("<Control-v>", "<Control-V>"):
            root.bind_class(cls, seq, lambda e: _entry_paste(e.widget))
        for seq in ("<Control-c>", "<Control-C>"):
            root.bind_class(cls, seq, lambda e: _entry_copy(e.widget))
        for seq in ("<Control-x>", "<Control-X>"):
            root.bind_class(cls, seq, lambda e: _entry_copy(e.widget, cut=True))
        for seq in ("<Control-a>", "<Control-A>"):
            root.bind_class(cls, seq, lambda e: _entry_select_all(e.widget))


def _drain(root: tk.Misc) -> None:
    """Exécuté dans le thread UI : distribue les résultats des tâches de fond (Tk n'est pas thread-safe)."""
    try:
        while True:
            widget, on_done, result = _RESULTS.get_nowait()
            try:
                if widget.winfo_exists():
                    on_done(result)
            except tk.TclError:
                pass
    except queue.Empty:
        pass
    try:
        root.after(40, _drain, root)
    except tk.TclError:
        _POLLING.discard(str(root))


def run_in_background(widget: tk.Misc, work: Callable, on_done: Callable) -> None:
    """Exécute work() hors du thread UI puis on_done(résultat | exception) dans le thread UI.

    Doit être appelé depuis le thread UI ; le thread de travail ne touche jamais à Tk.
    """
    root = widget.winfo_toplevel()
    root = root.nametowidget(".") if root.master else root
    if str(root) not in _POLLING:
        _POLLING.add(str(root))
        root.after(40, _drain, root)

    def runner():
        try:
            result = work()
        except Exception as exc:
            result = exc
        _RESULTS.put((widget, on_done, result))
    threading.Thread(target=runner, daemon=True).start()


class NavItem(tk.Frame):
    """Entrée de menu latéral avec indicateur de sélection et survol."""

    def __init__(self, master, icon: str, label: str, command: Callable):
        super().__init__(master, bg=T.SIDEBAR, cursor="hand2")
        self.command = command
        self.selected = False
        self.bar = tk.Frame(self, bg=T.SIDEBAR, width=3)
        self.bar.pack(side="left", fill="y")
        self.icon = tk.Label(self, text=T.icon(icon), font=T.icon_font(13), bg=T.SIDEBAR, fg=T.MUTED, width=3)
        self.icon.pack(side="left", padx=(14, 4), pady=11)
        self.label = tk.Label(self, text=label, font=T.font(10, "bold"), bg=T.SIDEBAR, fg=T.MUTED, anchor="w")
        self.label.pack(side="left", fill="x", expand=True)
        for w in (self, self.icon, self.label):
            w.bind("<Button-1>", lambda e: self.command())
            w.bind("<Enter>", lambda e: self._paint(hover=True))
            w.bind("<Leave>", lambda e: self._paint())

    def set_selected(self, value: bool) -> None:
        self.selected = value
        self._paint()

    def _paint(self, hover: bool = False) -> None:
        bg = T.SURFACE if (self.selected or hover) else T.SIDEBAR
        fg = T.TEXT if (self.selected or hover) else T.MUTED
        for w in (self, self.icon, self.label):
            w.configure(bg=bg)
        self.icon.configure(fg=T.ACCENT if self.selected else fg)
        self.label.configure(fg=fg)
        self.bar.configure(bg=T.ACCENT if self.selected else bg)


class NavSection(tk.Frame):
    """En-tête de section repliable du menu latéral : un clic plie/déplie ses sous-éléments."""

    def __init__(self, master, icon: str, title: str, expanded: bool = True):
        super().__init__(master, bg=T.SIDEBAR)
        self._open = expanded
        head = tk.Frame(self, bg=T.SIDEBAR, cursor="hand2")
        head.pack(fill="x")
        self.chevron = tk.Label(head, text="▾" if expanded else "▸", font=T.font(9), bg=T.SIDEBAR, fg=T.MUTED, width=2)
        self.chevron.pack(side="left", padx=(12, 0), pady=9)
        self.icon = tk.Label(head, text=T.icon(icon), font=T.icon_font(12), bg=T.SIDEBAR, fg=T.MUTED, width=2)
        self.icon.pack(side="left", padx=(0, 4))
        self.title = tk.Label(head, text=title, font=T.font(9, "bold"), bg=T.SIDEBAR, fg=T.MUTED, anchor="w")
        self.title.pack(side="left", fill="x", expand=True)
        self.body = tk.Frame(self, bg=T.SIDEBAR)
        if expanded:
            self.body.pack(fill="x")
        for w in (head, self.chevron, self.icon, self.title):
            w.bind("<Button-1>", lambda e: self.toggle())
            w.bind("<Enter>", lambda e: self._hover(True))
            w.bind("<Leave>", lambda e: self._hover(False))

    def toggle(self) -> None:
        self._open = not self._open
        self.chevron.configure(text="▾" if self._open else "▸")
        if self._open:
            self.body.pack(fill="x")
        else:
            self.body.pack_forget()

    def open(self) -> None:
        if not self._open:
            self.toggle()

    def _hover(self, on: bool) -> None:
        fg = T.TEXT if on else T.MUTED
        for w in (self.title, self.chevron, self.icon):
            w.configure(fg=fg)


class Card(tk.Frame):
    """Carte à fond légèrement plus clair, avec bordure fine."""

    def __init__(self, master, padding: int = 20, **kw):
        super().__init__(master, bg=T.SURFACE, highlightthickness=1, highlightbackground=T.BORDER,
                         highlightcolor=T.BORDER, **kw)
        self.body = tk.Frame(self, bg=T.SURFACE)
        self.body.pack(fill="both", expand=True, padx=padding, pady=padding)


class ShieldBadge(tk.Canvas):
    """Grand bouclier vectoriel coloré selon l'état (ok / warn / danger)."""

    def __init__(self, master, size: int = 120, bg: str = T.SURFACE):
        super().__init__(master, width=size, height=size, bg=bg, highlightthickness=0)
        self.size = size
        self.set_state("ok")

    def set_state(self, state: str) -> None:
        self.delete("all")
        s, color = self.size, T.STATUS_COLORS.get(state, T.MUTED)
        # halo
        self.create_oval(s * .04, s * .04, s * .96, s * .96, fill=_mix(color, T.SURFACE, .18), outline="")
        # bouclier
        # Les points doublés restent anguleux, les autres sont lissés (spline)
        shape = [(.5, .15), (.5, .15), (.78, .25), (.78, .25), (.77, .52), (.66, .73), (.5, .86), (.5, .86),
                 (.34, .73), (.23, .52), (.22, .25), (.22, .25)]
        pts = [c * s for xy in shape for c in xy]
        self.create_polygon(pts, fill=color, outline=color, smooth=True, width=2)
        if state == "ok":
            self.create_line(s * .37, s * .49, s * .47, s * .59, s * .64, s * .40, fill="white", width=s * .055,
                             capstyle="round", joinstyle="round")
        else:
            self.create_line(s * .5, s * .34, s * .5, s * .55, fill="white", width=s * .055, capstyle="round")
            self.create_oval(s * .465, s * .63, s * .535, s * .70, fill="white", outline="")


def _mix(c1: str, c2: str, ratio: float) -> str:
    a = [int(c1[i:i + 2], 16) for i in (1, 3, 5)]
    b = [int(c2[i:i + 2], 16) for i in (1, 3, 5)]
    return "#" + "".join(f"{round(x * ratio + y * (1 - ratio)):02x}" for x, y in zip(a, b))


def status_pill(master, text: str, state: str, bg: str = T.SURFACE) -> tk.Label:
    color = T.STATUS_COLORS.get(state, T.MUTED)
    return tk.Label(master, text=f"  ●  {tr(text)}  ", fg=color, bg=_mix(color, bg, .16), font=T.font(9, "bold"))


def set_toggle(button: ttk.Button, active: bool, start_text: str, stop_text: str, busy: str | None = None) -> None:
    """Bouton bascule unique : inactif → « start_text » en vert ; actif → « stop_text » en rouge.
    `busy` (« Connexion… », « Activation… ») : bouton désactivé avec ce libellé tant que l'opération dure."""
    if busy:
        button.configure(text=busy)
        button.state(["disabled"])
        return
    button.state(["!disabled"])
    button.configure(text=stop_text if active else start_text, style="Stop.TButton" if active else "Start.TButton")


def page_header(master, title: str, subtitle: str = "") -> tk.Frame:
    f = tk.Frame(master, bg=T.BG)
    tk.Label(f, text=title, font=T.font(20, "bold"), fg=T.TEXT, bg=T.BG).pack(anchor="w")
    if subtitle:
        tk.Label(f, text=subtitle, font=T.font(10), fg=T.MUTED, bg=T.BG).pack(anchor="w", pady=(2, 0))
    return f


def label(master, text: str = "", size: int = 10, weight: str = "normal", fg: str = T.TEXT,
          bg: str = T.SURFACE, **kw) -> tk.Label:
    wl = kw.pop("wraplength", None)
    lbl = tk.Label(master, text=text, font=T.font(size, weight), fg=fg, bg=bg, **kw)
    if wl:
        # `wraplength` devient un MAXIMUM : le texte se replie sur la largeur réellement disponible, pour ne
        # jamais être coupé en fenêtré. Garde anti-boucle (on ne reconfigure que si la cible change nettement).
        lbl.configure(wraplength=wl)
        lbl._wl = wl

        def _reflow(e):
            target = max(80, min(wl, e.width - 6))
            if abs(getattr(lbl, "_wl", 0) - target) > 2:
                lbl._wl = target
                lbl.configure(wraplength=target)
        lbl.bind("<Configure>", _reflow)
    return lbl


class Toast(tk.Toplevel):
    """Notification éphémère en bas à droite de la fenêtre. Les toasts s'EMPILENT (avant : superposés au même
    endroit, seul le dernier restait lisible) ; un clic ferme ; durée selon la gravité ; au plus MAX visibles."""

    MAX = 4
    _stack: list["Toast"] = []

    def __init__(self, root: tk.Misc, message: str, state: str = "ok", ms: int | None = None):
        from .notify import TOAST_MS
        super().__init__(root)
        self.root = root
        self.overrideredirect(True)
        self.attributes("-topmost", True)
        self.configure(bg=T.STATUS_COLORS.get(state, T.ACCENT))
        inner = tk.Frame(self, bg=T.SURFACE_2)
        inner.pack(padx=(4, 0))
        glyph = {"ok": "check", "warn": "warning", "danger": "error"}.get(state, "info")
        row = tk.Frame(inner, bg=T.SURFACE_2)
        row.pack()
        tk.Label(row, text=T.icon(glyph), font=T.icon_font(12), fg=T.STATUS_COLORS.get(state, T.ACCENT),
                 bg=T.SURFACE_2, padx=12).pack(side="left")
        tk.Label(row, text=message, bg=T.SURFACE_2, fg=T.TEXT, font=T.font(10), padx=12, pady=10,
                 wraplength=420, justify="left").pack(side="left")
        for w in (self, inner, row, *row.winfo_children()):
            w.bind("<Button-1>", lambda e: self.close())
        Toast._stack.append(self)
        while len(Toast._stack) > self.MAX:
            Toast._stack[0].close()
        self._layout()
        self.after(ms or TOAST_MS.get(state, 3000), self.close)

    def close(self) -> None:
        if self in Toast._stack:
            Toast._stack.remove(self)
        try:
            self.destroy()
        except tk.TclError:
            pass
        self._layout()

    def _layout(self) -> None:
        try:
            top = self.root.winfo_toplevel()
            bottom = top.winfo_rooty() + top.winfo_height() - 24
            right = top.winfo_rootx() + top.winfo_width() - 24
        except tk.TclError:
            return
        for t in reversed(Toast._stack):   # le plus récent en bas
            try:
                t.update_idletasks()
                bottom -= t.winfo_height()
                t.geometry(f"+{right - t.winfo_width()}+{bottom}")
                bottom -= 8
            except tk.TclError:
                continue


class Dialog(tk.Toplevel):
    """Boîte de dialogue modale au thème de l'application."""

    def __init__(self, master, title: str, width: int = 440):
        super().__init__(master)
        self.title(title)
        self.configure(bg=T.SURFACE)
        self.resizable(False, False)
        self.transient(master.winfo_toplevel())
        self.result = None
        self.body = tk.Frame(self, bg=T.SURFACE)
        self.body.pack(fill="both", expand=True, padx=24, pady=(20, 8))
        label(self.body, title, 14, "bold").pack(anchor="w", pady=(0, 12))
        self.buttons = tk.Frame(self, bg=T.SURFACE)
        self.buttons.pack(fill="x", padx=24, pady=(8, 20))
        self.minsize(width, 0)
        self.bind("<Escape>", lambda e: self.destroy())

    def field(self, text: str, value: str = "", show: str | None = None) -> ttk.Entry:
        label(self.body, text, 9, "bold", T.MUTED).pack(anchor="w", pady=(6, 3))
        e = ttk.Entry(self.body, show=show or "")
        e.insert(0, value)
        e.pack(fill="x")
        return e

    def show_modal(self):
        self.update_idletasks()
        top = self.master.winfo_toplevel()
        x = top.winfo_rootx() + (top.winfo_width() - self.winfo_width()) // 2
        y = top.winfo_rooty() + (top.winfo_height() - self.winfo_height()) // 3
        self.geometry(f"+{max(x, 0)}+{max(y, 0)}")
        self.grab_set()
        self.wait_window()
        return self.result


def confirm(master, title: str, message: str, danger: bool = False) -> bool:
    d = Dialog(master, title)
    label(d.body, message, 10, fg=T.MUTED, wraplength=380, justify="left").pack(anchor="w")

    def ok():
        d.result = True
        d.destroy()
    ttk.Button(d.buttons, text=tr("Confirmer"), style="Danger.TButton" if danger else "Accent.TButton",
               command=ok).pack(side="right")
    ttk.Button(d.buttons, text=tr("Annuler"), style="Ghost.TButton", command=d.destroy).pack(side="right", padx=8)
    return bool(d.show_modal())


def alert(master, title: str, message: str, state: str = "info") -> None:
    d = Dialog(master, title)
    row = tk.Frame(d.body, bg=T.SURFACE)
    row.pack(fill="x")
    glyph = {"ok": "check", "warn": "warning", "danger": "error"}.get(state, "info")
    tk.Label(row, text=T.icon(glyph), font=T.icon_font(22), fg=T.STATUS_COLORS.get(state, T.ACCENT),
             bg=T.SURFACE).pack(side="left", anchor="n", padx=(0, 14))
    if len(message) > 600 or message.count("\n") > 14:
        # Message long (sortie d'outil système…) : zone défilante, jamais tronquée par l'écran
        box = tk.Frame(row, bg=T.SURFACE)
        box.pack(side="left", fill="both", expand=True)
        txt = tk.Text(box, width=64, height=16, wrap="word", bg=T.SURFACE_2, fg=T.TEXT, relief="flat",
                      font=T.font(9), padx=8, pady=6)
        sb = ttk.Scrollbar(box, orient="vertical", command=txt.yview)
        txt.configure(yscrollcommand=sb.set)
        txt.insert("1.0", message)
        txt.configure(state="disabled")
        txt.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
    else:
        label(row, message, 10, fg=T.TEXT, wraplength=360, justify="left").pack(side="left", anchor="w")
    ttk.Button(d.buttons, text=tr("OK"), style="Accent.TButton", command=d.destroy).pack(side="right")
    d.show_modal()


def make_tree(parent, columns, tree_title: str | None = None, height: int | None = None,
              selectmode: str = "extended", sort: bool = True) -> ttk.Treeview:
    """Tableau stylé + barre de défilement. columns = [(id, titre, largeur, étirable)].
    `sort` (défaut) : clic sur un en-tête = tri de la liste (croissant / décroissant), avec flèche. Le tri
    est ignoré sur un arbre HIÉRARCHIQUE (lignes à enfants, ex. processus) pour ne pas casser sa structure."""
    wrap = tk.Frame(parent, bg=T.SURFACE)
    wrap.pack(fill="both", expand=True, padx=1, pady=(0, 1))
    tree = ttk.Treeview(wrap, columns=[c[0] for c in columns], selectmode=selectmode,
                        show="tree headings" if tree_title else "headings", **({"height": height} if height else {}))
    titles: dict[str, str] = {}
    if tree_title:
        tree.heading("#0", text=tree_title, anchor="w")
        tree.column("#0", width=260, anchor="w")
        titles["#0"] = tree_title
    for cid, title, width, stretch in columns:
        tree.heading(cid, text=title, anchor="w")
        tree.column(cid, width=width, stretch=stretch, anchor="w")
        titles[cid] = title
    sb = ttk.Scrollbar(wrap, orient="vertical", command=tree.yview)
    tree.configure(yscrollcommand=sb.set)
    tree.pack(side="left", fill="both", expand=True)
    sb.pack(side="right", fill="y")
    for name, color in (("ok", T.OK), ("warn", T.WARN), ("danger", T.DANGER), ("muted", T.MUTED), ("info", T.ACCENT)):
        tree.tag_configure(name, foreground=color)
    if sort:
        _attach_sorting(tree, titles)
    return tree


def _attach_sorting(tree: ttk.Treeview, titles: dict) -> None:
    state = {"col": None, "rev": False}

    def cell(iid, col):
        return tree.item(iid, "text") if col == "#0" else tree.set(iid, col)

    def sort_key(s: str):
        s = (s or "").strip()
        num = s.replace(" ", "").replace("\xa0", "").replace(" ", "").replace(",", ".")
        try:
            return (0, float(num))     # tri numérique pour PID, compteurs… ; sinon alphabétique
        except ValueError:
            return (1, s.lower())

    def do_sort(col):
        kids = tree.get_children("")
        if any(tree.get_children(k) for k in kids):   # arbre hiérarchique : ne pas trier
            return
        rev = (not state["rev"]) if state["col"] == col else False
        for i, k in enumerate(sorted(kids, key=lambda k: sort_key(cell(k, col)), reverse=rev)):
            tree.move(k, "", i)
        state["col"], state["rev"] = col, rev
        for c, base in titles.items():
            tree.heading(c, text=base + (("  ▼" if rev else "  ▲") if c == col else ""))

    for c, base in titles.items():
        if base:   # pas de tri sur une colonne sans titre (ex. colonne « copier »)
            tree.heading(c, command=lambda cc=c: do_sort(cc))


class Tabs(tk.Frame):
    """Onglets « segmentés » ; chaque onglet est un Frame affiché à la demande."""

    def __init__(self, master, on_change: Callable | None = None):
        super().__init__(master, bg=T.BG)
        self.bar = tk.Frame(self, bg=T.BG)
        self.bar.pack(fill="x", pady=(0, 14))
        self.body = tk.Frame(self, bg=T.BG)
        self.body.pack(fill="both", expand=True)
        self.tabs: dict[str, tuple[tk.Label, tk.Frame]] = {}
        self.current: str | None = None
        self.on_change = on_change

    def add(self, key: str, title: str) -> tk.Frame:
        btn = tk.Label(self.bar, text=title, font=T.font(10, "bold"), bg=T.BG, fg=T.MUTED, padx=16, pady=8, cursor="hand2")
        btn.pack(side="left", padx=(0, 4))
        btn.bind("<Button-1>", lambda e: self.select(key))
        frame = tk.Frame(self.body, bg=T.BG)
        self.tabs[key] = (btn, frame)
        if self.current is None:
            self.select(key, notify=False)
        return frame

    def select(self, key: str, notify: bool = True) -> None:
        for k, (btn, frame) in self.tabs.items():
            active = k == key
            btn.configure(bg=T.SURFACE_2 if active else T.BG, fg=T.TEXT if active else T.MUTED)
            if active:
                frame.pack(fill="both", expand=True)
            else:
                frame.pack_forget()
        self.current = key
        if self.on_change and notify:
            self.on_change(key)


class Sparkline(tk.Canvas):
    """Mini-graphique temps réel (60 derniers points)."""

    def __init__(self, master, color: str = T.ACCENT, height: int = 54, maximum: float | None = 100, bg: str = T.SURFACE):
        super().__init__(master, height=height, bg=bg, highlightthickness=0)
        self.color, self.maximum, self.values = color, maximum, []
        self.bind("<Configure>", lambda e: self.redraw())

    def push(self, value: float | None) -> None:
        self.values = (self.values + [value or 0.0])[-60:]
        self.redraw()

    def redraw(self) -> None:
        self.delete("all")
        w, h = self.winfo_width(), self.winfo_height()
        if w < 4 or len(self.values) < 2:
            return
        top = self.maximum or max(max(self.values) * 1.15, 1e-6)
        step = w / 59
        x0 = w - step * (len(self.values) - 1)
        pts = []
        for i, v in enumerate(self.values):
            pts += [x0 + i * step, h - 2 - (min(v, top) / top) * (h - 6)]
        fill = _mix(self.color, self["bg"], .22)
        self.create_polygon([pts[0], h] + pts + [pts[-2], h], fill=fill, outline="")
        self.create_line(pts, fill=self.color, width=2, smooth=True)


def open_uri(widget: tk.Misc, uri: str) -> str:
    """Ouvre un lien ; les adresses internes des navigateurs sont copiées (elles ne s'ouvrent pas de l'extérieur)."""
    import os
    import webbrowser
    if uri.startswith(("edge://", "chrome://", "about:")):
        widget.clipboard_clear()
        widget.clipboard_append(uri)
        return "copied"
    if uri.startswith("ms-settings:") and os.name == "nt":
        os.startfile(uri)
        return "opened"
    webbrowser.open(uri)
    return "opened"


class ScrollFrame(tk.Frame):
    """Zone défilante verticale (molette incluse) ; placez le contenu dans `.inner`."""

    def __init__(self, master, bg: str = T.SURFACE):
        super().__init__(master, bg=bg)
        self.canvas = tk.Canvas(self, bg=bg, highlightthickness=0, bd=0)
        sb = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview)
        self.inner = tk.Frame(self.canvas, bg=bg)
        win = self.canvas.create_window((0, 0), window=self.inner, anchor="nw")
        self.inner.bind("<Configure>", lambda e: self.canvas.configure(scrollregion=self.canvas.bbox("all")))
        self.canvas.bind("<Configure>", lambda e: self.canvas.itemconfigure(win, width=e.width))
        self.canvas.configure(yscrollcommand=sb.set)
        self.canvas.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        # Molette ET pavé tactile : zone déclarée scrollable ; le routage global (install_global_wheel)
        # fait défiler ce canvas quand le pointeur est au-dessus, sans dépendre d'Enter/Leave.
        register_scroll_region(self, self.canvas)

    def scroll_top(self):
        self.canvas.yview_moveto(0)
