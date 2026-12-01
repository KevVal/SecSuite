"""Page « Analyse du trafic » : capture et analyse des paquets envoyés / reçus (style Wireshark).

Disposition Wireshark : barre de capture, barre de filtre d'affichage (verte = valide, rouge = erreur),
liste des paquets colorée par protocole, détail par couche, vue hexadécimale. Onglets supplémentaires :
conversations, processus (qui envoie / reçoit quoi) et statistiques (débit ↑ ↓, protocoles).
Toute la logique est dans secsuite.network.capture : cette page ne fait qu'afficher.
"""

from __future__ import annotations

import sys
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, ttk

from ...i18n import tr
from ...network.capture import (CaptureSession, FilterError, Frame, compile_filter, dissect, follow_stream, hexdump,
                                read_capture, write_pcapng)
from ...network.capture.sources import (available_interfaces, local_addresses, make_source, npcap_version,
                                         reset_npcap)
from ...network.firewall import Firewall
from ...pcinfo.inventory import fmt_bytes
from ...system import is_admin
from .. import theme as T
from ..elevate import admin_call, is_cancel
from ..process_menu import ProcessMenu, ProcTarget
from .traffic_watch import WatchPanel
from ..widgets import (Card, Sparkline, Tabs, alert, label, open_uri, page_header, run_in_background, set_toggle,
                       status_pill)

NPCAP_URL = "https://npcap.com/#download"
MAX_ROWS = 20_000          # lignes gardées dans la liste (le tampon de capture en garde bien plus)
MONO = ("Consolas", 9)

ROW_COLORS = {             # fonds façon « règles de coloration » de Wireshark, adaptés au thème sombre
    "bad": "#4a1c22", "syn": "#23262e", "tcp": "#1a2130", "udp": "#17263a", "dns": "#123040", "tls": "#1b3027",
    "http": "#25381c", "arp": "#3b3517", "icmp": "#3b1f35", "quic": "#1f2a44", "wg": "#2b2245", "other": "#1c1f27",
}
QUICK_FILTERS = ["tcp", "udp", "dns", "tls", "http", "quic", "icmp || icmpv6", "arp", "dir == up", "dir == down",
                 "tcp.flags.syn == 1 && tcp.flags.ack == 0", "tcp.flags.reset == 1", "tls.handshake.type == 1",
                 "!(ip.addr == 10.0.0.0/8 || ip.addr == 172.16.0.0/12 || ip.addr == 192.168.0.0/16)",
                 "frame.len > 1000", 'process == "chrome.exe"']


def _row_tag(p) -> str:
    f = p.fields
    if f.get("_ws.malformed") or f.get("tcp.flags.reset"):
        return "bad"
    if f.get("tcp.flags.syn") or f.get("tcp.flags.fin"):
        return "syn"
    for key in ("dns", "http", "tls", "arp", "quic", "wg"):
        if f.get(key):
            return key
    if f.get("icmp") or f.get("icmpv6"):
        return "icmp"
    return "tcp" if f.get("tcp") else "udp" if f.get("udp") else "other"


def _ascii(data: bytes) -> str:
    return "".join(chr(b) if 32 <= b < 127 or b in (9, 10, 13) else "." for b in data)


class TrafficPage(tk.Frame):
    def __init__(self, master, app):
        super().__init__(master, bg=T.BG)
        self.app = app
        self.session = CaptureSession(set())
        self.engine, self.interfaces = "raw", []
        self.filter_text = ""
        self.filter_fn = None
        self.shown: dict[str, object] = {}     # iid → Packet affiché
        self.shown_upto = 0                     # dernier n° de paquet déjà examiné pour la liste
        self._poll_job = None
        self._started_at = 0.0
        self._fw_hint_shown = False
        self._style()
        page_header(self, tr("Analyse du trafic"),
                    tr("Tous les paquets envoyés et reçus par ce PC, décodés protocole par protocole, comme Wireshark.")
                    ).pack(fill="x", pady=(0, 12))
        self._build_toolbar()
        self.tabs = Tabs(self, on_change=lambda k: self._refresh_stats(force=True))
        self.tabs.pack(fill="both", expand=True)
        self._build_packets(self.tabs.add("packets", tr("Paquets")))
        self._build_convs(self.tabs.add("convs", tr("Conversations")))
        self._build_procs(self.tabs.add("procs", tr("Processus")))
        self._build_stats(self.tabs.add("stats", tr("Statistiques")))
        self.watch = None
        self.watch_panel = WatchPanel(self.tabs.add("watch", tr("Surveiller un programme")), self)
        self.status = label(self, "", 9, fg=T.MUTED, bg=T.BG, anchor="w")
        self.status.pack(fill="x", pady=(6, 0))

    # ======================================================================= construction
    def _style(self):
        s = ttk.Style(self)
        for name in ("Packets.Treeview", "Detail.Treeview"):
            s.layout(name, s.layout("Treeview"))
            s.configure(name, background=T.SURFACE, fieldbackground=T.SURFACE, foreground=T.TEXT, rowheight=22,
                        font=MONO, borderwidth=0)
            s.map(name, background=[("selected", T.ACCENT)], foreground=[("selected", "white")])

    def _tree(self, parent, columns, style="Packets.Treeview", show="headings", height=None):
        wrap = tk.Frame(parent, bg=T.SURFACE)
        tree = ttk.Treeview(wrap, columns=[c[0] for c in columns], show=show, style=style,
                            **({"height": height} if height else {}))
        for cid, title, width, stretch in columns:
            tree.heading(cid, text=title, anchor="w")
            tree.column(cid, width=width, stretch=stretch, anchor="w")
        sb = ttk.Scrollbar(wrap, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=sb.set)
        tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        return wrap, tree

    def _build_toolbar(self):
        bar = Card(self, padding=12)
        bar.pack(fill="x", pady=(0, 10))
        row = tk.Frame(bar.body, bg=T.SURFACE)
        row.pack(fill="x")
        label(row, tr("Interface"), 9, "bold", T.MUTED).pack(side="left")
        self.iface_var = tk.StringVar()
        self.iface_box = ttk.Combobox(row, textvariable=self.iface_var, state="readonly", width=46)
        self.iface_box.pack(side="left", padx=(8, 10))
        self.start_btn = ttk.Button(row, text=tr("Démarrer la capture"), style="Start.TButton", command=self.toggle)
        self.start_btn.pack(side="left")
        ttk.Button(row, text=tr("Effacer"), style="Ghost.TButton", command=self.clear).pack(side="left", padx=(8, 0))
        ttk.Button(row, text=tr("Enregistrer…"), style="Ghost.TButton", command=self.save).pack(side="right")
        ttk.Button(row, text=tr("Ouvrir…"), style="Ghost.TButton", command=self.open_file).pack(side="right", padx=8)
        self.autoscroll = tk.BooleanVar(value=True)
        ttk.Checkbutton(row, text=tr("Défilement auto"), variable=self.autoscroll).pack(side="right", padx=8)

        frow = tk.Frame(bar.body, bg=T.SURFACE)
        frow.pack(fill="x", pady=(10, 0))
        label(frow, tr("Filtre"), 9, "bold", T.MUTED).pack(side="left")
        self.filter_var = tk.StringVar()
        self.filter_entry = tk.Entry(frow, textvariable=self.filter_var, font=MONO, bg=T.SURFACE_2, fg=T.TEXT,
                                     insertbackground=T.TEXT, relief="flat", highlightthickness=1,
                                     highlightbackground=T.BORDER, highlightcolor=T.ACCENT)
        self.filter_entry.pack(side="left", fill="x", expand=True, padx=(8, 8), ipady=6)
        self.filter_entry.bind("<Return>", lambda e: self.apply_filter())
        self.filter_var.trace_add("write", lambda *a: self._check_filter())
        ttk.Button(frow, text=tr("Appliquer"), style="Accent.TButton", command=self.apply_filter).pack(side="left")
        ttk.Button(frow, text="✕", style="Ghost.TButton", width=3,
                   command=lambda: (self.filter_var.set(""), self.apply_filter())).pack(side="left", padx=(6, 6))
        self.quick = ttk.Combobox(frow, values=QUICK_FILTERS, state="readonly", width=24)
        self.quick.set(tr("Filtres rapides"))
        self.quick.pack(side="left")
        self.quick.bind("<<ComboboxSelected>>", lambda e: (self.filter_var.set(self.quick.get()), self.apply_filter()))
        self.filter_msg = label(bar.body, "", 9, fg=T.MUTED, anchor="w", justify="left", wraplength=1000)
        self.filter_msg.pack(fill="x", pady=(6, 0))
        erow = tk.Frame(bar.body, bg=T.SURFACE)  # état de Npcap : détecté (version) ou non
        erow.pack(fill="x", pady=(4, 0))
        self.npcap_pill = tk.Frame(erow, bg=T.SURFACE)
        self.npcap_pill.pack(side="left")
        ttk.Button(erow, text=tr("Re-détecter"), style="Ghost.TButton",
                   command=lambda: self._load_interfaces(redetect=True)).pack(side="right")
        self.npcap_link = label(erow, tr("Télécharger Npcap"), 9, "bold", T.ACCENT, cursor="hand2")
        self.npcap_link.bind("<Button-1>", lambda e: open_uri(self, NPCAP_URL))
        self.engine_info = label(bar.body, "", 9, fg=T.MUTED, anchor="w", justify="left", wraplength=1000)
        self.engine_info.pack(fill="x", pady=(4, 0))
        self.hint = tk.Frame(bar.body, bg=T.SURFACE)  # bandeau « réception filtrée par le pare-feu »

    def _build_packets(self, f):
        pw = ttk.PanedWindow(f, orient="vertical")
        pw.pack(fill="both", expand=True)
        top = tk.Frame(pw, bg=T.SURFACE)
        wrap, self.plist = self._tree(top, [
            ("no", tr("N°"), 70, False), ("time", tr("Temps"), 90, False), ("dir", "", 34, False),
            ("src", tr("Source"), 190, False), ("dst", tr("Destination"), 190, False),
            ("proto", tr("Protocole"), 90, False), ("len", tr("Longueur"), 80, False),
            ("proc", tr("Processus"), 130, False), ("info", tr("Info"), 520, True)])
        wrap.pack(fill="both", expand=True)
        for tag, bg in ROW_COLORS.items():
            self.plist.tag_configure(tag, background=bg)
        self.plist.bind("<<TreeviewSelect>>", lambda e: self._show_selected())
        self.plist.bind("<Button-3>", self._context_menu)
        self.plist.bind("<Double-1>", lambda e: self.follow())
        pw.add(top, weight=3)

        mid = tk.Frame(pw, bg=T.SURFACE)
        wrap, self.detail = self._tree(mid, [("value", "", 600, True)], style="Detail.Treeview", show="tree")
        self.detail.column("#0", width=380, stretch=False)
        wrap.pack(fill="both", expand=True)
        pw.add(mid, weight=2)

        bottom = tk.Frame(pw, bg=T.SURFACE)
        self.hex = tk.Text(bottom, height=8, bg=T.SURFACE, fg=T.TEXT, relief="flat", font=MONO, wrap="none",
                           insertbackground=T.TEXT, padx=10, pady=6)
        self.hex.pack(fill="both", expand=True)
        self.hex.configure(state="disabled")
        pw.add(bottom, weight=1)

        self.menu = tk.Menu(self, tearoff=0, bg=T.SURFACE_2, fg=T.TEXT, activebackground=T.ACCENT_BG,
                            activeforeground="white", relief="flat")
        self.menu.add_command(label=tr("Suivre le flux"), command=self.follow)
        self.menu.add_command(label=tr("Filtrer sur cette conversation"), command=lambda: self._filter_from("conv"))
        self.menu.add_command(label=tr("Filtrer sur la source"), command=lambda: self._filter_from("src"))
        self.menu.add_command(label=tr("Filtrer sur la destination"), command=lambda: self._filter_from("dst"))
        self.menu.add_command(label=tr("Filtrer sur ce processus"), command=lambda: self._filter_from("proc"))
        self.menu.add_command(label=tr("Actions sur le processus…"), command=self._packet_process_menu)
        self.menu.add_separator()
        self.menu.add_command(label=tr("Copier la ligne"), command=self._copy_row)

    def _build_convs(self, f):
        card = Card(f, padding=0)
        card.pack(fill="both", expand=True)
        wrap, self.conv_tree = self._tree(card.body, [
            ("proto", tr("Protocole"), 80, False), ("a", tr("Adresse locale"), 220, False),
            ("b", tr("Adresse distante"), 240, False), ("proc", tr("Processus"), 150, False),
            ("pk", tr("Paquets"), 80, False), ("up", tr("↑ Envoyé"), 100, False), ("down", tr("↓ Reçu"), 100, False),
            ("dur", tr("Durée"), 80, True)])
        wrap.pack(fill="both", expand=True)
        self.conv_tree.bind("<Double-1>", lambda e: self._filter_conv_row())

    def _build_procs(self, f):
        card = Card(f, padding=0)
        card.pack(fill="both", expand=True)
        wrap, self.proc_tree = self._tree(card.body, [
            ("name", tr("Processus"), 220, False), ("pid", "PID", 80, False), ("up", tr("↑ Envoyé"), 120, False),
            ("down", tr("↓ Reçu"), 120, False), ("pk", tr("Paquets"), 100, False),
            ("remotes", tr("Hôtes distants"), 120, True)])
        wrap.pack(fill="both", expand=True)
        self.proc_tree.bind("<Double-1>", lambda e: self._filter_proc_row())
        self.proc_tree.bind("<Button-3>", self._proc_context)
        self.proc_menu = ProcessMenu(self, self.app, extra=[
            (tr("Filtrer les paquets de ce processus"), self._filter_target),
        ])

    def _build_stats(self, f):
        top = Card(f, padding=16)
        top.pack(fill="x")
        for attr, color, title in (("spark_up", T.WARN, tr("↑ Envoi")), ("spark_down", T.OK, tr("↓ Réception"))):
            row = tk.Frame(top.body, bg=T.SURFACE)
            row.pack(fill="x", pady=(0, 8))
            head = tk.Frame(row, bg=T.SURFACE)
            head.pack(fill="x")
            label(head, title, 10, "bold").pack(side="left")
            setattr(self, attr + "_lbl", label(head, "", 10, fg=color))
            getattr(self, attr + "_lbl").pack(side="right")
            sp = Sparkline(row, color=color, height=60, maximum=None)
            sp.pack(fill="x", pady=(4, 0))
            setattr(self, attr, sp)
        card = Card(f, padding=0)
        card.pack(fill="both", expand=True, pady=(12, 0))
        wrap, self.proto_tree = self._tree(card.body, [("proto", tr("Protocole"), 200, False),
                                                       ("pk", tr("Paquets"), 120, False), ("pct", "%", 120, True)])
        wrap.pack(fill="both", expand=True)

    # ======================================================================= interfaces
    def on_show(self, **_):
        if not self.interfaces:
            self._load_interfaces()
        self._schedule()

    def _load_interfaces(self, redetect: bool = False):
        if self.session.running:
            return alert(self, tr("Analyse du trafic"), tr("Arrêtez la capture en cours d'abord."), "warn")
        if redetect:
            reset_npcap()
            self.iface_var.set("")
        self.engine_info.configure(text=tr("Détection de Npcap et des interfaces…"), fg=T.MUTED)

        def work():
            engine, ifaces = available_interfaces()
            return engine, ifaces, npcap_version()

        def done(res):
            if isinstance(res, Exception):
                self.engine_info.configure(text=str(res), fg=T.DANGER)
                return
            self.engine, self.interfaces, version = res
            values = [tr("Toutes les interfaces")] + [i.label() for i in self.interfaces]
            self.iface_box.configure(values=values)
            if not self.iface_var.get():
                self.iface_box.current(0)
            self._engine_text(version)
            if redetect:
                self.app.toast(tr("Npcap détecté · version {v}", v=version) if version else tr("Npcap non détecté"),
                               "ok" if version else "warn")
        run_in_background(self, work, done)

    def _engine_text(self, version: str | None):
        for w in self.npcap_pill.winfo_children():
            w.destroy()
        if version:
            status_pill(self.npcap_pill, tr("Npcap détecté · version {v}", v=version), "ok").pack()
        else:
            status_pill(self.npcap_pill, tr("Npcap non détecté"), "warn").pack()
        if self.engine == "npcap":
            text, fg = tr("Moteur : Npcap — trames Ethernet complètes (ARP, IPv6, boucle locale)."), T.MUTED
        else:
            text = tr("Moteur : sockets bruts Windows — paquets IPv4/IPv6 sans en-tête Ethernet, droits administrateur "
                      "requis. Installez Npcap (gratuit, pilote de Wireshark) pour une capture complète.")
            fg = T.MUTED if is_admin() else T.WARN
        self.engine_info.configure(text=text, fg=fg)
        if version:
            self.npcap_link.pack_forget()
        else:
            self.npcap_link.pack(side="left", padx=(10, 0))

    def _selected_ifaces(self):
        idx = self.iface_box.current()
        if idx <= 0:  # « Toutes » : uniquement les cartes qui ont une adresse (pas les « WAN Miniport »)
            return [i for i in self.interfaces if i.addresses]
        return [self.interfaces[idx - 1]]

    # ======================================================================= capture
    def toggle(self):
        from ..risk import risk_confirm
        if not risk_confirm(self, self.app, "capture", "off" if self.session.running else "on"):
            return
        if self.session.running:
            self.session.stop()
            set_toggle(self.start_btn, False, tr("Démarrer la capture"), tr("Arrêter la capture"))
            self.app.toast(tr("Capture arrêtée"))
            return
        if self.engine != "npcap" and not is_admin():
            return alert(self, tr("Analyse du trafic"),
                         tr("La capture par sockets bruts exige les droits administrateur : relancez l'application en "
                            "administrateur (menu latéral), ou installez Npcap."), "warn")
        ifaces = self._selected_ifaces()
        if not ifaces:
            return alert(self, tr("Analyse du trafic"), tr("Aucune interface réseau active."), "warn")
        try:
            self.session.local = local_addresses()
        except Exception:
            pass
        errors = self.session.start([make_source(self.engine, i) for i in ifaces])
        if not self.session.running:
            return alert(self, tr("Analyse du trafic"), tr("Impossible de démarrer la capture :") + "\n" + "\n".join(errors),
                         "danger")
        if errors:
            self.app.toast(tr("Certaines interfaces n'ont pas pu être capturées"), "warn")
        self._started_at = time.monotonic()
        set_toggle(self.start_btn, True, tr("Démarrer la capture"), tr("Arrêter la capture"))
        self._schedule()

    def clear(self):
        self.session.clear()
        if self.watch:
            self.watch.reset_report()
        self.plist.delete(*self.plist.get_children())
        self.shown.clear()
        self.shown_upto = 0
        self._clear_detail()
        self._refresh_stats(force=True)

    def _schedule(self):
        if self._poll_job is None:
            self._poll_job = self.after(250, self._poll)

    def _poll(self):
        self._poll_job = None
        self._append(self.session.drain(4000))
        self._refresh_stats()
        self._check_firewall_hint()
        self.watch_panel.tick()
        if self.session.running or self.watch or self.app.current == "traffic":
            self._poll_job = self.after(300, self._poll)

    def _append(self, packets):
        rows = [p for p in packets if p.no > self.shown_upto and (self.filter_fn is None or self._match(p))]
        if packets:
            self.shown_upto = max(self.shown_upto, packets[-1].no)
        if not rows:
            return
        t0 = self.session.first_ts or rows[0].ts
        for p in rows:
            iid = str(p.no)
            self.shown[iid] = p
            self.plist.insert("", "end", iid=iid, tags=(_row_tag(p),), values=(
                p.no, f"{p.ts - t0:.6f}", "↑" if p.direction == "up" else "↓" if p.direction == "down" else "",
                p.src, p.dst, p.proto, p.orig_len, p.process, p.info))
        children = self.plist.get_children()
        if len(children) > MAX_ROWS:
            old = children[:len(children) - MAX_ROWS]
            self.plist.delete(*old)
            for iid in old:
                self.shown.pop(iid, None)
        if self.autoscroll.get() and not self.plist.selection():
            self.plist.yview_moveto(1.0)

    def _match(self, p) -> bool:
        try:
            if self.watch is None:
                return self.filter_fn(p.resolve)
            w = self.watch  # champ « watched » : paquets du programme surveillé (+ DNS résolus pour lui)
            return self.filter_fn(lambda name: w.matches(p) if name == "watched" else p.resolve(name))
        except Exception:
            return False

    # ======================================================================= filtre
    def _check_filter(self):
        text = self.filter_var.get().strip()
        try:
            compile_filter(text)
            self.filter_entry.configure(bg="#173325" if text else T.SURFACE_2)
            self.filter_msg.configure(text="")
        except FilterError as exc:
            self.filter_entry.configure(bg="#3d1d22")
            self.filter_msg.configure(text=str(exc), fg=T.DANGER)

    def apply_filter(self):
        text = self.filter_var.get().strip()
        try:
            fn = compile_filter(text) if text else None
        except FilterError as exc:
            return self.filter_msg.configure(text=str(exc), fg=T.DANGER)
        self.filter_text, self.filter_fn = text, fn
        snapshot = self.session.snapshot()
        self.filter_msg.configure(text=tr("Filtrage de {n} paquets…", n=len(snapshot)), fg=T.MUTED)

        def work():
            return [p for p in snapshot if fn is None or self._match(p)][-MAX_ROWS:], (snapshot[-1].no if snapshot else 0)

        def done(res):
            if isinstance(res, Exception):
                return self.filter_msg.configure(text=str(res), fg=T.DANGER)
            rows, upto = res
            self.plist.delete(*self.plist.get_children())
            self.shown.clear()
            self._clear_detail()
            self.shown_upto = 0
            self._append(rows)
            self.shown_upto = max(self.shown_upto, upto)
            self.filter_msg.configure(text=tr("{n} paquet(s) affiché(s)", n=len(rows)) if text else "", fg=T.MUTED)
        run_in_background(self, work, done)

    def _selected_packet(self):
        sel = self.plist.selection()
        return self.shown.get(sel[0]) if sel else None

    def _filter_from(self, what: str):
        p = self._selected_packet()
        if not p:
            return
        fam = "ipv6" if ":" in (p.src or "") else "ip"
        if what == "conv" and p.l4:
            text = f"{p.l4}.stream == {p.stream}"
        elif what == "conv":
            text = f"{fam}.addr == {p.src} && {fam}.addr == {p.dst}"
        elif what == "src":
            text = f"{fam}.addr == {p.src}" if p.src else ""
        elif what == "dst":
            text = f"{fam}.addr == {p.dst}"
        else:
            text = f'process == "{p.process}"' if p.process else ""
        if text:
            self.filter_var.set(text)
            self.apply_filter()

    def _filter_conv_row(self):
        sel = self.conv_tree.selection()
        if sel:
            vals = self.conv_tree.item(sel[0], "values")
            a, b = vals[1].rsplit(":", 1)[0] if vals[0] in ("TCP", "UDP") else vals[1], \
                vals[2].rsplit(":", 1)[0] if vals[0] in ("TCP", "UDP") else vals[2]
            a, b = a.strip("[]"), b.strip("[]")
            fam = "ipv6" if ":" in a else "ip"
            self.filter_var.set(f"{fam}.addr == {a} && {fam}.addr == {b}")
            self.tabs.select("packets")
            self.apply_filter()

    def _filter_proc_row(self):
        sel = self.proc_tree.selection()
        if sel:
            name = self.proc_tree.item(sel[0], "values")[0]
            if name != "—":
                self.filter_var.set(f'process == "{name}"')
                self.tabs.select("packets")
                self.apply_filter()

    # ======================================================================= détail
    def _clear_detail(self):
        self.detail.delete(*self.detail.get_children())
        self.hex.configure(state="normal")
        self.hex.delete("1.0", "end")
        self.hex.configure(state="disabled")

    def _show_selected(self):
        p = self._selected_packet()
        if not p:
            return
        self._clear_detail()
        d = dissect(p.data, p.linktype)
        t0 = self.session.first_ts or p.ts
        frame = self.detail.insert("", "end", text=f"Frame {p.no}: {p.orig_len} bytes on wire, {len(p.data)} bytes captured",
                                   open=False)
        for k, v in (("frame.time", time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(p.ts)) + f".{int(p.ts % 1 * 1e6):06d}"),
                     ("frame.time_relative", f"{p.ts - t0:.6f}"), ("frame.interface", p.iface),
                     ("frame.direction", {"up": tr("↑ Envoyé"), "down": tr("↓ Reçu")}.get(p.direction, "—")),
                     ("process", f"{p.process} (PID {p.pid})" if p.process else "—"),
                     ("frame.stream", f"{p.l4}.stream == {p.stream}" if p.l4 else "—")):
            self.detail.insert(frame, "end", text=k, values=(v,))
        for title, rows in d.layers:
            node = self.detail.insert("", "end", text=title, open=True)
            for name, value in rows:
                self.detail.insert(node, "end", text=name, values=(value,))
        self.hex.configure(state="normal")
        self.hex.insert("1.0", hexdump(p.data))
        self.hex.configure(state="disabled")

    def _context_menu(self, event):
        iid = self.plist.identify_row(event.y)
        if iid:
            self.plist.selection_set(iid)
            p = self.shown.get(iid)
            self.menu.entryconfigure(tr("Actions sur le processus…"), state="normal" if p and p.pid else "disabled")
            self._menu_event = event
            self.menu.tk_popup(event.x_root, event.y_root)

    def _packet_process_menu(self):
        p = self._selected_packet()
        if p and p.pid:
            self.proc_menu.popup(self._menu_event, ProcTarget.of(p.pid, p.process))

    def _proc_context(self, event):
        iid = self.proc_tree.identify_row(event.y)
        if not iid:
            return
        self.proc_tree.selection_set(iid)
        name, pid = self.proc_tree.item(iid, "values")[:2]
        if str(pid).isdigit():
            self.proc_menu.popup(event, ProcTarget.of(int(pid), name))

    def _filter_target(self, t):
        self.filter_var.set(f'process == "{t.name}"')
        self.tabs.select("packets")
        self.apply_filter()

    def _copy_row(self):
        sel = self.plist.selection()
        if sel:
            self.clipboard_clear()
            self.clipboard_append("\t".join(str(v) for v in self.plist.item(sel[0], "values")))

    def follow(self):
        p = self._selected_packet()
        if not p or not p.l4:
            return
        chunks, (cli, srv) = follow_stream(self.session.stream_packets(p.stream, p.l4))
        win = tk.Toplevel(self)
        win.title(tr("Suivre le flux {proto} ({n})", proto=p.l4.upper(), n=p.stream))
        win.configure(bg=T.SURFACE)
        win.geometry("980x640")
        up = sum(len(c) for fc, c in chunks if fc)
        down = sum(len(c) for fc, c in chunks if not fc)
        label(win, f"{cli}  →  {srv}", 11, "bold").pack(anchor="w", padx=16, pady=(14, 2))
        label(win, tr("Rouge : client → serveur ({up})  ·  Bleu : serveur → client ({down})",
                      up=fmt_bytes(up), down=fmt_bytes(down)), 9, fg=T.MUTED).pack(anchor="w", padx=16)
        if p.fields.get("tls") or p.dport in (443, 853) or p.sport in (443, 853):
            label(win, tr("Flux chiffré (TLS) : le contenu est illisible, c'est normal et souhaitable."), 9,
                  fg=T.WARN).pack(anchor="w", padx=16)
        box = tk.Frame(win, bg=T.SURFACE)
        box.pack(fill="both", expand=True, padx=16, pady=10)
        txt = tk.Text(box, bg=T.SURFACE_2, fg=T.TEXT, font=MONO, relief="flat", wrap="char", padx=10, pady=8)
        sb = ttk.Scrollbar(box, orient="vertical", command=txt.yview)
        txt.configure(yscrollcommand=sb.set)
        txt.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        txt.tag_configure("c", foreground="#ff8f8f")
        txt.tag_configure("s", foreground="#8fb8ff")
        shown = 0
        for from_client, data in chunks:
            part = data[: max(0, 2_000_000 - shown)]
            shown += len(part)
            txt.insert("end", _ascii(part) + ("\n" if not part.endswith(b"\n") else ""), "c" if from_client else "s")
            if shown >= 2_000_000:
                txt.insert("end", "\n[…]\n")
                break
        if not chunks:
            txt.insert("end", tr("Aucune donnée applicative dans ce flux (uniquement des paquets de contrôle)."))
        txt.configure(state="disabled")
        btns = tk.Frame(win, bg=T.SURFACE)
        btns.pack(fill="x", padx=16, pady=(0, 14))
        ttk.Button(btns, text=tr("Fermer"), style="Ghost.TButton", command=win.destroy).pack(side="right")
        ttk.Button(btns, text=tr("Filtrer ce flux"), style="Accent.TButton",
                   command=lambda: (self.filter_var.set(f"{p.l4}.stream == {p.stream}"), self.apply_filter(),
                                    win.destroy())).pack(side="right", padx=8)

    # ======================================================================= statistiques
    def _refresh_stats(self, force: bool = False):
        s = self.session
        up, down = s.rate()
        state = tr("Capture en cours") if s.running else tr("Capture arrêtée")
        self.status.configure(text=tr("{state}  ·  {n} paquet(s), {shown} affiché(s)  ·  ↑ {up} ({rup}/s)  ·  ↓ {down} ({rdown}/s)",
                                      state=state, n=s.count, shown=len(self.shown), up=fmt_bytes(s.bytes_up),
                                      rup=fmt_bytes(up), down=fmt_bytes(s.bytes_down), rdown=fmt_bytes(down))
                              + (tr("  ·  {n} perdu(s)", n=s.dropped) if s.dropped else ""))
        now = time.monotonic()
        if not force and now - getattr(self, "_stats_at", 0) < 1.0:
            return
        self._stats_at = now
        if s.running or force:
            self.spark_up.push(up)
            self.spark_down.push(down)
            self.spark_up_lbl.configure(text=f"{fmt_bytes(up)}/s  ·  {fmt_bytes(s.bytes_up)}")
            self.spark_down_lbl.configure(text=f"{fmt_bytes(down)}/s  ·  {fmt_bytes(s.bytes_down)}")
        tab = self.tabs.current
        with s.lock:
            convs = sorted(s.conversations.values(), key=lambda c: c.bytes_up + c.bytes_down, reverse=True)[:600]
            procs = sorted(s.processes.values(), key=lambda p: p.bytes_up + p.bytes_down, reverse=True)
            protos = s.protocols.most_common()
        if tab == "convs":
            self.conv_tree.delete(*self.conv_tree.get_children())
            for c in convs:
                self.conv_tree.insert("", "end", values=(c.proto, c.a, c.b, c.process or "—", c.packets,
                                                         fmt_bytes(c.bytes_up), fmt_bytes(c.bytes_down),
                                                         f"{c.last - c.first:.1f} s"))
        elif tab == "procs":
            self.proc_tree.delete(*self.proc_tree.get_children())
            for p in procs:
                self.proc_tree.insert("", "end", values=(p.name, p.pid or "—", fmt_bytes(p.bytes_up),
                                                         fmt_bytes(p.bytes_down), p.packets, len(p.remotes)))
        elif tab == "stats":
            total = sum(n for _, n in protos) or 1
            self.proto_tree.delete(*self.proto_tree.get_children())
            for name, n in protos:
                self.proto_tree.insert("", "end", values=(name, n, f"{n * 100 / total:.1f} %"))

    def _check_firewall_hint(self):
        """Sockets bruts : si seuls les paquets SORTANTS arrivent, le pare-feu filtre la réception."""
        s = self.session
        if (self._fw_hint_shown or self.engine == "npcap" or not s.running or time.monotonic() - self._started_at < 6
                or s.pkts_up < 20 or s.pkts_down):
            return
        self._fw_hint_shown = True
        for w in self.hint.winfo_children():
            w.destroy()
        self.hint.pack(fill="x", pady=(8, 0))
        label(self.hint, tr("Seuls les paquets envoyés sont visibles : le Pare-feu Windows filtre la réception pour ce "
                            "programme. Une règle entrante l'autorise (configuration du pare-feu sauvegardée avant)."),
              9, fg=T.WARN, wraplength=760, justify="left", anchor="w").pack(side="left", fill="x", expand=True)
        ttk.Button(self.hint, text=tr("Autoriser la réception"), style="Ghost.TButton",
                   command=self._allow_inbound).pack(side="right")

    def _allow_inbound(self):
        def done(res):
            if is_cancel(res):
                return self.app.toast(tr("Élévation annulée"), "warn")
            if isinstance(res, Exception):
                return alert(self, tr("Pare-feu"), str(res), "danger")
            self.hint.pack_forget()
            self.app.toast(tr("Règle ajoutée : redémarrez la capture"))
        admin_call(self, "allow-inbound", {"program": sys.executable},
                   lambda: Firewall().allow_inbound_program(sys.executable), done)

    # ======================================================================= fichiers
    def save(self):
        packets = self.session.snapshot()
        if not packets:
            return alert(self, tr("Enregistrer"), tr("Aucun paquet à enregistrer."), "warn")
        path = filedialog.asksaveasfilename(parent=self, defaultextension=".pcapng",
                                            initialfile=time.strftime("capture-%Y%m%d-%H%M%S.pcapng"),
                                            filetypes=[(tr("Capture Wireshark"), "*.pcapng")])
        if not path:
            return
        frames = [Frame(p.ts, p.data, p.linktype, p.orig_len, p.iface) for p in packets]
        run_in_background(self, lambda: write_pcapng(path, frames),
                          lambda r: alert(self, tr("Enregistrer"), str(r), "danger") if isinstance(r, Exception)
                          else self.app.toast(tr("{n} paquets enregistrés (ouvrable dans Wireshark)", n=r)))

    def open_file(self):
        if self.session.running:
            return alert(self, tr("Ouvrir"), tr("Arrêtez la capture en cours d'abord."), "warn")
        path = filedialog.askopenfilename(parent=self, filetypes=[(tr("Captures"), "*.pcapng *.pcap *.cap"),
                                                                   (tr("Tous les fichiers"), "*.*")])
        if not path:
            return
        self.clear()

        def work():
            try:
                self.session.local = local_addresses()
            except Exception:
                pass
            return self.session.load(read_capture(Path(path)))

        def done(res):
            if isinstance(res, Exception):
                return alert(self, tr("Ouvrir"), str(res), "danger")
            self.app.toast(tr("{n} paquets chargés", n=res))
            self.apply_filter()
            self._refresh_stats(force=True)
        run_in_background(self, work, done)
