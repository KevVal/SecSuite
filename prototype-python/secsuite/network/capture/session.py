"""Session de capture : réception des trames, dissection, statistiques et attribution aux processus.

Threads : chaque source pousse ses trames dans une file ; un thread de traitement les dissèque,
met à jour les statistiques et les ajoute au tampon. L'interface récupère les nouveaux paquets
par drain() depuis son propre thread (Tk n'est jamais appelé ici).

Sens : « up » (envoi) si la source est une adresse locale, « down » (réception) si c'est la
destination. Processus : table des connexions TCP/UDP de Windows (psutil), relue toutes les 1,5 s,
puis mémorisée par flux pour les connexions éphémères.
"""

from __future__ import annotations

import queue
import threading
import time
from collections import Counter, deque
from dataclasses import dataclass, field
from typing import Callable, Iterable

from .dissect import Dissection, dissect
from .pcapfile import Frame
from .sources import Source

MAX_PACKETS = 200_000
MAX_BYTES = 256 * 1024 * 1024


@dataclass(slots=True)
class Packet:
    no: int
    ts: float
    data: bytes
    linktype: int
    orig_len: int
    iface: str
    src: str
    dst: str
    proto: str
    info: str
    fields: dict
    direction: str = ""         # up | down | ""
    sport: int | None = None
    dport: int | None = None
    l4: str = ""
    stream: int | None = None
    process: str = ""
    pid: int | None = None

    def resolve(self, name: str):
        """Valeur d'un champ pour les filtres d'affichage."""
        if name == "process":
            return self.process or None
        if name == "process.pid":
            return self.pid
        if name in ("dir", "direction"):
            return self.direction or None
        if name == "frame":
            return self.data
        if name == "iface":
            return self.iface
        if name in ("tcp.stream", "udp.stream"):
            return self.stream if self.l4 == name[:3] else None
        return self.fields.get(name)


@dataclass
class Conversation:
    proto: str
    a: str          # côté local quand on le connaît
    b: str
    packets: int = 0
    bytes_up: int = 0
    bytes_down: int = 0
    first: float = 0.0
    last: float = 0.0
    process: str = ""


@dataclass
class ProcStats:
    name: str
    pid: int | None = None
    packets: int = 0
    bytes_up: int = 0
    bytes_down: int = 0
    remotes: set = field(default_factory=set)


class PortMap:
    """(l4, port local) → (pid, nom) à partir de la table des connexions de Windows."""

    def __init__(self, provider: Callable[[], Iterable] | None = None, refresh: float = 1.5):
        self.provider = provider
        self.refresh = refresh
        self.table: dict[tuple[str, int], tuple[int, str]] = {}
        self._names: dict[int, str] = {}
        self._last = 0.0
        self._last_kind: dict[str, float] = {}

    def _name(self, pid: int) -> str:
        if pid not in self._names:
            try:
                import psutil
                self._names[pid] = psutil.Process(pid).name()
            except Exception:
                self._names[pid] = "System" if pid == 4 else f"PID {pid}"
        return self._names[pid]

    # Relecture immédiate quand une NOUVELLE connexion est inconnue : la table TCP se lit en ~1 ms, la table
    # UDP (des milliers d'entrées) en ~15 ms ; sans cela, une connexion de quelques centaines de ms passe
    # entre deux relectures périodiques et n'est jamais attribuée à son programme.
    MIN_GAP = {"tcp": 0.02, "udp": 0.25}

    def _fetch(self, kind: str) -> list:
        if self.provider is None:
            import psutil
            return psutil.net_connections(kind=kind)
        try:
            return list(self.provider(kind))
        except TypeError:  # fournisseur sans argument (tests)
            return list(self.provider())

    def _rebuild(self, kind: str) -> None:
        try:
            conns = self._fetch(kind)
        except Exception:
            return
        kinds = ("tcp", "udp") if kind == "inet" else (kind,)
        table = {k: v for k, v in self.table.items() if k[0] not in kinds}
        for c in conns:
            pid = getattr(c, "pid", None)
            laddr = getattr(c, "laddr", None)
            if not pid or not laddr:
                continue
            l4 = "tcp" if getattr(c, "type", 1) == 1 else "udp"  # SOCK_STREAM = 1
            if l4 in kinds:
                table[(l4, laddr.port if hasattr(laddr, "port") else laddr[1])] = (pid, self._name(pid))
        self.table = table
        now = time.monotonic()
        for k in kinds:
            self._last_kind[k] = now

    def update(self, force: bool = False) -> None:
        now = time.monotonic()
        if not force and now - self._last < self.refresh:
            return
        self._last = now
        self._rebuild("inet")

    def lookup(self, l4: str, port: int | None) -> tuple[int, str] | None:
        return self.table.get((l4, port)) if port is not None else None

    def lookup_fresh(self, l4: str, port: int | None) -> tuple[int, str] | None:
        """Comme lookup(), mais relit tout de suite la table de ce protocole si le port est inconnu."""
        found = self.lookup(l4, port)
        if found or port is None or l4 not in self.MIN_GAP:
            return found
        if time.monotonic() - self._last_kind.get(l4, 0.0) >= self.MIN_GAP[l4]:
            self._rebuild(l4)
            found = self.lookup(l4, port)
        return found


class CaptureSession:
    def __init__(self, local_addrs: set[str] | None = None, portmap: PortMap | None = None,
                 max_packets: int = MAX_PACKETS, max_bytes: int = MAX_BYTES):
        self.local = set(local_addrs or ())
        self.portmap = portmap or PortMap()
        self.max_packets, self.max_bytes = max_packets, max_bytes
        self.packets: deque[Packet] = deque()
        self.lock = threading.Lock()
        self._in: "queue.Queue[Frame | None]" = queue.Queue(maxsize=200_000)
        self._out: "queue.Queue[Packet]" = queue.Queue()
        self.sources: list[Source] = []
        self._worker: threading.Thread | None = None
        self.running = False
        self.dropped = 0
        self.errors: list[str] = []
        self._reset_stats()

    def _reset_stats(self) -> None:
        self.count = 0
        self.stored_bytes = 0
        self.bytes_up = self.bytes_down = self.pkts_up = self.pkts_down = 0
        self.protocols: Counter = Counter()
        self.conversations: dict[tuple, Conversation] = {}
        self.processes: dict[str, ProcStats] = {}
        self.streams: dict[tuple, int] = {}
        self._stream_proc: dict[int, tuple[int, str]] = {}
        self.history: deque = deque(maxlen=120)  # (seconde, octets ↑, octets ↓)
        self.first_ts: float | None = None

    # ----------------------------------------------------------------- cycle de vie
    def start(self, sources: list[Source]) -> list[str]:
        """Démarre les sources ; renvoie les erreurs des sources qui n'ont pas pu démarrer."""
        self.errors = []
        self.sources = []
        for s in sources:
            try:
                s.start(self.feed)
                self.sources.append(s)
            except OSError as exc:
                self.errors.append(f"{s.iface.name}: {exc}")
        if self.sources:
            self.running = True
            self.portmap.update(force=True)
            self._worker = threading.Thread(target=self._run, daemon=True)
            self._worker.start()
        return self.errors

    def stop(self) -> None:
        for s in self.sources:
            s.stop()
        self.sources = []
        if self.running:
            self.running = False
            self._in.put(None)
            if self._worker:
                self._worker.join(timeout=3)

    def clear(self) -> None:
        with self.lock:
            self.packets.clear()
            self._reset_stats()
        while not self._out.empty():
            try:
                self._out.get_nowait()
            except queue.Empty:
                break

    def feed(self, frame: Frame) -> None:
        try:
            self._in.put_nowait(frame)
        except queue.Full:
            self.dropped += 1

    def _run(self) -> None:
        while True:
            frame = self._in.get()
            if frame is None:
                return
            self.portmap.update()
            self.add(frame)

    # ----------------------------------------------------------------- traitement
    def add(self, frame: Frame, notify: bool = True) -> Packet:
        d = dissect(frame.data, frame.linktype)
        with self.lock:
            self.count += 1
            pkt = Packet(self.count, frame.ts, frame.data, frame.linktype, frame.orig_len or len(frame.data),
                         frame.iface, d.src, d.dst, d.proto, d.info, d.fields, sport=d.sport, dport=d.dport, l4=d.l4)
            self._account(pkt, d)
            self.packets.append(pkt)
            self.stored_bytes += len(pkt.data)
            while self.packets and (len(self.packets) > self.max_packets or self.stored_bytes > self.max_bytes):
                self.stored_bytes -= len(self.packets.popleft().data)
        if notify:
            self._out.put(pkt)
        return pkt

    def load(self, frames: Iterable[Frame]) -> int:
        n = 0
        for fr in frames:
            self.add(fr, notify=False)
            n += 1
        return n

    def _account(self, pkt: Packet, d: Dissection) -> None:
        if self.first_ts is None:
            self.first_ts = pkt.ts
        size = pkt.orig_len
        src_local, dst_local = pkt.src in self.local, pkt.dst in self.local
        pkt.direction = "up" if src_local and not dst_local else "down" if dst_local and not src_local else \
            ("up" if src_local else "")
        if pkt.direction == "up":
            self.bytes_up += size
            self.pkts_up += 1
        elif pkt.direction == "down":
            self.bytes_down += size
            self.pkts_down += 1
        sec = int(pkt.ts)
        if not self.history or self.history[-1][0] != sec:
            self.history.append([sec, 0, 0])
        self.history[-1][1 if pkt.direction == "up" else 2] += size if pkt.direction else 0
        self.protocols[pkt.proto] += 1
        # Flux (index stable par quintuplet, comme tcp.stream de Wireshark)
        if pkt.l4:
            ends = tuple(sorted([(pkt.src, pkt.sport), (pkt.dst, pkt.dport)]))
            key = (pkt.l4, ends)
            if key not in self.streams:
                self.streams[key] = len(self.streams)
            pkt.stream = self.streams[key]
            pkt.fields[f"{pkt.l4}.stream"] = pkt.stream
            # Processus : port local du paquet
            local_port = pkt.sport if pkt.direction == "up" else pkt.dport if pkt.direction == "down" else None
            known = pkt.stream in self._stream_proc
            found = (self.portmap.lookup if known else self.portmap.lookup_fresh)(pkt.l4, local_port)
            if found:
                if not known:
                    self._backfill(pkt.stream, found)
                self._stream_proc[pkt.stream] = found
            else:
                found = self._stream_proc.get(pkt.stream)
            if found:
                pkt.pid, pkt.process = found
        # Conversations (paire d'adresses, côté local en premier)
        if pkt.src or pkt.dst:
            a, b = (pkt.src, pkt.dst) if pkt.direction != "down" else (pkt.dst, pkt.src)
            l4 = pkt.l4.upper() or pkt.proto
            ckey = (l4, a, pkt.sport if pkt.direction != "down" else pkt.dport,
                    b, pkt.dport if pkt.direction != "down" else pkt.sport)
            conv = self.conversations.get(ckey)
            if not conv:
                pa = f"{a}:{ckey[2]}" if ckey[2] is not None else a
                pb = f"{b}:{ckey[4]}" if ckey[4] is not None else b
                conv = self.conversations[ckey] = Conversation(l4, pa, pb, first=pkt.ts)
            conv.packets += 1
            conv.last = pkt.ts
            if pkt.direction == "down":
                conv.bytes_down += size
            else:
                conv.bytes_up += size
            if pkt.process:
                conv.process = pkt.process
        if pkt.direction:
            name = pkt.process or "—"
            ps = self.processes.get(name)
            if not ps:
                ps = self.processes[name] = ProcStats(name, pkt.pid)
            ps.packets += 1
            if pkt.direction == "up":
                ps.bytes_up += size
                ps.remotes.add(pkt.dst)
            else:
                ps.bytes_down += size
                ps.remotes.add(pkt.src)

    def _backfill(self, stream: int, owner: tuple[int, str], depth: int = 3000) -> None:
        """Les premiers paquets d'une connexion (SYN…) arrivent souvent avant que Windows ne la liste :
        une fois le processus connu, on le reporte sur les paquets précédents du même flux."""
        for i, p in enumerate(reversed(self.packets)):
            if i >= depth:
                break
            if p.stream == stream and p.pid is None:
                p.pid, p.process = owner

    # ----------------------------------------------------------------- accès UI
    def drain(self, limit: int = 2000) -> list[Packet]:
        out = []
        try:
            while len(out) < limit:
                out.append(self._out.get_nowait())
        except queue.Empty:
            pass
        return out

    def snapshot(self) -> list[Packet]:
        with self.lock:
            return list(self.packets)

    def rate(self, seconds: int = 3) -> tuple[float, float]:
        """Débit moyen (octets/s) ↑, ↓ sur les dernières secondes écoulées."""
        now = int(time.time())
        rows = [h for h in list(self.history) if now - seconds <= h[0] < now]
        return sum(r[1] for r in rows) / seconds, sum(r[2] for r in rows) / seconds

    def stream_packets(self, stream: int, l4: str) -> list[Packet]:
        with self.lock:
            return [p for p in self.packets if p.stream == stream and p.l4 == l4]

    @property
    def source_errors(self) -> list[str]:
        return [f"{s.iface.name}: {s.error}" for s in self.sources if s.error]


def follow_stream(packets: list[Packet]) -> tuple[list[tuple[bool, bytes]], tuple[str, str]]:
    """Charges utiles d'un flux dans l'ordre : [(vient_du_client, octets)], (client, serveur).
    Le client est l'émetteur du premier paquet (en général le SYN)."""
    if not packets:
        return [], ("", "")
    first = packets[0]
    client = (first.src, first.sport)
    server = (first.dst, first.dport)
    out = []
    seen = set()
    for p in packets:
        payload = dissect(p.data, p.linktype).payload
        if not payload:
            continue
        key = (p.src, p.sport, p.fields.get("tcp.seq_raw"), len(payload)) if p.l4 == "tcp" else None
        if key and key in seen:  # retransmission
            continue
        if key:
            seen.add(key)
        from_client = (p.src, p.sport) == client
        if out and out[-1][0] == from_client:
            out[-1] = (from_client, out[-1][1] + payload)
        else:
            out.append((from_client, payload))
    return out, (f"{client[0]}:{client[1]}", f"{server[0]}:{server[1]}")
