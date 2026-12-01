"""Proxy SOCKS5 local avec chaînage (multi-hop) — préfigure core-engine/network-gateway.

Les applications se connectent à 127.0.0.1:<port>. Chaque connexion est relayée à travers la
chaîne de proxys amont (ex. Proxy A → Proxy B → Tor). Les noms de domaine sont transmis tels quels
au dernier saut (ATYP 0x03) : aucune résolution DNS locale, donc pas de fuite DNS.
Écoute uniquement sur la boucle locale.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import struct
import threading
from dataclasses import dataclass
from ..i18n import tr


class SocksError(Exception):
    pass


@dataclass(frozen=True)
class Upstream:
    host: str
    port: int
    username: str = ""
    password: str = ""

    def __str__(self) -> str:
        return f"{self.host}:{self.port}"


def encode_address(host: str, port: int) -> bytes:
    try:
        ip = ipaddress.ip_address(host)
        atyp, addr = (b"\x01", ip.packed) if ip.version == 4 else (b"\x04", ip.packed)
    except ValueError:
        raw = host.encode("idna")
        if len(raw) > 255:
            raise SocksError(tr("Nom d'hôte trop long."))
        atyp, addr = b"\x03", bytes([len(raw)]) + raw
    return atyp + addr + struct.pack("!H", port)


async def _read_address(reader: asyncio.StreamReader) -> tuple[str, int]:
    atyp = (await reader.readexactly(1))[0]
    if atyp == 1:
        host = socket.inet_ntop(socket.AF_INET, await reader.readexactly(4))
    elif atyp == 4:
        host = socket.inet_ntop(socket.AF_INET6, await reader.readexactly(16))
    elif atyp == 3:
        n = (await reader.readexactly(1))[0]
        host = (await reader.readexactly(n)).decode("idna")
    else:
        raise SocksError("Type d'adresse inconnu.")
    port = struct.unpack("!H", await reader.readexactly(2))[0]
    return host, port


async def socks5_handshake(reader, writer, host: str, port: int, up: Upstream | None = None) -> None:
    """Négociation client SOCKS5 sur un flux déjà ouvert vers un proxy."""
    methods = b"\x00\x02" if up and up.username else b"\x00"
    writer.write(b"\x05" + bytes([len(methods)]) + methods)
    await writer.drain()
    ver, method = await reader.readexactly(2)
    if ver != 5 or method == 0xFF:
        raise SocksError(tr("Le proxy refuse les méthodes d'authentification proposées."))
    if method == 2:
        u, p = up.username.encode(), up.password.encode()
        writer.write(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
        await writer.drain()
        if (await reader.readexactly(2))[1] != 0:
            raise SocksError(tr("Authentification refusée par le proxy."))
    writer.write(b"\x05\x01\x00" + encode_address(host, port))
    await writer.drain()
    ver, rep, _ = await reader.readexactly(3)
    if rep != 0:
        raise SocksError(tr('Le proxy a refusé la connexion (code {rep}).', rep=rep))
    await _read_address(reader)


async def open_chain(chain: list[Upstream], host: str, port: int, timeout: float = 20):
    """Ouvre une connexion vers host:port à travers la chaîne (directe si chaîne vide)."""
    if not chain:
        return await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
    reader, writer = await asyncio.wait_for(asyncio.open_connection(chain[0].host, chain[0].port), timeout)
    try:
        hops = chain[1:] + [None]
        for current, nxt in zip(chain, hops):
            target = (nxt.host, nxt.port) if nxt else (host, port)
            await asyncio.wait_for(socks5_handshake(reader, writer, *target, up=current), timeout)
    except BaseException:
        writer.close()
        raise
    return reader, writer


async def _pipe(reader, writer, counter: list[int]):
    try:
        while data := await reader.read(65536):
            counter[0] += len(data)
            writer.write(data)
            await writer.drain()
    except (ConnectionError, asyncio.IncompleteReadError, OSError):
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


class LocalSocksProxy:
    """Serveur SOCKS5 (sans authentification, CONNECT uniquement) exécuté dans un thread dédié."""

    def __init__(self, port: int = 1080, chain: list[Upstream] | None = None, host: str = "127.0.0.1"):
        self.host, self.port = host, port
        self.chain = list(chain or [])
        self.loop: asyncio.AbstractEventLoop | None = None
        self.server = None
        self.thread: threading.Thread | None = None
        self.stats = {"connections": 0, "active": 0, "bytes_up": [0], "bytes_down": [0], "errors": 0}
        self.last_error = ""

    @property
    def running(self) -> bool:
        return self.server is not None

    async def _handle(self, reader, writer):
        self.stats["connections"] += 1
        self.stats["active"] += 1
        try:
            ver, n = await reader.readexactly(2)
            await reader.readexactly(n)
            if ver != 5:
                raise SocksError(tr("Version SOCKS non supportée."))
            writer.write(b"\x05\x00")
            await writer.drain()
            ver, cmd, _ = await reader.readexactly(3)
            host, port = await _read_address(reader)
            if cmd != 1:
                writer.write(b"\x05\x07\x00\x01" + b"\x00" * 6)  # commande non supportée
                await writer.drain()
                return
            try:
                up_r, up_w = await open_chain(self.chain, host, port)
            except (OSError, SocksError, asyncio.TimeoutError) as exc:
                self.stats["errors"] += 1
                self.last_error = f"{host}:{port} — {exc}"
                writer.write(b"\x05\x05\x00\x01" + b"\x00" * 6)  # connexion refusée
                await writer.drain()
                return
            writer.write(b"\x05\x00\x00\x01" + b"\x00" * 6)
            await writer.drain()
            await asyncio.gather(_pipe(reader, up_w, self.stats["bytes_up"]),
                                 _pipe(up_r, writer, self.stats["bytes_down"]))
        except (asyncio.IncompleteReadError, ConnectionError, SocksError, OSError):
            pass
        finally:
            self.stats["active"] -= 1
            try:
                writer.close()
            except Exception:
                pass

    def start(self) -> None:
        if self.running:
            return
        ready = threading.Event()
        error: list[BaseException] = []

        def run():
            self.loop = asyncio.new_event_loop()
            try:
                self.server = self.loop.run_until_complete(asyncio.start_server(self._handle, self.host, self.port))
                self.port = self.server.sockets[0].getsockname()[1]
            except BaseException as exc:
                error.append(exc)
                ready.set()
                return
            ready.set()
            self.loop.run_forever()
            self.loop.close()

        self.thread = threading.Thread(target=run, daemon=True, name="socks5-proxy")
        self.thread.start()
        ready.wait(5)
        if error:
            self.server = None
            raise error[0]

    def stop(self) -> None:
        if not self.running or not self.loop:
            return
        server, loop = self.server, self.loop
        self.server = None

        async def shutdown():
            server.close()
            await server.wait_closed()
        asyncio.run_coroutine_threadsafe(shutdown(), loop).result(5)
        loop.call_soon_threadsafe(loop.stop)
        if self.thread:
            self.thread.join(5)
