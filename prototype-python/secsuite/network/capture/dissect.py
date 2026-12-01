"""Dissecteurs de protocoles (style Wireshark) — fonctions pures, sans dépendance, testées.

dissect(données, linktype) → Dissection :
  - fields : {nom de champ Wireshark: valeur} (ip.src, tcp.dstport, dns.qry.name, tls.handshake.extensions_server_name…)
             utilisé par les filtres d'affichage ;
  - layers : [(titre de couche, [(champ, valeur affichée)])] pour le panneau de détail ;
  - proto / info / src / dst : colonnes de la liste des paquets.
Les noms de couches, de champs et la colonne Info sont du vocabulaire protocolaire (comme les
commandes netsh) : volontairement non traduits, identiques à Wireshark.
"""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass, field

LINKTYPE_NULL = 0
LINKTYPE_LOOP = 108
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101          # paquet IP brut (v4 ou v6), comme le donnent les sockets bruts Windows
LINKTYPE_IPV4 = 228
LINKTYPE_IPV6 = 229
# Valeurs « DLT » renvoyées en mémoire par pcap_datalink() pour de l'IP brut (interfaces de tunnel WireGuard /
# Wintun) : 12 (14 sous OpenBSD). Dans les FICHIERS pcap, le même format s'écrit LINKTYPE_RAW = 101.
DLT_RAW, DLT_RAW_OPENBSD = 12, 14


def file_linktype(linktype: int) -> int:
    """Type de lien à écrire dans un fichier pcap/pcapng (DLT_RAW → LINKTYPE_RAW)."""
    return LINKTYPE_RAW if linktype in (DLT_RAW, DLT_RAW_OPENBSD) else linktype

ETHERTYPES = {0x0800: "IPv4", 0x0806: "ARP", 0x86DD: "IPv6", 0x8100: "802.1Q", 0x88CC: "LLDP", 0x888E: "EAPOL"}
IP_PROTOS = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 41: "IPv6", 47: "GRE", 50: "ESP", 51: "AH", 58: "ICMPv6",
             132: "SCTP"}
ICMP_TYPES = {0: "Echo (ping) reply", 3: "Destination unreachable", 5: "Redirect", 8: "Echo (ping) request",
              11: "Time-to-live exceeded", 13: "Timestamp request", 14: "Timestamp reply"}
ICMP6_TYPES = {1: "Destination Unreachable", 2: "Packet Too Big", 3: "Time Exceeded", 128: "Echo (ping) request",
               129: "Echo (ping) reply", 133: "Router Solicitation", 134: "Router Advertisement",
               135: "Neighbor Solicitation", 136: "Neighbor Advertisement", 143: "Multicast Listener Report Message v2"}
DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV",
             41: "OPT", 64: "SVCB", 65: "HTTPS", 255: "ANY"}
DNS_RCODES = {0: "No error", 1: "Format error", 2: "Server failure", 3: "No such name", 5: "Refused"}
TLS_CONTENT = {20: "Change Cipher Spec", 21: "Alert", 22: "Handshake", 23: "Application Data", 24: "Heartbeat"}
TLS_HANDSHAKE = {1: "Client Hello", 2: "Server Hello", 4: "New Session Ticket", 8: "Encrypted Extensions",
                 11: "Certificate", 12: "Server Key Exchange", 13: "Certificate Request", 14: "Server Hello Done",
                 15: "Certificate Verify", 16: "Client Key Exchange", 20: "Finished"}
TLS_VERSIONS = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
DHCP_TYPES = {1: "Discover", 2: "Offer", 3: "Request", 4: "Decline", 5: "ACK", 6: "NAK", 7: "Release", 8: "Inform"}
HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ")
# Applications reconnues au port (quand le contenu ne suffit pas)
WELL_KNOWN = {20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 110: "POP", 123: "NTP", 137: "NBNS",
              138: "NetBIOS", 139: "NetBIOS", 143: "IMAP", 161: "SNMP", 389: "LDAP", 445: "SMB", 465: "SMTPS",
              587: "SMTP", 993: "IMAPS", 995: "POP3S", 1900: "SSDP", 3389: "RDP", 3702: "WS-Discovery",
              5353: "MDNS", 5355: "LLMNR", 1194: "OpenVPN", 51820: "WireGuard", 9001: "Tor", 9050: "SOCKS",
              1080: "SOCKS", 3478: "STUN", 5222: "XMPP", 8080: "HTTP", 6881: "BitTorrent"}


@dataclass
class Dissection:
    fields: dict = field(default_factory=dict)
    layers: list = field(default_factory=list)
    proto: str = "?"
    info: str = ""
    src: str = ""
    dst: str = ""
    sport: int | None = None
    dport: int | None = None
    l4: str = ""            # tcp | udp | "" (sert aux flux et à l'attribution aux processus)
    payload: bytes = b""    # charge utile TCP/UDP (suivi de flux)

    def layer(self, title: str) -> list:
        rows: list = []
        self.layers.append((title, rows))
        return rows

    def set(self, rows: list, name: str, value, shown: str | None = None) -> None:
        self.fields[name] = value
        rows.append((name, shown if shown is not None else str(value)))


def mac(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)


def ip4(b: bytes) -> str:
    return ".".join(str(x) for x in b)


def ip6(b: bytes) -> str:
    return str(ipaddress.IPv6Address(b))


# ------------------------------------------------------------------------------- liaison
def dissect(data: bytes, linktype: int = LINKTYPE_RAW) -> Dissection:
    d = Dissection()
    d.fields["frame.len"] = len(data)
    d.fields["frame"] = True
    try:
        if linktype == LINKTYPE_ETHERNET:
            _ethernet(d, data)
        elif linktype in (LINKTYPE_RAW, LINKTYPE_IPV4, LINKTYPE_IPV6, DLT_RAW, DLT_RAW_OPENBSD):
            _ip_any(d, data)
        elif linktype in (LINKTYPE_NULL, LINKTYPE_LOOP):  # boucle locale Npcap : famille sur 4 octets
            d.layer("Null/Loopback").append(("null.family", str(struct.unpack("<I", data[:4])[0])))
            _ip_any(d, data[4:])
        else:
            d.proto, d.info = "?", f"linktype {linktype}"
    except (IndexError, struct.error, ValueError) as exc:  # paquet tronqué / mal formé : on garde ce qui est lu
        d.fields["_ws.malformed"] = True
        d.layer("[Malformed Packet]").append(("_ws.malformed", str(exc) or "truncated"))
        if not d.info:
            d.info = "[Malformed Packet]"
    return d


def _ip_any(d: Dissection, data: bytes) -> None:
    if not data:
        raise ValueError("empty")
    v = data[0] >> 4
    if v == 4:
        _ipv4(d, data)
    elif v == 6:
        _ipv6(d, data)
    else:
        d.proto, d.info = "?", f"IP version {v}"


def _ethernet(d: Dissection, data: bytes) -> None:
    rows = d.layer(f"Ethernet II, Src: {mac(data[6:12])}, Dst: {mac(data[0:6])}")
    d.set(rows, "eth.dst", mac(data[0:6]))
    d.set(rows, "eth.src", mac(data[6:12]))
    d.fields["eth"] = True
    d.fields["eth.addr"] = [mac(data[0:6]), mac(data[6:12])]
    etype, off = struct.unpack(">H", data[12:14])[0], 14
    while etype == 0x8100:  # VLAN 802.1Q
        tci, etype = struct.unpack(">HH", data[off:off + 4])
        d.set(d.layer(f"802.1Q Virtual LAN, ID: {tci & 0xFFF}"), "vlan.id", tci & 0xFFF)
        off += 4
    d.set(rows, "eth.type", etype, f"0x{etype:04x} ({ETHERTYPES.get(etype, '?')})")
    d.src, d.dst = mac(data[6:12]), mac(data[0:6])
    body = data[off:]
    if etype == 0x0800:
        _ipv4(d, body)
    elif etype == 0x86DD:
        _ipv6(d, body)
    elif etype == 0x0806:
        _arp(d, body)
    else:
        d.proto = ETHERTYPES.get(etype, f"0x{etype:04x}")
        d.info = f"Ethernet type 0x{etype:04x}"


def _arp(d: Dissection, data: bytes) -> None:
    op = struct.unpack(">H", data[6:8])[0]
    smac, sip, tmac, tip = mac(data[8:14]), ip4(data[14:18]), mac(data[18:24]), ip4(data[24:28])
    rows = d.layer(f"Address Resolution Protocol ({'request' if op == 1 else 'reply'})")
    d.fields["arp"] = True
    d.set(rows, "arp.opcode", op, f"{op} ({'request' if op == 1 else 'reply'})")
    d.set(rows, "arp.src.hw_mac", smac)
    d.set(rows, "arp.src.proto_ipv4", sip)
    d.set(rows, "arp.dst.hw_mac", tmac)
    d.set(rows, "arp.dst.proto_ipv4", tip)
    d.proto = "ARP"
    d.info = f"Who has {tip}? Tell {sip}" if op == 1 else f"{sip} is at {smac}"


# --------------------------------------------------------------------------------- réseau
def _ipv4(d: Dissection, data: bytes) -> None:
    vihl, tos, total, ident, frag, ttl, proto, csum = struct.unpack(">BBHHHBBH", data[:12])
    ihl = (vihl & 0x0F) * 4
    if ihl < 20:
        raise ValueError("bad IHL")
    src, dst = ip4(data[12:16]), ip4(data[16:20])
    rows = d.layer(f"Internet Protocol Version 4, Src: {src}, Dst: {dst}")
    d.fields["ip"] = True
    d.set(rows, "ip.version", 4)
    d.set(rows, "ip.hdr_len", ihl, f"{ihl} bytes")
    d.set(rows, "ip.dsfield", tos, f"0x{tos:02x}")
    d.set(rows, "ip.len", total)
    d.set(rows, "ip.id", ident, f"0x{ident:04x} ({ident})")
    d.set(rows, "ip.flags.df", (frag >> 14) & 1)
    d.set(rows, "ip.flags.mf", (frag >> 13) & 1)
    d.set(rows, "ip.frag_offset", (frag & 0x1FFF) * 8)
    d.set(rows, "ip.ttl", ttl)
    d.set(rows, "ip.proto", proto, f"{IP_PROTOS.get(proto, '?')} ({proto})")
    d.set(rows, "ip.checksum", csum, f"0x{csum:04x}")
    d.set(rows, "ip.src", src)
    d.set(rows, "ip.dst", dst)
    d.fields["ip.addr"] = [src, dst]
    d.src, d.dst = src, dst
    end = min(len(data), total) if total >= ihl else len(data)  # total = 0 : segmentation déléguée à la carte
    if (frag & 0x1FFF) or (frag >> 13) & 1:
        if frag & 0x1FFF:  # fragment non initial : pas d'en-tête de transport
            d.proto, d.info = "IPv4", f"Fragmented IP protocol (proto={IP_PROTOS.get(proto, proto)}, off={(frag & 0x1FFF) * 8})"
            return
    _transport(d, proto, data[ihl:end], ttl)


def _ipv6(d: Dissection, data: bytes) -> None:
    vtcfl, plen, nxt, hlim = struct.unpack(">IHBB", data[:8])
    src, dst = ip6(data[8:24]), ip6(data[24:40])
    rows = d.layer(f"Internet Protocol Version 6, Src: {src}, Dst: {dst}")
    d.fields["ipv6"] = True
    d.set(rows, "ipv6.version", 6)
    d.set(rows, "ipv6.flow", vtcfl & 0xFFFFF, f"0x{vtcfl & 0xFFFFF:05x}")
    d.set(rows, "ipv6.plen", plen)
    d.set(rows, "ipv6.nxt", nxt, f"{IP_PROTOS.get(nxt, '?')} ({nxt})")
    d.set(rows, "ipv6.hlim", hlim)
    d.set(rows, "ipv6.src", src)
    d.set(rows, "ipv6.dst", dst)
    d.fields["ipv6.addr"] = [src, dst]
    d.src, d.dst = src, dst
    off = 40
    while nxt in (0, 43, 60, 51, 44):  # en-têtes d'extension (hop-by-hop, routage, options, AH, fragment)
        if nxt == 44:
            nxt, off = data[off], off + 8
            continue
        length = (data[off + 1] + 2) * 4 if nxt == 51 else (data[off + 1] + 1) * 8
        nxt, off = data[off], off + length
    end = 40 + plen if plen else len(data)
    _transport(d, nxt, data[off:end], hlim)


# ------------------------------------------------------------------------------ transport
def _transport(d: Dissection, proto: int, data: bytes, ttl: int) -> None:
    if proto == 6:
        _tcp(d, data)
    elif proto == 17:
        _udp(d, data)
    elif proto == 1:
        _icmp(d, data, ttl)
    elif proto == 58:
        _icmp6(d, data)
    else:
        d.proto = IP_PROTOS.get(proto, f"IP proto {proto}")
        d.info = f"{d.proto} ({proto}), {len(data)} bytes"


TCP_FLAGS = [("fin", 0x01, "FIN"), ("syn", 0x02, "SYN"), ("reset", 0x04, "RST"), ("push", 0x08, "PSH"),
             ("ack", 0x10, "ACK"), ("urg", 0x20, "URG"), ("ece", 0x40, "ECE"), ("cwr", 0x80, "CWR")]


def _tcp(d: Dissection, data: bytes) -> None:
    sport, dport, seq, ack, off_flags, win, csum, urg = struct.unpack(">HHIIHHHH", data[:20])
    hlen = (off_flags >> 12) * 4
    flags = off_flags & 0x1FF
    payload = data[hlen:] if hlen >= 20 else b""
    names = [short for _, bit, short in TCP_FLAGS if flags & bit]
    rows = d.layer(f"Transmission Control Protocol, Src Port: {sport}, Dst Port: {dport}, Len: {len(payload)}")
    d.fields["tcp"] = True
    d.set(rows, "tcp.srcport", sport)
    d.set(rows, "tcp.dstport", dport)
    d.fields["tcp.port"] = [sport, dport]
    d.set(rows, "tcp.seq_raw", seq)
    d.set(rows, "tcp.ack_raw", ack)
    d.set(rows, "tcp.hdr_len", hlen, f"{hlen} bytes")
    d.set(rows, "tcp.flags", flags, f"0x{flags:03x} ({', '.join(names) or '<None>'})")
    for name, bit, _ in TCP_FLAGS:
        d.fields[f"tcp.flags.{name}"] = 1 if flags & bit else 0
    d.set(rows, "tcp.window_size_value", win)
    d.set(rows, "tcp.checksum", csum, f"0x{csum:04x}")
    d.set(rows, "tcp.urgent_pointer", urg)
    d.set(rows, "tcp.len", len(payload))
    d.sport, d.dport, d.l4, d.payload = sport, dport, "tcp", payload
    d.proto = "TCP"
    d.info = f"{sport} → {dport} [{', '.join(names)}] Win={win} Len={len(payload)}"
    if payload:
        _application(d, payload, sport, dport, tcp=True)


def _udp(d: Dissection, data: bytes) -> None:
    sport, dport, length, csum = struct.unpack(">HHHH", data[:8])
    payload = data[8:length] if 8 <= length <= len(data) else data[8:]
    rows = d.layer(f"User Datagram Protocol, Src Port: {sport}, Dst Port: {dport}")
    d.fields["udp"] = True
    d.set(rows, "udp.srcport", sport)
    d.set(rows, "udp.dstport", dport)
    d.fields["udp.port"] = [sport, dport]
    d.set(rows, "udp.length", length)
    d.set(rows, "udp.checksum", csum, f"0x{csum:04x}")
    d.sport, d.dport, d.l4, d.payload = sport, dport, "udp", payload
    d.proto = "UDP"
    d.info = f"{sport} → {dport} Len={len(payload)}"
    _application(d, payload, sport, dport, tcp=False)


def _icmp(d: Dissection, data: bytes, ttl: int) -> None:
    t, code = data[0], data[1]
    rows = d.layer("Internet Control Message Protocol")
    d.fields["icmp"] = True
    d.set(rows, "icmp.type", t, f"{t} ({ICMP_TYPES.get(t, '?')})")
    d.set(rows, "icmp.code", code)
    d.proto = "ICMP"
    d.info = ICMP_TYPES.get(t, f"Type {t}")
    if t in (0, 8) and len(data) >= 8:
        ident, seq = struct.unpack(">HH", data[4:8])
        d.set(rows, "icmp.ident", ident)
        d.set(rows, "icmp.seq", seq)
        d.info += f"  id=0x{ident:04x}, seq={seq}, ttl={ttl}"


def _icmp6(d: Dissection, data: bytes) -> None:
    t, code = data[0], data[1]
    rows = d.layer("Internet Control Message Protocol v6")
    d.fields["icmpv6"] = True
    d.set(rows, "icmpv6.type", t, f"{t} ({ICMP6_TYPES.get(t, '?')})")
    d.set(rows, "icmpv6.code", code)
    d.proto = "ICMPv6"
    d.info = ICMP6_TYPES.get(t, f"Type {t}")
    if t in (135, 136) and len(data) >= 24:
        target = ip6(data[8:24])
        d.set(rows, "icmpv6.nd.ns.target_address" if t == 135 else "icmpv6.nd.na.target_address", target)
        d.info += f" for {target}" if t == 135 else f" {target}"


# ---------------------------------------------------------------------------- application
def _application(d: Dissection, p: bytes, sport: int, dport: int, tcp: bool) -> None:
    ports = (sport, dport)
    if not tcp and (53 in ports or 5353 in ports or 5355 in ports or 137 in ports):
        name = "MDNS" if 5353 in ports else "LLMNR" if 5355 in ports else "NBNS" if 137 in ports else "DNS"
        if name != "NBNS":
            return _dns(d, p, name)
    if tcp and 53 in ports and len(p) > 2:
        return _dns(d, p[2:], "DNS")
    if not tcp and (67 in ports or 68 in ports) and len(p) >= 240:
        return _dhcp(d, p)
    if len(p) >= 5 and p[0] in TLS_CONTENT and p[1] == 3 and p[2] <= 4:
        return _tls(d, p)
    if tcp and (p.startswith(HTTP_METHODS) or p.startswith(b"HTTP/1.")):
        return _http(d, p)
    if tcp and p.startswith(b"SSH-"):
        line = p.split(b"\r\n")[0].decode("ascii", "replace")
        d.set(d.layer("SSH Protocol"), "ssh.protocol", line)
        d.proto, d.info = "SSH", f"Protocol ({line})"
        return
    if not tcp and _wireguard(d, p):
        return
    if not tcp and 1900 in ports and p[:20].upper().startswith((b"M-SEARCH", b"NOTIFY", b"HTTP/1.1")):
        line = p.split(b"\r\n")[0].decode("ascii", "replace")
        d.set(d.layer("Simple Service Discovery Protocol"), "ssdp", line)
        d.proto, d.info = "SSDP", line
        return
    if not tcp and 123 in ports and len(p) >= 48:
        vn, mode = (p[0] >> 3) & 7, p[0] & 7
        rows = d.layer("Network Time Protocol")
        d.set(rows, "ntp.flags.vn", vn)
        d.set(rows, "ntp.flags.mode", mode)
        d.proto, d.info = "NTP", f"NTP Version {vn}, {'client' if mode == 3 else 'server' if mode == 4 else f'mode {mode}'}"
        return
    if not tcp and (443 in ports or 80 in ports) and p and p[0] & 0x80 and len(p) >= 6:  # QUIC (HTTP/3)
        version = struct.unpack(">I", p[1:5])[0]
        rows = d.layer("QUIC IETF")
        d.fields["quic"] = True
        d.set(rows, "quic.header_form", 1, "1 (Long Header)")
        d.set(rows, "quic.version", version, f"0x{version:08x}")
        d.proto, d.info = "QUIC", f"Initial / Handshake, version 0x{version:08x}"
        return
    if not tcp and (443 in ports or 80 in ports) and p and not p[0] & 0x80 and p[0] & 0x40:
        d.fields["quic"] = True
        d.layer("QUIC IETF").append(("quic.header_form", "0 (Short Header)"))
        d.proto, d.info = "QUIC", "Protected Payload"
        return
    app = WELL_KNOWN.get(min(ports)) or WELL_KNOWN.get(max(ports))
    if app and p:
        d.fields[app.lower()] = True
        d.proto = app
        d.info += f"  ({app})"


def _dns_name(p: bytes, off: int, depth: int = 0) -> tuple[str, int]:
    labels, jumped, end = [], False, off
    while True:
        n = p[off]
        if n == 0:
            off += 1
            break
        if n & 0xC0 == 0xC0:  # compression
            if depth > 20:
                raise ValueError("DNS loop")
            ptr = ((n & 0x3F) << 8) | p[off + 1]
            if not jumped:
                end = off + 2
            name, _ = _dns_name(p, ptr, depth + 1)
            labels.append(name)
            jumped = True
            break
        labels.append(p[off + 1:off + 1 + n].decode("ascii", "replace"))
        off += 1 + n
    return ".".join(x for x in labels if x), (end if jumped else off)


def _dns(d: Dissection, p: bytes, name: str) -> None:
    ident, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", p[:12])
    resp = flags >> 15
    rcode = flags & 0xF
    rows = d.layer("Domain Name System (" + ("response" if resp else "query") + ")" if name == "DNS"
                   else f"{'Multicast Domain Name System' if name == 'MDNS' else 'Link-local Multicast Name Resolution'}"
                        f" ({'response' if resp else 'query'})")
    d.fields["dns"] = True
    d.fields[name.lower()] = True
    d.set(rows, "dns.id", ident, f"0x{ident:04x}")
    d.set(rows, "dns.flags.response", resp)
    d.set(rows, "dns.flags.rcode", rcode, f"{rcode} ({DNS_RCODES.get(rcode, '?')})")
    d.set(rows, "dns.count.queries", qd)
    d.set(rows, "dns.count.answers", an)
    off, queries, answers = 12, [], []
    qnames, qtypes, a, aaaa, cname = [], [], [], [], []
    for _ in range(min(qd, 16)):
        qn, off = _dns_name(p, off)
        qt, _qc = struct.unpack(">HH", p[off:off + 4])
        off += 4
        qnames.append(qn)
        qtypes.append(qt)
        queries.append(f"{DNS_TYPES.get(qt, qt)} {qn}")
        rows.append(("dns.qry.name", f"{qn}  [{DNS_TYPES.get(qt, qt)}]"))
    for _ in range(min(an, 32)):
        rn, off = _dns_name(p, off)
        rt, _rc, ttl, rl = struct.unpack(">HHIH", p[off:off + 10])
        off += 10
        rd = p[off:off + rl]
        if rt == 1 and rl == 4:
            val = ip4(rd)
            a.append(val)
        elif rt == 28 and rl == 16:
            val = ip6(rd)
            aaaa.append(val)
        elif rt in (5, 12, 2):
            val, _ = _dns_name(p, off)
            if rt == 5:
                cname.append(val)
        else:
            val = f"{rl} bytes"
        off += rl
        answers.append(f"{DNS_TYPES.get(rt, rt)} {val}")
        rows.append((f"dns.resp ({DNS_TYPES.get(rt, rt)})", f"{rn} → {val}  ttl={ttl}"))
    if qnames:
        d.fields["dns.qry.name"] = qnames if len(qnames) > 1 else qnames[0]
        d.fields["dns.qry.type"] = qtypes if len(qtypes) > 1 else qtypes[0]
    if a:
        d.fields["dns.a"] = a
    if aaaa:
        d.fields["dns.aaaa"] = aaaa
    if cname:
        d.fields["dns.cname"] = cname
    d.proto = name
    kind = "Standard query response" if resp else "Standard query"
    d.info = f"{kind} 0x{ident:04x} {' '.join(queries)}"
    if resp and rcode:
        d.info += f" {DNS_RCODES.get(rcode, rcode)}"
    if answers:
        d.info += " " + " ".join(answers[:6])


def _dhcp(d: Dissection, p: bytes) -> None:
    op = p[0]
    rows = d.layer("Dynamic Host Configuration Protocol")
    d.fields["dhcp"] = True
    d.set(rows, "dhcp.type", op, "Boot Request" if op == 1 else "Boot Reply")
    d.set(rows, "dhcp.ip.your", ip4(p[16:20]))
    d.set(rows, "dhcp.hw.mac_addr", mac(p[28:34]))
    msg, off = None, 240
    while off < len(p) and p[off] != 255:
        code = p[off]
        if code == 0:
            off += 1
            continue
        ln = p[off + 1]
        val = p[off + 2:off + 2 + ln]
        if code == 53 and val:
            msg = val[0]
            d.set(rows, "dhcp.option.dhcp", msg, f"{msg} ({DHCP_TYPES.get(msg, '?')})")
        elif code == 12:
            d.set(rows, "dhcp.option.hostname", val.decode("ascii", "replace"))
        off += 2 + ln
    d.proto = "DHCP"
    d.info = f"DHCP {DHCP_TYPES.get(msg, '?')}  - Transaction ID 0x{struct.unpack('>I', p[4:8])[0]:08x}"


def _tls(d: Dissection, p: bytes) -> None:
    d.fields["tls"] = True
    infos, off = [], 0
    while off + 5 <= len(p):
        ctype, ver, ln = p[off], struct.unpack(">H", p[off + 1:off + 3])[0], struct.unpack(">H", p[off + 3:off + 5])[0]
        if ctype not in TLS_CONTENT:
            break
        rows = d.layer(f"Transport Layer Security — {TLS_VERSIONS.get(ver, hex(ver))} Record Layer: {TLS_CONTENT[ctype]}")
        d.set(rows, "tls.record.content_type", ctype, f"{TLS_CONTENT[ctype]} ({ctype})")
        d.set(rows, "tls.record.version", ver, f"{TLS_VERSIONS.get(ver, '?')} (0x{ver:04x})")
        d.set(rows, "tls.record.length", ln)
        body = p[off + 5:off + 5 + ln]
        if ctype == 22 and body:
            ht = body[0]
            if ht in TLS_HANDSHAKE and len(body) >= 4:
                d.set(rows, "tls.handshake.type", ht, f"{TLS_HANDSHAKE[ht]} ({ht})")
                text = TLS_HANDSHAKE[ht]
                if ht in (1, 2):
                    sni = _tls_hello(d, rows, body, client=ht == 1)
                    if sni:
                        text += f" (SNI={sni})"
                infos.append(text)
            else:
                infos.append("Encrypted Handshake Message")
        else:
            infos.append(TLS_CONTENT[ctype])
        off += 5 + ln
    d.proto = "TLSv1.3" if d.fields.get("tls.handshake.version") == 0x0304 else \
        ("TLSv1.2" if d.fields.get("tls.record.version") == 0x0303 else "TLS")
    d.info = ", ".join(dict.fromkeys(infos)) or "Continuation Data"


def _tls_hello(d: Dissection, rows: list, body: bytes, client: bool) -> str:
    off = 4 + 2 + 32
    sid = body[off]
    off += 1 + sid
    if client:
        cs = struct.unpack(">H", body[off:off + 2])[0]
        off += 2 + cs
        cm = body[off]
        off += 1 + cm
    else:
        off += 3
    if off + 2 > len(body):
        return ""
    ext_end = off + 2 + struct.unpack(">H", body[off:off + 2])[0]
    off += 2
    sni = ""
    while off + 4 <= min(ext_end, len(body)):
        et, el = struct.unpack(">HH", body[off:off + 4])
        ev = body[off + 4:off + 4 + el]
        if et == 0 and client and len(ev) > 5:
            n = struct.unpack(">H", ev[3:5])[0]
            sni = ev[5:5 + n].decode("ascii", "replace")
            d.set(rows, "tls.handshake.extensions_server_name", sni)
        elif et == 43 and ev:  # supported_versions
            v = struct.unpack(">H", ev[1:3] if client else ev[0:2])[0]
            if not client or v == 0x0304:
                d.fields["tls.handshake.version"] = v
        elif et == 16 and len(ev) > 3:  # ALPN
            alpn = ev[3:3 + ev[2]].decode("ascii", "replace")
            d.set(rows, "tls.handshake.extensions_alpn_str", alpn)
        off += 4 + el
    return sni


def _http(d: Dissection, p: bytes) -> None:
    head = p.split(b"\r\n\r\n")[0].decode("latin-1", "replace").split("\r\n")
    rows = d.layer("Hypertext Transfer Protocol")
    d.fields["http"] = True
    first = head[0]
    rows.append(("http.line", first))
    if first.startswith("HTTP/"):
        parts = first.split(" ", 2)
        if len(parts) >= 2 and parts[1].isdigit():
            d.set(rows, "http.response.code", int(parts[1]))
        d.fields["http.response"] = True
    else:
        method, _, rest = first.partition(" ")
        d.set(rows, "http.request.method", method)
        d.set(rows, "http.request.uri", rest.rsplit(" ", 1)[0])
        d.fields["http.request"] = True
    for line in head[1:40]:
        k, _, v = line.partition(":")
        k, v = k.strip().lower(), v.strip()
        if k == "host":
            d.set(rows, "http.host", v)
        elif k == "user-agent":
            d.set(rows, "http.user_agent", v)
        elif k == "content-type":
            d.set(rows, "http.content_type", v)
        elif k:
            rows.append((f"http.{k}", v[:200]))
    d.proto, d.info = "HTTP", first[:160]


def _wireguard(d: Dissection, p: bytes) -> bool:
    if len(p) < 4 or p[1:4] != b"\x00\x00\x00":
        return False
    t = p[0]
    kinds = {1: ("Handshake Initiation", 148), 2: ("Handshake Response", 92), 3: ("Cookie Reply", 64)}
    if t in kinds and len(p) != kinds[t][1]:
        return False
    if t == 4 and (len(p) < 32 or len(p) % 16):
        return False
    if t not in (1, 2, 3, 4):
        return False
    rows = d.layer("WireGuard Protocol")
    d.fields["wg"] = True
    text = kinds[t][0] if t in kinds else "Transport Data"
    d.set(rows, "wg.type", t, f"{t} ({text})")
    if len(p) >= 8:
        d.set(rows, "wg.sender" if t in (1, 2) else "wg.receiver", struct.unpack("<I", p[4:8])[0])
    d.proto, d.info = "WireGuard", text
    return True


def hexdump(data: bytes, width: int = 16) -> str:
    lines = []
    for i in range(0, len(data), width):
        chunk = data[i:i + width]
        hx = " ".join(f"{b:02x}" for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{i:04x}  {hx:<{width * 3 - 1}}  {asc}")
    return "\n".join(lines)
