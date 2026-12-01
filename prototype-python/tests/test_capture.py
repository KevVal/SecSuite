"""Analyseur de trafic : dissection, filtres d'affichage, pcapng, session (paquets forgés, aucune capture réelle)."""

import socket
import struct
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from secsuite.network.capture import dfilter
from secsuite.network.capture.dissect import LINKTYPE_ETHERNET, LINKTYPE_RAW, dissect, hexdump
from secsuite.network.capture.pcapfile import Frame, read_capture, write_pcapng
from secsuite.network.capture.session import CaptureSession, PortMap, follow_stream

LOCAL, REMOTE = "192.168.1.10", "93.184.216.34"


def ipv4(src, dst, proto, payload, ttl=64):
    total = 20 + len(payload)
    return struct.pack(">BBHHHBBH4s4s", 0x45, 0, total, 1, 0x4000, ttl, proto, 0,
                       socket.inet_aton(src), socket.inet_aton(dst)) + payload


def tcp(sport, dport, flags=0x18, payload=b"", seq=1000):
    return struct.pack(">HHIIHHHH", sport, dport, seq, 0, (5 << 12) | flags, 64240, 0, 0) + payload


def udp(sport, dport, payload):
    return struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload


def dns_query(name="example.com", ident=0x1234):
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    return struct.pack(">HHHHHH", ident, 0x0100, 1, 0, 0, 0) + q + struct.pack(">HH", 1, 1)


def dns_response(name="example.com", ip="1.2.3.4", ident=0x1234):
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    ans = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 300, 4) + socket.inet_aton(ip)
    return struct.pack(">HHHHHH", ident, 0x8180, 1, 1, 0, 0) + q + struct.pack(">HH", 1, 1) + ans


def client_hello(sni="www.example.org"):
    name = sni.encode()
    sni_ext = struct.pack(">HHHBH", 0, len(name) + 5, len(name) + 3, 0, len(name)) + name
    body = b"\x03\x03" + b"\x00" * 32 + b"\x00" + struct.pack(">H", 2) + b"\x13\x01" + b"\x01\x00"
    body += struct.pack(">H", len(sni_ext)) + sni_ext
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


class DissectTests(unittest.TestCase):
    def test_dns_query_and_response(self):
        d = dissect(ipv4(LOCAL, "1.1.1.1", 17, udp(50000, 53, dns_query())))
        self.assertEqual(d.proto, "DNS")
        self.assertEqual(d.fields["dns.qry.name"], "example.com")
        self.assertIn("Standard query 0x1234 A example.com", d.info)
        r = dissect(ipv4("1.1.1.1", LOCAL, 17, udp(53, 50000, dns_response())))
        self.assertEqual(r.fields["dns.a"], ["1.2.3.4"])
        self.assertIn("response", r.info)

    def test_tls_sni(self):
        d = dissect(ipv4(LOCAL, REMOTE, 6, tcp(51000, 443, payload=client_hello())))
        self.assertEqual(d.fields["tls.handshake.extensions_server_name"], "www.example.org")
        self.assertIn("Client Hello (SNI=www.example.org)", d.info)
        self.assertEqual(d.sport, 51000)

    def test_http_and_tcp_flags(self):
        d = dissect(ipv4(LOCAL, REMOTE, 6, tcp(51001, 80, payload=b"GET /a?b=1 HTTP/1.1\r\nHost: ex.com\r\n\r\n")))
        self.assertEqual((d.proto, d.fields["http.host"], d.fields["http.request.method"]), ("HTTP", "ex.com", "GET"))
        syn = dissect(ipv4(LOCAL, REMOTE, 6, tcp(51002, 443, flags=0x02)))
        self.assertEqual((syn.fields["tcp.flags.syn"], syn.fields["tcp.flags.ack"]), (1, 0))
        self.assertIn("[SYN]", syn.info)

    def test_ethernet_arp(self):
        frame = b"\xff" * 6 + b"\x00\x11\x22\x33\x44\x55" + b"\x08\x06" + struct.pack(">HHBBH", 1, 0x0800, 6, 4, 1) \
            + b"\x00\x11\x22\x33\x44\x55" + socket.inet_aton(LOCAL) + b"\x00" * 6 + socket.inet_aton("192.168.1.1")
        d = dissect(frame, LINKTYPE_ETHERNET)
        self.assertEqual(d.proto, "ARP")
        self.assertEqual(d.info, "Who has 192.168.1.1? Tell 192.168.1.10")

    def test_wireguard_and_icmp(self):
        wg = dissect(ipv4(LOCAL, REMOTE, 17, udp(55555, 51820, b"\x01\x00\x00\x00" + b"\x00" * 144)))
        self.assertEqual((wg.proto, wg.info), ("WireGuard", "Handshake Initiation"))
        ping = dissect(ipv4(LOCAL, REMOTE, 1, b"\x08\x00\x00\x00\x00\x01\x00\x07"))
        self.assertTrue(ping.info.startswith("Echo (ping) request"))

    def test_truncated_packet_is_marked_not_raised(self):
        d = dissect(ipv4(LOCAL, REMOTE, 6, b"\x00\x50")[:24])
        self.assertTrue(d.fields.get("_ws.malformed"))
        self.assertEqual(d.src, LOCAL)

    def test_hexdump(self):
        self.assertEqual(hexdump(b"AB\x00"), "0000  41 42 00" + " " * 39 + "  AB.")


class FilterTests(unittest.TestCase):
    def setUp(self):
        self.s = CaptureSession({LOCAL}, PortMap(lambda: []))
        self.dns = self.s.add(Frame(1.0, ipv4(LOCAL, "1.1.1.1", 17, udp(50000, 53, dns_query())), LINKTYPE_RAW))
        self.tls = self.s.add(Frame(2.0, ipv4(REMOTE, LOCAL, 6, tcp(443, 51000, payload=client_hello())), LINKTYPE_RAW))

    def match(self, text, pkt):
        return dfilter.compile_filter(text)(pkt.resolve)

    def test_protocols_and_logic(self):
        self.assertTrue(self.match("dns", self.dns))
        self.assertFalse(self.match("dns", self.tls))
        self.assertTrue(self.match("tcp && !udp", self.tls))
        self.assertTrue(self.match("(dns or tls) and not icmp", self.tls))

    def test_addresses_ports_cidr(self):
        self.assertTrue(self.match("ip.addr == 192.168.1.0/24", self.dns))
        self.assertTrue(self.match("ip.dst == 1.1.1.1", self.dns))
        self.assertTrue(self.match("ip.addr != 8.8.8.8", self.dns))
        self.assertFalse(self.match("ip.addr != 1.1.1.1", self.dns))
        self.assertTrue(self.match("port == 443", self.tls))
        self.assertTrue(self.match("tcp.port in {80 443}", self.tls))
        self.assertTrue(self.match("frame.len > 20", self.dns))

    def test_strings_direction_contains(self):
        self.assertTrue(self.match('tls.sni contains "EXAMPLE"', self.tls))
        self.assertTrue(self.match('dns.qry.name matches "^exa.*com$"', self.dns))
        self.assertTrue(self.match("dir == up", self.dns))
        self.assertTrue(self.match("dir == down", self.tls))
        self.assertTrue(self.match('frame contains "example"', self.dns))

    def test_errors(self):
        for bad in ("ip.addr ==", "(tcp", "tcp.port in {80", '"x"', "a == b ==", "frame matches \"(\""):
            with self.assertRaises(dfilter.FilterError, msg=bad):
                dfilter.compile_filter(bad)
        self.assertTrue(dfilter.compile_filter("")(self.dns.resolve))


class SessionTests(unittest.TestCase):
    def test_direction_stats_streams_process(self):
        conn = SimpleNamespace(pid=1234, laddr=SimpleNamespace(port=51000), type=1)
        pm = PortMap(lambda: [conn])
        pm._names[1234] = "chrome.exe"
        s = CaptureSession({LOCAL}, pm)
        pm.update(force=True)
        a = s.add(Frame(1.0, ipv4(LOCAL, REMOTE, 6, tcp(51000, 443, payload=b"hello")), LINKTYPE_RAW))
        b = s.add(Frame(1.1, ipv4(REMOTE, LOCAL, 6, tcp(443, 51000, payload=b"world!", seq=5000)), LINKTYPE_RAW))
        s.add(Frame(1.2, ipv4(LOCAL, REMOTE, 6, tcp(51000, 443, payload=b"hello")), LINKTYPE_RAW))  # retransmission
        self.assertEqual((a.direction, b.direction), ("up", "down"))
        self.assertEqual(a.stream, b.stream)
        self.assertEqual(b.process, "chrome.exe")
        self.assertEqual(s.pkts_up, 2)
        self.assertGreater(s.bytes_down, 0)
        self.assertEqual(s.processes["chrome.exe"].packets, 3)
        conv = next(iter(s.conversations.values()))
        self.assertEqual((conv.a, conv.b, conv.packets), (f"{LOCAL}:51000", f"{REMOTE}:443", 3))
        chunks, (cli, srv) = follow_stream(s.stream_packets(a.stream, "tcp"))
        self.assertEqual(chunks, [(True, b"hello"), (False, b"world!")])
        self.assertEqual(cli, f"{LOCAL}:51000")

    def test_buffer_limit(self):
        s = CaptureSession({LOCAL}, PortMap(lambda: []), max_packets=5)
        for i in range(12):
            s.add(Frame(float(i), ipv4(LOCAL, REMOTE, 17, udp(1000 + i, 9999, b"x")), LINKTYPE_RAW))
        snap = s.snapshot()
        self.assertEqual(len(snap), 5)
        self.assertEqual(snap[0].no, 8)
        self.assertEqual(len(s.drain()), 12)


class PcapTests(unittest.TestCase):
    def test_pcapng_roundtrip_mixed_linktypes(self):
        frames = [Frame(1700000000.123456, ipv4(LOCAL, REMOTE, 17, udp(1, 2, b"abc")), LINKTYPE_RAW, 0, "Wi-Fi"),
                  Frame(1700000001.5, b"\xff" * 6 + b"\x00" * 6 + b"\x08\x06" + b"\x00" * 28, LINKTYPE_ETHERNET, 0, "Eth")]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cap.pcapng"
            self.assertEqual(write_pcapng(path, frames), 2)
            back = read_capture(path)
        self.assertEqual([(f.data, f.linktype, f.iface) for f in back], [(f.data, f.linktype, f.iface) for f in frames])
        self.assertAlmostEqual(back[0].ts, frames[0].ts, places=5)

    def test_classic_pcap(self):
        data = ipv4(LOCAL, REMOTE, 17, udp(1, 2, b"z"))
        raw = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101) + struct.pack("<IIII", 10, 500000, len(data), len(data)) + data
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cap.pcap"
            path.write_bytes(raw)
            back = read_capture(path)
        self.assertEqual((back[0].data, back[0].linktype, back[0].ts), (data, 101, 10.5))


if __name__ == "__main__":
    unittest.main()


class TunnelLinktypeTests(unittest.TestCase):
    """Régression : Npcap renvoie DLT_RAW = 12 sur les interfaces WireGuard / Wintun (101 dans les fichiers)."""

    def test_dlt_raw_is_decoded_and_written_as_linktype_raw(self):
        from secsuite.network.capture.dissect import DLT_RAW, file_linktype
        d = dissect(ipv4(LOCAL, REMOTE, 6, tcp(51000, 443, payload=client_hello("vpn.example"))), DLT_RAW)
        self.assertEqual((d.src, d.dst, d.fields["tls.handshake.extensions_server_name"]), (LOCAL, REMOTE, "vpn.example"))
        self.assertEqual(file_linktype(DLT_RAW), LINKTYPE_RAW)
        self.assertEqual(file_linktype(LINKTYPE_ETHERNET), LINKTYPE_ETHERNET)
