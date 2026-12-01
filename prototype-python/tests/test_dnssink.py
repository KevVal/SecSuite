"""Sinkhole DNS : décodage, décision de blocage, serveur réel (boucle locale + amont factice), bascule netsh factice.
Ne touche JAMAIS au DNS réel du système (netsh seulement via un runner factice)."""

import socket
import struct
import threading
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from secsuite.network import dnssink as D


def query_bytes(name: str, qtype: int = 1, ident: int = 0x1234, qd: int = 1, rd: bool = True) -> bytes:
    header = struct.pack(">HHHHHH", ident, 0x0100 if rd else 0, qd, 0, 0, 0)
    q = b"".join(bytes([len(l)]) + l.encode("ascii") for l in name.split(".") if l) + b"\x00"
    return header + q + struct.pack(">HH", qtype, 1)


class CodecTests(unittest.TestCase):
    def test_parse_query(self):
        q = D.parse_query(query_bytes("Ads.Tracker.COM", qtype=28))
        self.assertEqual((q.id, q.qname, q.qtype, q.single, q.rd), (0x1234, "ads.tracker.com", 28, True, True))
        self.assertIsNone(D.parse_query(b"\x00\x01"))                       # trop court
        self.assertIsNone(D.parse_query(query_bytes("x.com")[:14]))        # question tronquée
        comp = struct.pack(">HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c" + struct.pack(">HH", 1, 1)
        self.assertIsNone(D.parse_query(comp))                             # pointeur interdit en question
        self.assertFalse(D.parse_query(struct.pack(">HHHHHH", 1, 0, 0, 0, 0, 0)).single)   # qd=0

    def test_build_nxdomain_echoes_question(self):
        data = query_bytes("bad.example.com")
        q = D.parse_query(data)
        resp = D.build_nxdomain(data, q)
        rid, flags, qd, an = struct.unpack(">HHHH", resp[:8])
        self.assertEqual(rid, q.id)
        self.assertEqual(flags & 0x000F, 3)        # RCODE = NXDOMAIN
        self.assertTrue(flags & 0x8000)            # QR
        self.assertEqual((qd, an), (1, 0))
        self.assertEqual(resp[12:], data[12:])     # question recopiée telle quelle


class BlocklistTests(unittest.TestCase):
    def setUp(self):
        cats = {"doubleclick.net": "tracker", "evil.com": "malware", "arnaque.fr": "scam"}

        def category_of(host):
            for parent in D.SinkBlocklist._parents(host):
                if parent in cats:
                    return cats[parent]
            return None
        self.category_of = category_of

    def test_parent_matching_and_categories(self):
        bl = D.SinkBlocklist(self.category_of)
        self.assertTrue(bl.decide("ads.doubleclick.net").blocked)          # sous-domaine d'une entrée traceur
        self.assertEqual(bl.decide("ads.doubleclick.net").category, "tracker")
        self.assertTrue(bl.decide("evil.com").blocked)
        self.assertFalse(bl.decide("example.com").blocked)
        self.assertFalse(bl.decide("").blocked)

    def test_allow_wins_and_category_toggle(self):
        bl = D.SinkBlocklist(self.category_of, enabled={"malware", "scam"}, allow={"doubleclick.net"})
        self.assertFalse(bl.decide("ads.doubleclick.net").blocked)         # traceur désactivé ET en allow-list
        self.assertFalse(D.SinkBlocklist(self.category_of, enabled={"malware"}).decide("arnaque.fr").blocked)
        self.assertTrue(D.SinkBlocklist(self.category_of, enabled={"scam"}).decide("sous.arnaque.fr").blocked)

    def test_manual_deny(self):
        bl = D.SinkBlocklist(self.category_of, deny={"pub.net"})
        d = bl.decide("x.pub.net")
        self.assertEqual((d.blocked, d.category), (True, "manuel"))


class ServerTests(unittest.TestCase):
    """Serveur réel sur 127.0.0.1 (port haut) avec un amont factice : rien ne touche le système."""

    def setUp(self):
        self.upstream_hits = []

        def resolver(data):
            self.upstream_hits.append(D.parse_query(data).qname)
            return data[:2] + b"\x81\x80" + data[4:]        # fausse réponse « ok » qui recopie l'ID
        bl = D.SinkBlocklist(lambda h: "malware" if h.endswith("evil.com") else None)
        self.sink = D.DnsSink(bl, host="127.0.0.1", port=0, resolver=resolver)
        self.sink.start()
        for _ in range(50):
            if self.sink._sock:
                break
            time.sleep(0.02)

    def tearDown(self):
        self.sink.stop()

    def ask(self, name, qtype=1):
        c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        c.settimeout(2)
        try:
            c.sendto(query_bytes(name, qtype), ("127.0.0.1", self.sink.bound_port))
            data, _ = c.recvfrom(4096)
            return data
        finally:
            c.close()

    def test_blocked_returns_nxdomain_without_hitting_upstream(self):
        resp = self.ask("tracker.evil.com")
        self.assertEqual(struct.unpack(">H", resp[2:4])[0] & 0x000F, 3)    # NXDOMAIN
        self.assertEqual(self.upstream_hits, [])
        self.assertEqual(self.sink.stats.blocked, 1)
        self.assertEqual(self.sink.stats.by_category.get("malware"), 1)

    def test_allowed_is_forwarded(self):
        resp = self.ask("example.com")
        self.assertEqual(struct.unpack(">H", resp[:2])[0], 0x1234)
        self.assertEqual(self.upstream_hits, ["example.com"])
        self.assertEqual(self.sink.stats.forwarded, 1)
        self.assertEqual(self.sink.recent()[0][3], "forwarded")

    def test_upstream_failure_is_servfail(self):
        self.sink._resolver = lambda data: (_ for _ in ()).throw(OSError("amont ko"))
        resp = self.ask("example.org")
        self.assertEqual(struct.unpack(">H", resp[2:4])[0] & 0x000F, 2)    # SERVFAIL
        self.assertEqual(self.sink.stats.errors, 1)

    def test_malformed_packet_is_forwarded_not_crash(self):
        c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        c.settimeout(2)
        c.sendto(b"\x00", ("127.0.0.1", self.sink.bound_port))   # trame trop courte
        c.close()
        time.sleep(0.2)
        self.assertTrue(self.sink.running)                       # le service n'est pas tombé


class ConfiguratorTests(unittest.TestCase):
    SAMPLE = ('[{"InterfaceAlias":"Wi-Fi","AddressFamily":2,"ServerAddresses":["192.168.1.1","9.9.9.9"]},'
              '{"InterfaceAlias":"Wi-Fi","AddressFamily":23,"ServerAddresses":["fe80::1"]},'
              '{"InterfaceAlias":"Loopback","AddressFamily":2,"ServerAddresses":["127.0.0.1"]}]')

    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.cmds = []

        def runner(cmd):
            self.cmds.append(cmd)
            if "Get-DnsClientServerAddress" in " ".join(cmd):
                return 0, self.SAMPLE
            return 0, ""
        self.cfg = D.DnsConfigurator(runner, Path(self.tmp.name))

    def tearDown(self):
        self.tmp.cleanup()

    def test_parse_and_upstream(self):
        config = D.parse_dns_config(self.SAMPLE)
        self.assertEqual(config["Wi-Fi"]["4"], ["192.168.1.1", "9.9.9.9"])
        self.assertNotIn("Loopback", config)                     # 127.0.0.1 écarté
        self.assertEqual(D.upstream_from_config(config), ["192.168.1.1", "9.9.9.9", "fe80::1"])

    def test_enable_captures_upstream_and_points_to_local(self):
        upstream = self.cfg.enable()
        self.assertEqual(upstream[0], "192.168.1.1")
        flat = [" ".join(c) for c in self.cmds]
        self.assertTrue(any("ipv4 set dnsservers name=Wi-Fi static 127.0.0.1" in c for c in flat))
        self.assertTrue(any("ipv6 set dnsservers name=Wi-Fi static ::1" in c for c in flat))
        self.assertEqual(self.cfg.active()["upstream"], upstream)

    def test_disable_restores_original_servers(self):
        self.cfg.enable()
        self.cmds.clear()
        self.cfg.disable()
        flat = " ".join(" ".join(c) for c in self.cmds)
        self.assertIn("ipv4 set dnsservers name=Wi-Fi static 192.168.1.1", flat)
        self.assertIn("add dnsservers name=Wi-Fi 9.9.9.9", flat)     # second serveur restauré
        self.assertIsNone(self.cfg.active())

    def test_enable_without_dns_refused(self):
        self.cfg.run = lambda cmd: (0, "[]")
        with self.assertRaises(OSError):
            self.cfg.enable()


if __name__ == "__main__":
    unittest.main()
