"""Menaces actives : attaques simulées (horloge maîtrisée) et riposte avec un runner factice (pare-feu jamais modifié)."""

import struct
import tempfile
import unittest
from pathlib import Path

from secsuite.network.threat import Pkt, ThreatDetector, ThreatResponder, quick_parse, PREFIX
from test_capture import LOCAL, ipv4, tcp, udp


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def run(det, clock, seconds, per_second, start=0):
    """per_second(sec_index) → liste de Pkt ; renvoie toutes les menaces apparues."""
    new = []
    for s in range(start, start + seconds):
        pkts = per_second(s)
        for i, p in enumerate(pkts):
            clock.t = 1000 + s + i / max(len(pkts), 1) * 0.99
            det.observe(p)
        clock.t = 1000 + s + 0.999
        new += det.tick()
    return new


def syn(src, dport=80):
    return Pkt(src, LOCAL, "tcp", 60, 40000, dport, 0x02)


class DetectorTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.det = ThreatDetector({LOCAL}, {"192.168.1.254": "aa:bb:cc:dd:ee:ff"}, clock=self.clock)

    def kinds(self, threats):
        return {t.kind for t in threats}

    def test_syn_flood_single_source_then_ends(self):
        new = run(self.det, self.clock, 5, lambda s: [syn("203.0.113.7") for _ in range(400)])
        self.assertEqual(self.kinds(new), {"syn_flood"})
        t = new[0]
        self.assertEqual(t.sources.most_common(1)[0][0], "203.0.113.7")
        self.assertGreater(t.peak_pps, 120)
        run(self.det, self.clock, 15, lambda s: [], start=5)
        self.assertFalse(t.active)

    def test_distributed_syn_is_ddos(self):
        new = run(self.det, self.clock, 4, lambda s: [syn(f"198.51.100.{i % 200}") for i in range(600)])
        self.assertIn("ddos_syn", self.kinds(new))
        self.assertTrue(new[0].distributed)

    def test_solicited_udp_download_is_not_an_attack(self):
        # Ce PC a contacté le serveur (QUIC / jeu) : 3000 paquets/s de réponse ne sont PAS une attaque
        def traffic(s):
            out = [Pkt(LOCAL, "142.250.1.1", "udp", 80, 55000, 443)]
            out += [Pkt("142.250.1.1", LOCAL, "udp", 1300, 443, 55000) for _ in range(3000)]
            return out
        self.assertEqual(run(self.det, self.clock, 5, traffic), [])

    def test_unsolicited_udp_flood(self):
        new = run(self.det, self.clock, 4, lambda s: [Pkt("203.0.113.9", LOCAL, "udp", 1200, 4444, 27015 + i % 50)
                                                       for i in range(2000)])
        self.assertIn("udp_flood", self.kinds(new))

    def test_reflection_amplification(self):
        new = run(self.det, self.clock, 4, lambda s: [Pkt(f"8.8.{i % 30}.{i % 7}", LOCAL, "udp", 1400, 53, 40000)
                                                       for i in range(300)])
        t = next(t for t in new if t.kind == "reflection")
        self.assertIn("DNS", t.title + t.explanation)

    def test_icmp_flood(self):
        new = run(self.det, self.clock, 4, lambda s: [Pkt("203.0.113.5", LOCAL, "icmp", 84, icmp_type=8) for _ in range(200)])
        self.assertIn("icmp_flood", self.kinds(new))

    def test_port_scan_and_brute_force(self):
        new = run(self.det, self.clock, 3, lambda s: [syn("203.0.113.66", 20 + s * 10 + i) for i in range(10)])
        self.assertIn("port_scan", self.kinds(new))
        det2 = ThreatDetector({LOCAL}, clock=self.clock)
        new = run(det2, self.clock, 30, lambda s: [syn("203.0.113.77", 3389)])
        t = next(t for t in new if t.kind == "brute_force")
        self.assertIn("RDP", t.title)

    def test_arp_spoof_of_gateway(self):
        new = run(self.det, self.clock, 2, lambda s: [Pkt("192.168.1.254", "192.168.1.10", "arp", 42, arp_op=2,
                                                          arp_mac="11:22:33:44:55:66")])
        t = next(t for t in new if t.kind == "arp_spoof")
        self.assertEqual((t.good_mac, t.bad_mac), ("aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66"))
        self.assertEqual(t.severity, "critical")

    def test_normal_browsing_is_quiet(self):
        def traffic(s):
            out = []
            for i in range(50):
                out.append(Pkt(LOCAL, f"151.101.{i}.1", "tcp", 60, 50000 + i, 443, 0x02))
                out.append(Pkt(f"151.101.{i}.1", LOCAL, "tcp", 60, 443, 50000 + i, 0x12))  # SYN-ACK : réponse
            return out
        self.assertEqual(run(self.det, self.clock, 10, traffic), [])


class QuickParseTests(unittest.TestCase):
    def test_ipv4_tcp_and_ethernet_arp(self):
        p = quick_parse(ipv4("203.0.113.7", LOCAL, 6, tcp(40000, 80, flags=0x02)), 101)
        self.assertEqual((p.src, p.dst, p.proto, p.dport, p.flags), ("203.0.113.7", LOCAL, "tcp", 80, 0x02))
        arp = b"\xff" * 6 + bytes.fromhex("112233445566") + b"\x08\x06" + struct.pack(">HHBBH", 1, 0x0800, 6, 4, 2) + \
            bytes.fromhex("112233445566") + bytes([192, 168, 1, 254]) + b"\x00" * 6 + bytes([192, 168, 1, 10])
        p = quick_parse(arp, 1)
        self.assertEqual((p.proto, p.src, p.arp_op, p.arp_mac), ("arp", "192.168.1.254", 2, "11:22:33:44:55:66"))
        p = quick_parse(ipv4("1.1.1.1", LOCAL, 17, udp(53, 5000, b"x" * 10)), 12)
        self.assertEqual((p.proto, p.sport), ("udp", 53))
        self.assertIsNone(quick_parse(b"\x45\x00", 101))


class ResponderTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cmds = []
        self.clock = Clock()

        def runner(cmd):
            self.cmds.append(cmd)
            if cmd[:4] == ["netsh", "advfirewall", "show", "allprofiles"]:
                return 0, ("Paramètres Profil de domaine :\n----\nStratégie de pare-feu   BlockInbound,AllowOutbound\n"
                           "Paramètres Profil privé :\n----\nStratégie de pare-feu   BlockInbound,AllowOutbound\n"
                           "Paramètres Profil public :\n----\nStratégie de pare-feu   BlockInbound,BlockOutbound\n")
            return 0, ""
        self.r = ThreatResponder(runner, Path(self.tmp.name), clock=self.clock)

    def tearDown(self):
        self.tmp.cleanup()

    def test_block_exports_first_and_expires(self):
        self.r.block_ips(["203.0.113.7", "203.0.113.8", "203.0.113.7"], minutes=30)
        flat = [" ".join(c) for c in self.cmds]
        self.assertIn("export", flat[0])
        self.assertTrue(all(PREFIX in c for c in flat[1:]))
        self.assertTrue(any("dir=in" in c and "remoteip=203.0.113.7,203.0.113.8" in c for c in flat))
        self.assertEqual(len(self.r.blocks()), 1)
        self.clock.t += 31 * 60
        self.assertEqual(len(self.r.expire()), 1)
        self.assertEqual(self.r.blocks(), {})

    def test_invalid_ip_refused(self):
        with self.assertRaises(ValueError):
            self.r.block_ips(["1.2.3.4; rm -rf"])

    def test_shield_keeps_outbound_policy_and_restores(self):
        self.r.shield(True)
        flat = [" ".join(c) for c in self.cmds]
        self.assertTrue(any("publicprofile firewallpolicy blockinboundalways,blockoutbound" in c for c in flat))
        self.assertTrue(any("privateprofile firewallpolicy blockinboundalways,allowoutbound" in c for c in flat))
        self.assertTrue(self.r.shield_active())
        self.cmds.clear()
        self.r.shield(False)
        flat = [" ".join(c) for c in self.cmds]
        self.assertTrue(any("publicprofile firewallpolicy blockinbound,blockoutbound" in c for c in flat))
        self.assertFalse(self.r.shield_active())

    def test_pin_gateway_validates_mac(self):
        self.r.pin_gateway("Wi-Fi", "192.168.1.254", "aa:bb:cc:dd:ee:ff")
        self.assertIn(["netsh", "interface", "ipv4", "add", "neighbors", "Wi-Fi", "192.168.1.254", "aa-bb-cc-dd-ee-ff"],
                      self.cmds)
        with self.assertRaises(ValueError):
            self.r.pin_gateway("Wi-Fi", "192.168.1.254", "zz")


if __name__ == "__main__":
    unittest.main()
