import asyncio
import socket
import tempfile
import threading
import unittest
from pathlib import Path

from secsuite.network.firewall import PREFIX, Firewall, FirewallError, ip_complement, split_endpoint
from secsuite.network.leaktest import LeakReport, run_leak_test
from secsuite.network.socks5 import LocalSocksProxy, Upstream, encode_address
from secsuite.network.vpn import parse_openvpn, parse_wireguard


def echo_server():
    """Serveur TCP d'écho local (sur un port libre)."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            data = c.recv(1024)
            c.sendall(b"ECHO:" + data)
            c.close()
    threading.Thread(target=loop, daemon=True).start()
    return srv


def socks_request(proxy_port: int, host: str, port: int, payload: bytes) -> bytes:
    s = socket.create_connection(("127.0.0.1", proxy_port), timeout=5)
    s.sendall(b"\x05\x01\x00")
    assert s.recv(2) == b"\x05\x00"
    s.sendall(b"\x05\x01\x00" + encode_address(host, port))
    reply = s.recv(10)
    if reply[1] != 0:
        s.close()
        return b"REFUSED"
    s.sendall(payload)
    data = s.recv(1024)
    s.close()
    return data


class Socks5Tests(unittest.TestCase):
    def setUp(self):
        self.echo = echo_server()
        self.echo_port = self.echo.getsockname()[1]

    def tearDown(self):
        self.echo.close()

    def test_direct(self):
        p = LocalSocksProxy(port=0)
        p.start()
        try:
            self.assertEqual(socks_request(p.port, "127.0.0.1", self.echo_port, b"salut"), b"ECHO:salut")
            self.assertEqual(p.stats["connections"], 1)
        finally:
            p.stop()
        self.assertFalse(p.running)

    def test_two_hop_chain_with_domain_name(self):
        hop2 = LocalSocksProxy(port=0)
        hop2.start()
        hop1 = LocalSocksProxy(port=0, chain=[Upstream("127.0.0.1", hop2.port)])
        hop1.start()
        entry = LocalSocksProxy(port=0, chain=[Upstream("127.0.0.1", hop1.port), Upstream("127.0.0.1", hop2.port)])
        entry.start()
        try:
            # nom de domaine transmis tel quel jusqu'au dernier saut (« localhost »)
            self.assertEqual(socks_request(entry.port, "localhost", self.echo_port, b"multi"), b"ECHO:multi")
            self.assertGreaterEqual(hop2.stats["connections"], 1)
        finally:
            for p in (entry, hop1, hop2):
                p.stop()

    def test_unreachable_target_refused(self):
        p = LocalSocksProxy(port=0)
        p.start()
        try:
            closed = socket.socket()
            closed.bind(("127.0.0.1", 0))
            port = closed.getsockname()[1]
            closed.close()
            self.assertEqual(socks_request(p.port, "127.0.0.1", port, b"x"), b"REFUSED")
            self.assertEqual(p.stats["errors"], 1)
        finally:
            p.stop()


class VpnParsingTests(unittest.TestCase):
    def test_wireguard(self):
        conf = "[Interface]\nAddress = 10.64.1.2/32, fc00::2/128\n[Peer]\nEndpoint = 203.0.113.5:51820\nAllowedIPs = 0.0.0.0/0, ::/0\n"
        self.assertEqual(parse_wireguard(conf), ("203.0.113.5:51820", "10.64.1.2,fc00::2", True))

    def test_openvpn(self):
        self.assertEqual(parse_openvpn("client\nremote vpn.example.net 443\n"), "vpn.example.net:443")


class FirewallTests(unittest.TestCase):
    """Le pare-feu réel n'est jamais modifié : un runner factice enregistre les commandes."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cmds = []
        self.fail_on = None

        def runner(cmd):
            self.cmds.append(cmd)
            if self.fail_on and self.fail_on in " ".join(cmd):
                return 1, "Accès refusé"
            if "Disable-NetFirewallRule" in " ".join(cmd):
                return 0, "{rule-dns}\nCoreNet-DNS-Out-UDP\n"
            return 0, ""
        self.fw = Firewall(runner, Path(self.tmp.name), resolver=lambda host: ["198.51.100.7"])

    def tearDown(self):
        self.tmp.cleanup()

    def test_vpn_plan_backs_up_first_and_blocks_last(self):
        self.fw.enable_killswitch("vpn", vpn_program=r"C:\WG\wireguard.exe", endpoint="203.0.113.5:51820",
                                  tunnel_address="10.64.1.2")
        flat = [" ".join(c) for c in self.cmds if "show rule" not in " ".join(c)]   # lectures seules ignorées
        self.assertIn("export", flat[0])
        self.assertIn("blockoutbound", flat[-1])
        self.assertTrue(any("localip=10.64.1.2" in c for c in flat))
        self.assertTrue(any("remoteip=203.0.113.5" in c and "remoteport=51820" in c for c in flat))
        self.assertTrue(all(PREFIX in c for c in flat if "add rule" in c))
        self.assertIsNotNone(self.fw.killswitch_active())

    def test_disable_restores_backup(self):
        self.fw.enable_killswitch("tor", tor_program=r"C:\Tor\tor.exe")
        self.fw.backup.write_bytes(b"x")  # simulé par le runner
        self.cmds.clear()
        self.fw.disable_killswitch()
        self.assertIn("import", " ".join(self.cmds[0]))
        self.assertIsNone(self.fw.killswitch_active())

    def test_failure_rolls_back(self):
        self.fail_on = "firewallpolicy blockinbound,blockoutbound"
        with self.assertRaises(FirewallError):
            self.fw.enable_killswitch("tor", tor_program=r"C:\Tor\tor.exe")
        self.assertIsNone(self.fw.killswitch_active())

    def test_requires_endpoint(self):
        with self.assertRaises(ValueError):
            self.fw.killswitch_plan("vpn")

    def test_existing_allow_rules_are_suspended_and_remembered(self):
        # Cause du « kill switch qui ne fait rien » : ~150 règles « Autoriser » laissaient tout sortir
        self.fw.enable_killswitch("vpn", vpn_program=r"C:\WG\wireguard.exe", endpoint="203.0.113.5:51820",
                                  tunnel_address="10.64.1.2")
        flat = [" ".join(c) for c in self.cmds if "show rule" not in " ".join(c)]
        self.assertIn("Disable-NetFirewallRule", flat[1])
        self.assertEqual(self.fw.disabled_list.read_text(encoding="utf-8").splitlines(), ["{rule-dns}", "CoreNet-DNS-Out-UDP"])
        self.assertFalse(self.fw.killswitch_outdated())
        self.assertTrue(any("state on" in c for c in flat))

    def test_block_rules_cover_everything_outside_tunnel(self):
        plan = [" ".join(c) for c in self.fw.killswitch_plan(
            "vpn", endpoint="203.0.113.5:51820", tunnel_address="10.64.1.2,fc00::2", vpn_kind="wireguard")]
        block4 = next(c for c in plan if "KS block IPv4" in c)
        self.assertIn("action=block", block4)
        self.assertIn("localip=0.0.0.0-10.64.1.1,10.64.1.3-255.255.255.255", block4)
        self.assertIn("203.0.113.4,203.0.113.6-", block4)       # le serveur VPN reste joignable
        self.assertNotIn("127.0.0.1", block4.split("remoteip=")[1].split(",")[0])
        block6 = next(c for c in plan if "KS block IPv6" in c)
        self.assertIn("fc00::1,fc00::3-", block6)
        self.assertTrue(any("KS tunnel" in c and "localip=10.64.1.2,fc00::2" in c for c in plan))
        self.assertTrue(any("KS block LAN IPv4 UDP" in c and "remoteport=1-66,68-65535" in c for c in plan))

    def test_lan_allowed_but_not_its_dns(self):
        plan = [" ".join(c) for c in self.fw.killswitch_plan("vpn", endpoint="203.0.113.5:51820",
                                                             tunnel_address="10.64.1.2", allow_lan=True)]
        self.assertTrue(any("KS LAN" in c and "action=allow" in c for c in plan))
        self.assertTrue(any("KS block DNS LAN IPv4 UDP" in c and "remoteport=53" in c for c in plan))

    def test_hostname_endpoint_resolved_before_blocking(self):
        plan = [" ".join(c) for c in self.fw.killswitch_plan("vpn", endpoint="vpn.example.net:1194",
                                                             tunnel_address="10.8.0.2", vpn_kind="openvpn")]
        self.assertTrue(any("KS VPN endpoint" in c and "remoteip=198.51.100.7" in c and "protocol=any" in c for c in plan))

    def test_unknown_tunnel_address_refused(self):
        with self.assertRaises(ValueError):
            self.fw.killswitch_plan("vpn", endpoint="203.0.113.5:51820")

    def test_disable_without_backup_reenables_rules(self):
        self.fw.enable_killswitch("tor", tor_program=r"C:\Tor\tor.exe")
        self.fw.backup.unlink(missing_ok=True)
        self.cmds.clear()
        self.fw.disable_killswitch()
        flat = " ".join(" ".join(c) for c in self.cmds)
        self.assertIn("allowoutbound", flat)
        self.assertIn("Remove-NetFirewallRule", flat)
        self.assertIn("Enable-NetFirewallRule", flat)
        self.assertFalse(self.fw.disabled_list.exists())

    def test_marker_from_old_version_is_flagged(self):
        self.fw.marker.write_text('{"mode": "vpn"}', encoding="utf-8")
        self.assertTrue(self.fw.killswitch_outdated())

    def test_app_firewall_directions(self):
        self.fw.block_program(r"C:\x\app.exe", "out")
        self.fw.block_program(r"C:\x\jeu.exe", "both")
        flat = [" ".join(c) for c in self.cmds]
        self.assertTrue(any("Block app.exe " in c and "dir=out" in c for c in flat))
        self.assertFalse(any("Block app.exe (in)" in c for c in flat))
        self.assertTrue(any("Block jeu.exe (in)" in c and "dir=in" in c for c in flat))
        with self.assertRaises(ValueError):
            self.fw.block_program(r"C:\x\app.exe", "sideways")

    def test_app_rules_listing_and_toggle(self):
        self.fw.run = lambda cmd: (0, (
            "Nom de la règle : SecuritySuiteAIO Block app.exe\nActivé : Oui\nProgramme : C:\\x\\app.exe\n"
            "Nom de la règle : SecuritySuiteAIO Block app.exe (in)\nActivé : Non\nProgramme : C:\\x\\app.exe\n"
            "Nom de la règle : SecuritySuiteAIO Block jeu.exe\nActivé : Oui\nProgramme : C:\\x\\jeu.exe\n"
            "Nom de la règle : SecuritySuiteAIO KS loopback\nActivé : Oui\nProgramme : Tous\n"))
        rules = self.fw.app_rules()
        self.assertEqual([r["program"] for r in rules], [r"C:\x\app.exe", r"C:\x\jeu.exe"])  # pas la règle KS
        self.assertEqual(rules[0]["directions"], {"out": True, "in": False})
        self.assertEqual(self.fw.blocked_programs(), [r"C:\x\app.exe", r"C:\x\jeu.exe"])
        seen = []
        self.fw.run = lambda cmd: (seen.append(" ".join(cmd)), (0, ""))[1]
        self.fw.set_program_enabled(r"C:\x\app.exe", "in", False)
        self.assertTrue(any("set rule" in c and "Block app.exe (in)" in c and "enable=no" in c for c in seen))

    def test_list_rules_parses_real_firewall(self):
        sample = ('[{"DisplayName":"Core Networking - DNS","Direction":"Outbound","Action":"Allow",'
                  '"Enabled":"True","Profile":"Any"},'
                  '{"DisplayName":"Block Teredo","Direction":"Inbound","Action":"Block",'
                  '"Enabled":"False","Profile":"Public"}]')
        self.fw.run = lambda cmd: (0, sample)
        rules = self.fw.list_rules()
        self.assertEqual([r["name"] for r in rules], ["Block Teredo", "Core Networking - DNS"])  # trié par nom
        self.assertEqual((rules[0]["direction"], rules[0]["action"], rules[0]["enabled"]), ("in", "block", False))
        self.assertEqual((rules[1]["direction"], rules[1]["action"], rules[1]["enabled"]), ("out", "allow", True))

    def test_parse_rules_handles_single_and_empty(self):
        from secsuite.network.firewall import parse_rules
        self.assertEqual(parse_rules(""), [])
        self.assertEqual(parse_rules("not json"), [])
        one = parse_rules('{"DisplayName":"X","Direction":"Inbound","Action":"Allow","Enabled":"True","Profile":"Domain"}')
        self.assertEqual(len(one), 1)
        self.assertEqual(one[0]["profile"], "Domain")

    def test_parse_rules_includes_unique_id(self):
        from secsuite.network.firewall import parse_rules
        r = parse_rules('{"Name":"{GUID-1}","DisplayName":"X","Direction":"Inbound","Action":"Allow",'
                        '"Enabled":"True","Profile":"Any"}')
        self.assertEqual(r[0]["id"], "{GUID-1}")

    def test_rule_action_builds_command_and_validates(self):
        from secsuite.network.firewall import FirewallError
        seen = []
        self.fw.run = lambda cmd: (seen.append(" ".join(cmd)), (0, ""))[1]
        self.fw.rule_action("{abc-123}", "disable")
        self.assertTrue(any("Disable-NetFirewallRule" in c and "{abc-123}" in c for c in seen))
        with self.assertRaises(ValueError):
            self.fw.rule_action("{x}", "nuke")             # action hors liste
        with self.assertRaises(ValueError):
            self.fw.rule_action("bad\nname", "disable")     # saut de ligne refusé
        self.fw.run = lambda cmd: (1, "Accès refusé")
        with self.assertRaises(FirewallError):
            self.fw.rule_action("{x}", "delete")


class HelperTests(unittest.TestCase):
    def test_ip_complement(self):
        self.assertEqual(ip_complement(["10.0.0.0/8"], 4), ["0.0.0.0-9.255.255.255", "11.0.0.0-255.255.255.255"])
        self.assertEqual(ip_complement([], 4), ["0.0.0.0-255.255.255.255"])
        self.assertEqual(ip_complement(["0.0.0.0/0"], 4), [])

    def test_split_endpoint(self):
        self.assertEqual(split_endpoint("[2001:db8::1]:51820"), ("2001:db8::1", "51820"))
        self.assertEqual(split_endpoint("1.2.3.4:443"), ("1.2.3.4", "443"))
        self.assertEqual(split_endpoint("2001:db8::1"), ("2001:db8::1", ""))


class LeakTestTests(unittest.TestCase):
    def test_leak_detected_from_physical_address(self):
        rep = run_leak_test(["10.2.0.2"], addresses=lambda ex: ["192.168.1.132"],
                            tcp=lambda src, h, p: (src == "192.168.1.132", ""), dns=lambda src: (False, ""))
        self.assertEqual(rep.verdict()[0], "danger")
        self.assertEqual(len(rep.leaks), 2)

    def test_sealed(self):
        rep = run_leak_test([], addresses=lambda ex: ["192.168.1.132"], tcp=lambda src, h, p: (src == "", ""),
                            dns=lambda src: (False, ""))
        self.assertEqual(rep.verdict()[0], "ok")
        self.assertTrue(rep.internet_ok)
        self.assertEqual(LeakReport().verdict()[0], "warn")


if __name__ == "__main__":
    unittest.main()


class NetshSyntaxRegressionTests(unittest.TestCase):
    """netsh refuse « ::1 » (« adresse IP ou mot clé non valide ») : aucune règle ne doit la contenir."""

    def test_no_ipv6_loopback_in_rules(self):
        fw = Firewall(lambda c: (0, ""), Path(tempfile.mkdtemp()), resolver=lambda h: ["198.51.100.7"])
        for mode, kw in (("vpn", dict(endpoint="203.0.113.5:51820", tunnel_address="10.2.0.2,2a07:b944::2:2")),
                         ("tor", dict(tor_program="C:/Tor/tor.exe"))):
            for lan in (True, False):
                for cmd in fw.killswitch_plan(mode, allow_lan=lan, **kw):
                    for arg in cmd:
                        if arg.startswith(("remoteip=", "localip=")):
                            self.assertNotIn("::1", arg.split("=", 1)[1].split(","), arg)

    def test_short_error_keeps_rule_and_first_line(self):
        from secsuite.network.firewall import short_error
        msg = short_error(["netsh", "advfirewall", "firewall", "add", "rule", "name=SecuritySuiteAIO KS loopback",
                           "remoteip=127.0.0.0/8,::1"],
                          "Une adresse IP ou un mot clé d'adresse non valide a été spécifié.\n\nUtilisation : add rule name=…")
        self.assertIn("SecuritySuiteAIO KS loopback", msg)
        self.assertIn("non valide", msg)
        self.assertNotIn("Utilisation", msg)
        self.assertIn("remoteip=127.0.0.0/8,::1", msg)


class ActivationInProgressTests(unittest.TestCase):
    """Régression : pendant les ~20 s de suspension des règles, le kill switch était pris pour une ancienne version."""

    def test_not_flagged_outdated_while_activating(self):
        seen = []
        tmp = Path(tempfile.mkdtemp())
        fw = None

        def runner(cmd):
            if "Disable-NetFirewallRule" in " ".join(cmd):
                seen.append(fw.killswitch_outdated())   # état vu par l'interface PENDANT la suspension
                return 0, "rule1\n"
            return 0, ""
        fw = Firewall(runner, tmp, resolver=lambda h: ["198.51.100.7"])
        fw.enable_killswitch("vpn", endpoint="203.0.113.5:51820", tunnel_address="10.2.0.2")
        self.assertEqual(seen, [False])
        self.assertFalse(fw.killswitch_outdated())


class KillSwitchRobustnessTests(unittest.TestCase):
    """Phases du témoin, reprise après interruption, repli de désactivation, tunnel sans adresse."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.cmds, self.fail_on, self.phases = [], set(), []
        self.rules_left = False
        self.fw = None

        def runner(cmd):
            flat = " ".join(cmd)
            self.cmds.append(flat)
            ks = self.fw.killswitch_active() if self.fw else None
            if ks:
                self.phases.append(ks.get("phase"))
            if any(f in flat for f in self.fail_on):
                return 1, "Accès refusé"
            if "show rule" in flat:
                return (0, "Nom de la règle : SecuritySuiteAIO KS loopback") if self.rules_left else (1, "Aucune règle")
            if "Disable-NetFirewallRule" in flat:
                return 0, "r1\nr2\n"
            if "advfirewall export" in flat:
                self.fw.backup.write_bytes(b"x")
            return 0, ""
        self.fw = Firewall(runner, self.tmp, resolver=lambda h: ["198.51.100.7"])
        self.kw = dict(endpoint="203.0.113.5:51820", tunnel_address="10.2.0.2", vpn_kind="wireguard")

    def test_phases_progress_and_end_active(self):
        self.fw.enable_killswitch("vpn", **self.kw)
        self.assertEqual(self.phases[0], "backup")
        self.assertIn("suspend", self.phases)
        self.assertIn("rules", self.phases)
        state, ks = self.fw.killswitch_state()
        self.assertEqual(state, "active")
        self.assertEqual(ks["suspended"], 2)
        self.assertNotIn("step", ks)

    def test_state_activating_then_interrupted(self):
        import json
        import time
        self.fw.marker.write_text(json.dumps({"mode": "vpn", "version": 2, "phase": "suspend",
                                              "updated": time.time()}), encoding="utf-8")
        self.assertEqual(self.fw.killswitch_state()[0], "activating")
        self.assertEqual(self.fw.killswitch_state(now=time.time() + 600)[0], "interrupted")

    def test_marker_without_phase_is_active_legacy(self):
        self.fw.marker.write_text('{"mode": "vpn", "version": 2}', encoding="utf-8")
        self.assertEqual(self.fw.killswitch_state()[0], "active")
        self.fw.marker.write_text('{"mode": "vpn"}', encoding="utf-8")
        self.assertEqual(self.fw.killswitch_state()[0], "outdated")
        self.fw.marker.write_text('[1, 2]', encoding="utf-8")   # témoin corrompu
        self.assertEqual(self.fw.killswitch_state()[0], "off")

    def test_leftover_rules_removed_before_backup(self):
        self.rules_left = True
        self.fw.enable_killswitch("vpn", **self.kw)
        remove = next(i for i, c in enumerate(self.cmds) if "Remove-NetFirewallRule" in c)
        export = next(i for i, c in enumerate(self.cmds) if "advfirewall export" in c)
        self.assertLess(remove, export)

    def test_import_failure_falls_back_to_manual_cleanup(self):
        self.fw.enable_killswitch("vpn", **self.kw)
        self.fail_on = {"advfirewall import"}
        warnings = self.fw.disable_killswitch()
        self.assertEqual(len(warnings), 1)
        joined = " ".join(self.cmds)
        self.assertIn("allowoutbound", joined)
        self.assertIn("Enable-NetFirewallRule", joined)
        self.assertEqual(self.fw.killswitch_state()[0], "off")

    def test_failed_disable_keeps_marker_and_flags_error(self):
        self.fw.enable_killswitch("vpn", **self.kw)
        self.fw.backup.unlink(missing_ok=True)
        self.fail_on = {"allowoutbound"}
        with self.assertRaises(FirewallError):
            self.fw.disable_killswitch()
        state, ks = self.fw.killswitch_state()
        self.assertEqual(state, "active")
        self.assertEqual(ks.get("last_error"), "disable")

    def test_failed_rollback_reports_both_errors(self):
        self.fail_on = {"blockinbound,blockoutbound", "advfirewall import", "allowoutbound"}
        with self.assertRaises(FirewallError) as ctx:
            self.fw.enable_killswitch("vpn", **self.kw)
        self.assertIn("\n", str(ctx.exception))
        self.assertIsNotNone(self.fw.killswitch_active())   # état incertain : le témoin reste pour réessayer

    def test_unknown_or_unusable_tunnel_address(self):
        from secsuite.network.firewall import TunnelAddressUnknown
        for bad in ("", "0.0.0.0", "127.0.0.1", "fe80::1", "::"):
            with self.assertRaises(TunnelAddressUnknown, msg=bad):
                self.fw.killswitch_plan("vpn", endpoint="203.0.113.5:51820", tunnel_address=bad)
        self.assertTrue(issubclass(TunnelAddressUnknown, ValueError))   # compatibilité des appelants existants

    def test_wait_for_tunnel(self):
        from secsuite.network.firewall import wait_for_tunnel
        answers = iter([[], ["fe80::5"], ["10.8.0.6", "fe80::5"]])
        t = [0.0]

        def sleep(s):
            t[0] += s
        self.assertEqual(wait_for_tunnel(lambda: next(answers), timeout=10, sleep=sleep, clock=lambda: t[0]),
                         ["10.8.0.6"])
        t[0] = 0.0
        self.assertEqual(wait_for_tunnel(lambda: [], timeout=3, sleep=sleep, clock=lambda: t[0]), [])

    def test_suspension_is_a_single_cim_call(self):
        from secsuite.network.firewall import DISABLE_ALLOW_RULES
        self.assertIn("Disable-NetFirewallRule -InputObject $r", DISABLE_ALLOW_RULES[-1])
        self.assertNotIn("| Disable-NetFirewallRule", DISABLE_ALLOW_RULES[-1])


class LeakTestIPv6Tests(unittest.TestCase):
    def test_ipv6_source_is_probed_against_ipv6_targets(self):
        seen = []

        def tcp(src, host, port):
            seen.append((src, host))
            return src == "2a01:cb00::42", ""
        rep = run_leak_test([], addresses=lambda ex: ["192.168.1.10", "2a01:cb00::42"], tcp=tcp,
                            dns=lambda src: (False, ""))
        self.assertTrue(all((":" in s) == (":" in h) for s, h in seen if s))
        self.assertEqual(rep.leak_families, [6])
        state, msg = rep.verdict()
        self.assertEqual(state, "danger")
        self.assertIn("IPv6", msg)
        self.assertEqual(rep.tested_families(), [4, 6])

    def test_default_route_probes_both_families(self):
        rep = run_leak_test([], addresses=lambda ex: [], tcp=lambda s, h, p: (":" in h, ""),
                            dns=lambda s: (False, ""))
        self.assertEqual(sorted(p.family for p in rep.default_route), [4, 6])
        self.assertTrue(rep.internet_ok)

    def test_crashing_probe_does_not_abort(self):
        def tcp(src, host, port):
            raise RuntimeError("boom")
        rep = run_leak_test([], addresses=lambda ex: ["192.168.1.10"], tcp=tcp, dns=lambda s: (True, ""))
        self.assertEqual(len(rep.leaks), 1)   # seule la sonde DNS a abouti
        self.assertEqual(rep.physical[0].detail, "RuntimeError")

    def test_transition_tunnels_are_not_vpn(self):
        from secsuite.network.leaktest import _testable, is_transition_interface, is_tunnel_interface
        self.assertFalse(is_tunnel_interface("Teredo Tunneling Pseudo-Interface"))
        self.assertTrue(is_transition_interface("Teredo Tunneling Pseudo-Interface"))
        self.assertFalse(is_tunnel_interface("isatap.{1234}"))
        self.assertTrue(is_tunnel_interface("WireGuard Tunnel"))
        self.assertTrue(is_tunnel_interface("OpenVPN Data Channel Offload"))
        self.assertTrue(_testable("2a01:cb00::42"))
        self.assertTrue(_testable("2001:0:53aa:64c::1"))      # Teredo : sort par la carte physique
        self.assertFalse(_testable("fd12:3456::1"))           # ULA : jamais routée sur Internet
        self.assertFalse(_testable("fe80::1"))
        self.assertTrue(_testable("192.168.1.10"))
