"""Surveillance d'un programme : suivi des processus (fournisseur factice) et rapport réseau (paquets forgés)."""

import unittest

from secsuite.network.capture.dissect import LINKTYPE_RAW
from secsuite.network.capture.pcapfile import Frame
from secsuite.network.capture.session import CaptureSession, PortMap
from secsuite.network.capture.watch import ProgramWatch, associated_program
from test_capture import LOCAL, client_hello, dns_response, ipv4, tcp, udp

APP = r"C:\Apps\Suspect\suspect.exe"


class Procs:
    def __init__(self):
        self.rows = [(1, 0, "explorer.exe", r"C:\Windows\explorer.exe", 1.0)]

    def __call__(self):
        return list(self.rows)


class TrackingTests(unittest.TestCase):
    def test_target_children_and_end(self):
        procs = Procs()
        w = ProgramWatch(APP, provider=procs)
        w.refresh()
        self.assertEqual(w.pids, set())
        procs.rows += [(100, 1, "suspect.exe", APP, 10.0), (101, 100, "cmd.exe", r"C:\Windows\cmd.exe", 11.0),
                       (102, 101, "curl.exe", r"C:\Windows\curl.exe", 12.0),     # petit-enfant, même passe
                       (200, 1, "notepad.exe", r"C:\Windows\notepad.exe", 13.0)]
        w.refresh()
        self.assertEqual(w.pids, {100, 101, 102})
        procs.rows = [r for r in procs.rows if r[0] != 101]
        w.refresh()
        self.assertIsNotNone(w.procs[101].ended)
        self.assertEqual({p.pid for p in w.running()}, {100, 102})

    def test_launched_pid_and_reused_ppid_ignored(self):
        procs = Procs()
        procs.rows += [(300, 1, "viewer.exe", r"C:\Other\viewer.exe", 20.0),
                       (301, 300, "old.exe", r"C:\x\old.exe", 5.0)]   # créé AVANT son « parent » : PID réutilisé
        w = ProgramWatch(r"C:\docs\facture.pdf", launched_pid=300, provider=procs)
        w.refresh()
        self.assertEqual(w.pids, {300})


class ReportTests(unittest.TestCase):
    def test_endpoints_names_and_related_dns(self):
        pm = PortMap(lambda: [])
        s = CaptureSession({LOCAL}, pm)
        procs = Procs()
        procs.rows.append((100, 1, "suspect.exe", APP, 10.0))
        w = ProgramWatch(APP, provider=procs)
        w.refresh()
        REMOTE = "203.0.113.9"
        dns = s.add(Frame(1.0, ipv4("1.1.1.1", LOCAL, 17, udp(53, 50000, dns_response("evil.example", REMOTE))), LINKTYPE_RAW))
        other_dns = s.add(Frame(1.1, ipv4("1.1.1.1", LOCAL, 17, udp(53, 50001, dns_response("news.example", "198.51.100.1"))), LINKTYPE_RAW))
        pm.table = {("tcp", 51000): (100, "suspect.exe")}
        up = s.add(Frame(2.0, ipv4(LOCAL, REMOTE, 6, tcp(51000, 443, payload=client_hello("c2.evil.example"))), LINKTYPE_RAW))
        down = s.add(Frame(2.1, ipv4(REMOTE, LOCAL, 6, tcp(443, 51000, payload=b"x" * 50)), LINKTYPE_RAW))
        pm.table = {("tcp", 52000): (999, "chrome.exe")}
        foreign = s.add(Frame(3.0, ipv4(LOCAL, "198.51.100.1", 6, tcp(52000, 443)), LINKTYPE_RAW))
        w.update(s.snapshot())
        self.assertEqual((w.packets, len(w.endpoints)), (2, 1))
        ep = next(iter(w.endpoints.values()))
        self.assertEqual((ep.ip, ep.port), (REMOTE, 443))
        self.assertEqual(ep.names, {"c2.evil.example", "evil.example"})
        self.assertGreater(w.bytes_down, 0)
        self.assertTrue(w.matches(up) and w.matches(down) and w.matches(dns))
        self.assertFalse(w.matches(foreign) or w.matches(other_dns))
        self.assertEqual(w.related_dns(), [dns])
        self.assertTrue(any("c2.evil.example" in line for line in w.summary_lines()))

    def test_first_packets_attributed_after_the_fact(self):
        pm = PortMap(lambda: [])
        s = CaptureSession({LOCAL}, pm)
        syn = s.add(Frame(1.0, ipv4(LOCAL, "203.0.113.9", 6, tcp(51000, 443, flags=0x02)), LINKTYPE_RAW))
        self.assertIsNone(syn.pid)                   # Windows ne liste pas encore la connexion
        pm.table = {("tcp", 51000): (100, "suspect.exe")}
        s.add(Frame(1.1, ipv4(LOCAL, "203.0.113.9", 6, tcp(51000, 443, payload=b"hi")), LINKTYPE_RAW))
        self.assertEqual((syn.pid, syn.process), (100, "suspect.exe"))

    def test_associated_program_of_exe_is_itself(self):
        self.assertEqual(associated_program(APP), APP)


if __name__ == "__main__":
    unittest.main()


class BehaviourAlertTests(unittest.TestCase):
    def test_cookie_file_opened_and_exfil_destination(self):
        procs = Procs()
        procs.rows.append((100, 1, "suspect.exe", APP, 10.0))
        files = {100: [r"C:\Users\u\AppData\Local\Google\Chrome\User Data\Default\Network\Cookies",
                       r"C:\Users\u\AppData\Local\Temp\x.tmp"]}
        w = ProgramWatch(APP, provider=procs, files_provider=lambda pid: files.get(pid, []))
        w.refresh()
        w.refresh()  # pas de doublon
        self.assertEqual([(sev, "cookies" in text) for _, sev, text in w.alerts], [("high", True)])
        pm = PortMap(lambda: [])
        s = CaptureSession({LOCAL}, pm)
        pm.table = {("tcp", 51000): (100, "suspect.exe")}
        s.add(Frame(1.0, ipv4(LOCAL, "162.159.135.232", 6, tcp(51000, 443, payload=client_hello("discord.com"))), LINKTYPE_RAW))
        w.update(s.snapshot())
        self.assertTrue(any("discord.com" in text for _, _, text in w.alerts))
        self.assertEqual(len(w.alerts), 2)
