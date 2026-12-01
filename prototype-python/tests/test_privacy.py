"""Confidentialité : lecture du magasin de consentement webcam/micro, blocage (registre factice), détection
de keyloggers (PE fabriqués). Ne lit/écrit jamais le vrai registre (lecteurs/écrivains injectés)."""

import struct
import unittest

from secsuite.privacy import consent, devices, hardware, keyloggers


def ft(epoch: float) -> int:
    return int((epoch + 11_644_473_600) * 1e7)


class DeviceStoreTests(unittest.TestCase):
    def setUp(self):
        base = devices.CONSENT_BASE + r"\webcam"
        self.store = {
            base: ({}, ["Microsoft.WindowsCamera_8wekyb3d8bbwe", "ZoomApp_abc", "NonPackaged"]),
            base + r"\Microsoft.WindowsCamera_8wekyb3d8bbwe": ({"Value": "Allow", "LastUsedTimeStart": ft(1000),
                                                                "LastUsedTimeStop": ft(1100)}, []),
            base + r"\ZoomApp_abc": ({"Value": "Allow", "LastUsedTimeStart": ft(5000), "LastUsedTimeStop": 0}, []),
            base + r"\NonPackaged": ({}, ["C:#Program Files#SpyTool#spy.exe"]),
            base + r"\NonPackaged\C:#Program Files#SpyTool#spy.exe": ({"Value": "Deny", "LastUsedTimeStart": ft(200),
                                                                      "LastUsedTimeStop": ft(300)}, []),
        }

    def read(self, path):
        return self.store.get(path, ({}, []))

    def test_filetime_and_decode(self):
        self.assertAlmostEqual(devices.filetime_to_epoch(ft(1234)), 1234, places=3)
        self.assertIsNone(devices.filetime_to_epoch(0))
        self.assertIsNone(devices.filetime_to_epoch(None))
        self.assertEqual(devices.decode_nonpackaged("C:#Program Files#x#y.exe"), r"C:\Program Files\x\y.exe")
        self.assertEqual(devices.display_name("Microsoft.WindowsCamera_8wekyb3d8bbwe", True), "WindowsCamera")
        self.assertEqual(devices.display_name("C:#a#spy.exe", False), "spy.exe")

    def test_read_access_lists_packaged_and_nonpackaged(self):
        rows = devices.read_access("webcam", read=self.read)
        ids = [r.display for r in rows]
        self.assertIn("WindowsCamera", ids)
        self.assertIn("spy.exe", ids)
        zoom = next(r for r in rows if r.display == "ZoomApp")
        self.assertTrue(zoom.in_use)                       # LastUsedTimeStop == 0
        self.assertFalse(next(r for r in rows if r.display == "WindowsCamera").in_use)
        self.assertEqual(rows[0].display, "ZoomApp")        # en cours d'utilisation → en tête
        spy = next(r for r in rows if r.display == "spy.exe")
        self.assertEqual((spy.value, spy.packaged), ("Deny", False))

    def test_used_only(self):
        self.store[devices.CONSENT_BASE + r"\webcam\ZoomApp_abc"][0].update({"LastUsedTimeStart": 0})
        used = devices.read_access("webcam", read=self.read, used_only=True)
        self.assertTrue(all(a.last_start is not None for a in used))


class HardwareTests(unittest.TestCase):
    CAM = ('[{"InstanceId":"USB\\\\VID_5986&PID_212B&MI_00\\\\x","FriendlyName":"Integrated Camera","Status":"OK",'
           '"Class":"Camera"}]')
    MICS = ('[{"InstanceId":"SWD\\\\MMDEVAPI\\\\{0.0.1.00000000}.{abc}","FriendlyName":"Microphone","Status":"OK"},'
            '{"InstanceId":"SWD\\\\MMDEVAPI\\\\{0.0.0.00000000}.{def}","FriendlyName":"Haut-parleurs","Status":"OK"}]')

    def runner(self, listing):
        self.cmds = []

        def run(cmd):
            self.cmds.append(" ".join(cmd))
            if "Get-PnpDevice" in " ".join(cmd):
                return 0, listing
            return 0, ""
        return run

    def test_parse_filters_capture_mic_only(self):
        mics = hardware.parse_devices(self.MICS, "microphone")
        self.assertEqual([m.name for m in mics], ["Microphone"])   # haut-parleurs (0.0.0) écartés
        cams = hardware.parse_devices(self.CAM, "webcam")
        self.assertEqual(cams[0].name, "Integrated Camera")
        self.assertTrue(cams[0].enabled)
        self.assertFalse(hardware.parse_devices('[{"InstanceId":"x","Status":"Disabled"}]', "webcam")[0].enabled)

    def test_disable_validates_then_runs(self):
        run = self.runner(self.CAM)
        iid = r"USB\VID_5986&PID_212B&MI_00\x"
        hardware.set_enabled("webcam", iid, False, run=run)
        self.assertTrue(any("Disable-PnpDevice" in c and "Integrated" not in c for c in self.cmds))
        self.assertTrue(any("Disable-PnpDevice -InstanceId" in c for c in self.cmds))

    def test_unknown_instance_refused(self):
        with self.assertRaises(ValueError):
            hardware.set_enabled("webcam", r"USB\OTHER\999", False, run=self.runner(self.CAM))

    def test_mic_disable_uses_policyconfig(self):
        guid = "{5B8F4581-97E4-4389-86CE-70E114A52716}"
        cap = lambda: [(guid, 1, "Microphone (Realtek)")]   # micro actif
        iid = r"SWD\MMDEVAPI\{0.0.1.00000000}." + guid
        calls = []
        hardware.set_enabled("microphone", iid, False, read_capture=cap,
                             set_visibility=lambda eid, vis: calls.append((eid, vis)))
        # IPolicyConfig reçoit l'ID d'endpoint SANS le préfixe PnP, et visible=False
        self.assertEqual(calls, [("{0.0.1.00000000}." + guid, False)])

    def test_mic_list_from_registry_includes_disabled(self):
        g_on = "{5B8F4581-97E4-4389-86CE-70E114A52716}"
        g_off = "{B0600221-D47B-4494-9208-13E4AB6EB057}"
        g_gone = "{8A61DC22-AB7A-48E6-B07D-B654C69EC8AA}"
        cap = lambda: [(g_on, 0x1, "Micro actif"),
                       (g_off, 0x10000002, "Micro désactivé"),   # bit DISABLED + bits hauts
                       (g_gone, 0x8, "Micro débranché")]          # débranché : écarté
        devs = hardware.list_devices("microphone", read_capture=cap)
        by = {d.name: d for d in devs}
        self.assertEqual(set(by), {"Micro actif", "Micro désactivé"})   # débranché absent
        self.assertTrue(by["Micro actif"].enabled)
        self.assertFalse(by["Micro désactivé"].enabled)               # 0x10000002 reconnu désactivé (masque)
        # un micro DÉSACTIVÉ reste trouvable → la RÉACTIVATION ne lève pas « introuvable »
        iid_off = r"SWD\MMDEVAPI\{0.0.1.00000000}." + g_off
        self.assertTrue(hardware.valid_instance("microphone", iid_off, read_capture=cap))
        calls = []
        hardware.set_enabled("microphone", iid_off, True, read_capture=cap,
                             set_visibility=lambda e, v: calls.append((e, v)))
        self.assertEqual(calls, [("{0.0.1.00000000}." + g_off, True)])   # réactivation

    def test_endpoint_guid_extraction(self):
        self.assertEqual(hardware._endpoint_guid(r"SWD\MMDEVAPI\{0.0.1.0}.{5B8F4581-97E4-4389-86CE-70E114A52716}"),
                         "{5B8F4581-97E4-4389-86CE-70E114A52716}")
        self.assertIsNone(hardware._endpoint_guid(r"SWD\MMDEVAPI\{0.0.1.0}.{abc}"))   # trop court

    def test_endpoint_id_strips_prefix(self):
        g = "{5B8F4581-97E4-4389-86CE-70E114A52716}"
        self.assertEqual(hardware._endpoint_id(r"SWD\MMDEVAPI\{0.0.1.00000000}." + g), "{0.0.1.00000000}." + g)
        self.assertIsNone(hardware._endpoint_id(r"SWD\MMDEVAPI\{0.0.0.00000000}." + g))   # lecture (haut-parleur)
        self.assertIsNone(hardware._endpoint_id(r"USB\VID_1&PID_2\x"))                    # pas un endpoint audio

    def test_unknown_kind(self):
        with self.assertRaises(ValueError):
            hardware.list_query("speaker")

    def test_camera_in_use_from_frameserver(self):
        import unittest.mock as mock
        for state, expected in ((True, True), (False, False), (None, False)):
            with mock.patch.object(hardware, "service_running", return_value=state):
                self.assertEqual(hardware.camera_in_use(), expected)


class ConsentTests(unittest.TestCase):
    def setUp(self):
        self.written = []

    def write(self, path, name, value):
        self.written.append((path, name, value))

    def test_global_block_and_allow(self):
        self.assertEqual(consent.set_global_access("webcam", False, write=self.write), "Deny")
        self.assertEqual(self.written[-1], (devices.CONSENT_BASE + r"\webcam", "Value", "Deny"))
        self.assertEqual(consent.set_global_access("microphone", True, write=self.write), "Allow")

    def test_app_block_packaged_and_nonpackaged(self):
        consent.set_app_access("webcam", "Zoom_abc", False, packaged=True, write=self.write)
        self.assertEqual(self.written[-1][0], devices.CONSENT_BASE + r"\webcam\Zoom_abc")
        consent.set_app_access("microphone", "spy.exe", False, packaged=False, write=self.write)
        self.assertIn("NonPackaged", self.written[-1][0])

    def test_guards(self):
        with self.assertRaises(consent.ConsentError):
            consent.set_global_access("camera", False, write=self.write)      # type inconnu
        with self.assertRaises(consent.ConsentError):
            consent.set_app_access("webcam", r"a\b", False, write=self.write)  # id invalide
        self.assertEqual(consent.global_value("webcam", read=lambda p, n: None), "Prompt")


class FakePE:
    def __init__(self, funcs):
        self.funcs = {f.lower() for f in funcs}

    def imported(self, *names):
        return {n for n in names if n.lower() in self.funcs}


class KeyloggerTests(unittest.TestCase):
    """parse_pe est simulé : on contrôle les imports sans forger d'octets PE."""

    PROFILES = {
        "key": ["SetWindowsHookExW", "GetForegroundWindow", "GetWindowTextW", "CreateFileW"],
        "benign": ["CreateFileW", "RegOpenKeyExW"],
        "partial": ["GetAsyncKeyState", "CreateFileW"],   # lit le clavier mais pas la fenêtre active
    }

    def setUp(self):
        import unittest.mock as mock
        # read_bytes renvoie une étiquette ; parse_pe simulé la transforme en imports
        self.patch = mock.patch.object(keyloggers, "parse_pe",
                                       lambda data: FakePE(self.PROFILES.get(data.decode(), [])))
        self.patch.start()

    def tearDown(self):
        self.patch.stop()

    def reader(self, mapping):
        return lambda path: mapping[path].encode()

    def test_inspect_detects_combo_only(self):
        self.assertIsNotNone(keyloggers.inspect_exe("k.exe", self.reader({"k.exe": "key"}), signer=lambda p: "unsigned"))
        self.assertIsNone(keyloggers.inspect_exe("b.exe", self.reader({"b.exe": "benign"}), signer=lambda p: "unsigned"))
        self.assertIsNone(keyloggers.inspect_exe("p.exe", self.reader({"p.exe": "partial"}), signer=lambda p: "unsigned"))

    def test_signature_lowers_severity(self):
        sev, apis, signed = keyloggers.inspect_exe("k.exe", self.reader({"k.exe": "key"}), signer=lambda p: "valid")
        self.assertEqual((sev, signed), ("medium", "valid"))
        self.assertIn("SetWindowsHookExW", apis)

    def test_scan_processes(self):
        mapping = {r"C:\spy.exe": "key", r"C:\ok.exe": "benign"}
        procs = [(10, "spy.exe", r"C:\spy.exe"), (11, "ok.exe", r"C:\ok.exe"),
                 (12, "spy2.exe", r"C:\spy.exe"), (0, "idle", "")]
        prog = []
        suspects = keyloggers.scan_processes(procs, read_bytes=self.reader(mapping), signer=lambda p: "unsigned",
                                             on_progress=lambda i, n: prog.append((i, n)))
        self.assertEqual({s.pid for s in suspects}, {10, 12})     # même exe, deux processus
        self.assertEqual(suspects[0].severity, "high")
        self.assertEqual(prog[-1], (4, 4))


if __name__ == "__main__":
    unittest.main()
