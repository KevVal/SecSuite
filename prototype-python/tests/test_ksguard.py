"""Kill switch automatique : machine à états (sonde, horloge et actions simulées ; pare-feu jamais touché)."""

import unittest

from secsuite.network.ksguard import KillSwitchGuard, VpnHealth

HEALTHY = VpnHealth(service=True, iface_up=True, via_tunnel=True, handshake_age=20)


class Rig:
    def __init__(self):
        self.t = 0.0
        self.health = VpnHealth()
        self.actions = []
        self.g = KillSwitchGuard(lambda: self.health, lambda r: self.actions.append(("engage", r)),
                                 lambda r: self.actions.append(("release", r)), grace=4, restore_after=8,
                                 clock=lambda: self.t)

    def run(self, seconds, health=None, step=2):
        if health is not None:
            self.health = health
        for _ in range(int(seconds / step)):
            self.t += step
            self.g.tick()


class GuardTests(unittest.TestCase):
    def test_waits_for_vpn_then_trips_on_drop_and_restores(self):
        r = Rig()
        r.g.arm()
        r.run(10)                                   # VPN pas encore connecté : rien ne se passe
        self.assertEqual((r.g.state, r.actions), ("waiting", []))
        r.run(4, HEALTHY)
        self.assertEqual(r.g.state, "armed")
        r.run(2, VpnHealth(service=False))          # micro-coupure < délai de grâce : pas de blocage
        r.run(2, HEALTHY)
        self.assertEqual(r.actions, [])
        r.run(6, VpnHealth(service=False))          # vraie coupure
        self.assertEqual(r.g.state, "tripped")
        self.assertEqual(r.actions[0][0], "engage")
        self.assertIn("VPN", r.actions[0][1])
        r.run(10, HEALTHY)                          # VPN revenu : Internet rétabli automatiquement
        self.assertEqual(r.g.state, "armed")
        self.assertEqual([a[0] for a in r.actions], ["engage", "release"])

    def test_leak_and_dead_tunnel_are_detected(self):
        leak = VpnHealth(service=True, iface_up=True, via_tunnel=False, best_iface="Wi-Fi")
        self.assertIn("Wi-Fi", leak.problem)
        dead = VpnHealth(service=True, iface_up=True, via_tunnel=True, handshake_age=600)
        self.assertIn("600", dead.problem)
        r = Rig()
        r.g.arm()
        r.run(2, HEALTHY)
        r.run(6, leak)
        self.assertEqual(r.g.state, "tripped")

    def test_voluntary_disconnect_does_not_block(self):
        r = Rig()
        r.g.arm()
        r.run(2, HEALTHY)
        r.g.expected_disconnect()
        r.run(20, VpnHealth(service=False))
        self.assertEqual((r.g.state, r.actions), ("waiting", []))

    def test_external_trip_and_disarm_restores(self):
        r = Rig()
        r.g.arm()
        r.run(2, HEALTHY)
        r.g.trip("Usurpation ARP")
        self.assertEqual(r.actions, [("engage", "Usurpation ARP")])
        r.g.auto_restore = False
        r.run(30, HEALTHY)                          # sans rétablissement auto : reste bloqué
        self.assertEqual(r.g.state, "tripped")
        r.g.disarm()
        self.assertEqual(r.actions[-1][0], "release")
        self.assertEqual(r.g.state, "off")

    def test_failing_probe_changes_nothing(self):
        r = Rig()
        r.g.probe = lambda: (_ for _ in ()).throw(OSError("sc.exe indisponible"))
        r.g.arm()
        r.run(10)
        self.assertEqual((r.g.state, r.actions), ("waiting", []))


if __name__ == "__main__":
    unittest.main()
