"""Mon PC : classement des capteurs par composant, métriques épinglables, configuration de l'overlay."""

import unittest

from secsuite import i18n
from secsuite.pcinfo import components as C

i18n.set_language("fr")  # libellés attendus en français, quelle que soit la langue du système
from secsuite.pcinfo.sensors import Sensor

INV = {"cpu": [{"Name": "AMD Ryzen 7 5800H with Radeon Graphics"}], "gpu": [{"Name": "NVIDIA GeForce RTX 3060"}],
       "disks": [{"Model": "Samsung SSD 980 PRO 1TB"}]}


def S(group, name="x", kind="load", value=1.0, unit="%"):
    return Sensor(group, name, kind, value, unit)


class ClassifyTests(unittest.TestCase):
    def test_builtin_groups(self):
        for group, comp in (("CPU", "cpu"), ("Mémoire", "ram"), ("Disques", "disk"), ("Réseau", "net"),
                            ("GPU · GeForce GTX 1650", "gpu"), ("Batterie", "temp")):
            self.assertEqual(C.classify(S(group)), comp, group)

    def test_lhm_hardware_names(self):
        for group, comp in (("AMD Ryzen 7 5800H with Radeon Graphics", "cpu"),  # APU : CPU, pas GPU
                            ("AMD Radeon(TM) Graphics", "gpu"), ("Intel Core i7-9700K", "cpu"),
                            ("NVIDIA GeForce RTX 3060", "gpu"), ("Generic Memory", "ram"),
                            ("Samsung SSD 980 PRO 1TB", "disk"), ("Realtek PCIe GbE Family Controller", "net"),
                            ("ASUS ROG STRIX B550-F", "temp"), ("Nuvoton NCT6798D", "temp")):
            self.assertEqual(C.classify(S(group), INV), comp, group)

    def test_inventory_match_beats_keywords(self):
        inv = {"disks": [{"Model": "Acme Turbo 2000"}]}
        self.assertEqual(C.classify(S("Acme Turbo 2000"), inv), "disk")

    def test_temp_sheet_gathers_all_temperatures(self):
        sensors = [S("CPU", "Charge"), S("NVIDIA GeForce RTX 3060", "GPU Core", "temperature", 60, "°C"),
                   S("ASUS B550", "Fan #1", "fan", 900, "RPM")]
        names = [s.name for s in C.sensors_for("temp", sensors, INV)]
        self.assertEqual(names, ["Fan #1", "GPU Core"])
        self.assertEqual([s.name for s in C.sensors_for("gpu", sensors, INV)], ["GPU Core"])


class MetricTests(unittest.TestCase):
    SNAP = {"cpu_percent": 12.0, "cpu_mhz": 3600.0, "ram": (8 * 2**30, 16 * 2**30, 50.0), "gpu_percent": 30.0,
            "gpu_temp": 61.0, "net_down": 2048.0, "battery": (80, True),
            "sensors": [S("CPU", "Charge totale"), S("GPU · RTX", "VRAM utilisée", "data", 2048, "Mo"),
                        S("GPU · RTX", "VRAM totale", "data", 8192, "Mo")]}

    def test_quick_metrics(self):
        m = {x.id: x for x in C.metrics(self.SNAP)}
        self.assertEqual(m["cpu.load"].value, 12.0)
        self.assertAlmostEqual(m["cpu.clock"].value, 3.6)
        self.assertEqual(m["ram.load"].value, 50.0)
        self.assertAlmostEqual(m["ram.used"].value, 8.0)
        self.assertAlmostEqual(m["gpu.vram"].value, 2.0)
        self.assertEqual(m["gpu.vram"].maximum, 8.0)
        self.assertEqual(m["temp.max"].value, 61.0)
        self.assertIsNone(m["cpu.temp"].value)
        self.assertEqual(m["battery"].value, 80)
        self.assertIn("s:CPU|Charge totale|load", m)  # capteurs bruts aussi épinglables
        self.assertEqual(m["s:CPU|Charge totale|load"].component, "cpu")

    def test_same_name_different_kinds_do_not_collide(self):
        # LibreHardwareMonitor : « CPU Core #1 » existe en tension, fréquence et température
        snap = {"sensors": [S("Intel Core i5-10300H", "CPU Core #1", "voltage", 1.2, "V"),
                            S("Intel Core i5-10300H", "CPU Core #1", "clock", 4193.3, "MHz"),
                            S("Intel Core i5-10300H", "CPU Core #1", "temperature", 61, "°C")]}
        raw = [x for x in C.metrics(snap) if x.id.startswith("s:")]
        self.assertEqual(len({x.id for x in raw}), 3)
        self.assertEqual(sorted(x.label for x in raw),
                         ["CPU Core #1 (fréq.)", "CPU Core #1 (temp.)", "CPU Core #1 (tension)"])
        self.assertTrue(all(x.component == "cpu" for x in raw))

    def test_defaults_are_known_metrics(self):
        ids = {x.id for x in C.metrics({**self.SNAP, "cpu_temp": 50, "cpu_power": 20, "gpu_power": 90,
                                        "disk_read": 1, "disk_write": 1, "net_up": 1})}
        for comp, mids in C.DEFAULT_METRICS.items():
            self.assertTrue(set(mids) <= ids, comp)

    def test_fmt_value(self):
        self.assertEqual(C.fmt_value(None, "%"), "—")
        self.assertEqual(C.fmt_value(3.6, "GHz"), "3.60 GHz")
        self.assertEqual(C.fmt_value(55.0, "°C"), "55.0 °C")


class OverlayConfigTests(unittest.TestCase):
    def test_round_trip(self):
        c = C.OverlayConfig(id="a1", title="GPU", metrics=["gpu.load"], format="graphs", position="bottom-left",
                            opacity=0.5, font_size=14, background="transparent", refresh=5.0, locked=True)
        self.assertEqual(C.OverlayConfig.from_dict(c.to_dict()), c)

    def test_invalid_values_are_corrected(self):
        c = C.OverlayConfig.from_dict({"opacity": 7, "font_size": "énorme", "format": "3d", "position": "lune",
                                       "background": "rose", "refresh": 0.01, "metrics": "cpu.load",
                                       "x": 10**9, "inconnu": 1})
        self.assertEqual(c.opacity, 1.0)
        self.assertEqual(c.font_size, 10)
        self.assertEqual((c.format, c.position, c.background), ("list", "top-right", "dark"))
        self.assertEqual(c.refresh, 1.0)
        self.assertEqual(c.metrics, [])
        self.assertEqual(c.x, 10000)
        self.assertEqual(C.OverlayConfig.from_dict({"opacity": 0}).opacity, 0.2)  # jamais invisible
        self.assertEqual(C.OverlayConfig.from_dict(None), C.OverlayConfig())


class ModelNameTests(unittest.TestCase):
    def test_short_cpu_names(self):
        for raw, expected in (("Intel(R) Core(TM) i9-9980XE CPU @ 3.00GHz", "Intel Core i9 9980XE"),
                              ("Intel(R) Core(TM) i5-10300H CPU @ 2.50GHz", "Intel Core i5 10300H"),
                              ("Intel(R) Core(TM) Ultra 7 155H", "Intel Core Ultra 7 155H"),
                              ("AMD Ryzen 7 5800H with Radeon Graphics", "AMD Ryzen 7 5800H"),
                              ("AMD Ryzen 9 7950X 16-Core Processor", "AMD Ryzen 9 7950X"),
                              ("", "")):
            self.assertEqual(C.short_name(raw), expected, raw)

    def test_component_model(self):
        inv = {"cpu": [{"Name": "Intel(R) Core(TM) i9-9980XE CPU @ 3.00GHz"}],
               "gpu": [{"Name": "Intel(R) UHD Graphics 630"}, {"Name": "NVIDIA GeForce RTX 2080 Ti"}],
               "system": {"TotalPhysicalMemory": 34359738368},
               "ram": [{"SMBIOSMemoryType": 26, "ConfiguredClockSpeed": 3200}],
               "board": {"Manufacturer": "ASUSTeK COMPUTER INC.", "Product": "ROG RAMPAGE VI"}}
        self.assertEqual(C.component_model("cpu", inv), "Intel Core i9 9980XE")
        self.assertEqual(C.component_model("gpu", inv), "NVIDIA GeForce RTX 2080 Ti")  # GPU dédié prioritaire
        self.assertEqual(C.component_model("ram", inv), "32 Go DDR4 3200 MT/s")
        self.assertEqual(C.component_model("temp", inv), "ASUSTeK COMPUTER INC. ROG RAMPAGE VI")
        self.assertEqual(C.component_model("net", inv), "")
        self.assertEqual(C.component_model("cpu", None), "")

    def test_legacy_config_gets_component_from_title(self):
        self.assertEqual(C.OverlayConfig.from_dict({"title": "Processeur"}).component, "cpu")
        self.assertEqual(C.OverlayConfig.from_dict({"title": "Mon tableau"}).component, "")
        self.assertEqual(C.OverlayConfig.from_dict({"component": "pirate"}).component, "")


class PlaceTests(unittest.TestCase):
    AREA = (0, 0, 1920, 1040)  # écran 1080p, barre des tâches de 40 px

    def test_corners_and_centers(self):
        size = (200, 100)
        self.assertEqual(C.place("top-left", size, self.AREA), (16, 16))
        self.assertEqual(C.place("top-right", size, self.AREA), (1704, 16))
        self.assertEqual(C.place("bottom-right", size, self.AREA), (1704, 924))
        self.assertEqual(C.place("bottom-left", size, self.AREA), (16, 924))
        self.assertEqual(C.place("top", size, self.AREA), (860, 16))
        self.assertEqual(C.place("bottom", size, self.AREA), (860, 924))

    def test_free_position_stays_on_screen(self):
        self.assertEqual(C.place("free", (200, 100), self.AREA, free_xy=(500, 300)), (500, 300))
        self.assertEqual(C.place("free", (200, 100), self.AREA, free_xy=(5000, -50)), (1720, 0))

    def test_offset_work_area(self):  # barre des tâches à gauche / en haut
        self.assertEqual(C.place("top-left", (100, 50), (60, 40, 1920, 1080)), (76, 56))


if __name__ == "__main__":
    unittest.main()
