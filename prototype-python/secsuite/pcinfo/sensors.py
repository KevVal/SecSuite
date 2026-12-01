"""Capteurs en temps réel : utilisation, fréquences, températures, puissance.

Sources (toutes facultatives, l'interface affiche ce qui est disponible) :
  - psutil                 : CPU %, RAM, disques, réseau, batterie
  - Compteurs PDH Windows  : fréquence CPU effective (« % Processor Performance »)
  - nvidia-smi             : GPU NVIDIA (température, puissance, fréquences, charge, VRAM, ventilateur)
  - LibreHardwareMonitor   : températures / puissance CPU, carte mère, SSD… via son serveur web local
    (Options → Remote Web Server → Run, port 8085). Lire ces capteurs exige un pilote noyau,
    que LHM fournit ; notre propre pilote arrivera en phase 4.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
import urllib.request
from dataclasses import dataclass

try:
    import psutil
except ImportError:  # pragma: no cover
    psutil = None

LHM_URL = "http://127.0.0.1:8085/data.json"
_NO_WINDOW = 0x08000000 if os.name == "nt" else 0


@dataclass
class Sensor:
    group: str      # ex. « CPU », « GPU · GeForce GTX 1650 »
    name: str       # ex. « Température cœur #1 »
    kind: str       # load | clock | temperature | power | data | throughput | fan | voltage | other
    value: float | None
    unit: str


# --- Fréquence CPU effective via PDH ------------------------------------------
class _CpuPerf:
    def __init__(self):
        self.query = None
        if os.name != "nt":
            return
        try:
            import ctypes
            from ctypes import wintypes
            self.ct, self.wt = ctypes, wintypes
            self.pdh = ctypes.WinDLL("pdh")
            q, c = wintypes.HANDLE(), wintypes.HANDLE()
            if self.pdh.PdhOpenQueryW(None, None, ctypes.byref(q)) != 0:
                return
            path = r"\Processor Information(_Total)\% Processor Performance"
            if self.pdh.PdhAddEnglishCounterW(q, path, None, ctypes.byref(c)) != 0:
                return
            self.pdh.PdhCollectQueryData(q)
            self.query, self.counter = q, c
        except (OSError, AttributeError):
            self.query = None

    def percent(self) -> float | None:
        if not self.query:
            return None
        ct = self.ct

        class FMT(ct.Structure):
            _fields_ = [("CStatus", ct.c_ulong), ("doubleValue", ct.c_double)]
        self.pdh.PdhCollectQueryData(self.query)
        val = FMT()
        PDH_FMT_DOUBLE = 0x200
        if self.pdh.PdhGetFormattedCounterValue(self.counter, PDH_FMT_DOUBLE, None, ct.byref(val)) != 0:
            return None
        return val.doubleValue


# --- GPU NVIDIA ----------------------------------------------------------------
_NV_FIELDS = [("temperature.gpu", "Température", "temperature", "°C"),
              ("power.draw", "Puissance", "power", "W"),
              ("clocks.gr", "Fréquence cœur", "clock", "MHz"),
              ("clocks.mem", "Fréquence mémoire", "clock", "MHz"),
              ("utilization.gpu", "Charge GPU", "load", "%"),
              ("memory.used", "VRAM utilisée", "data", "Mo"),
              ("memory.total", "VRAM totale", "data", "Mo"),
              ("fan.speed", "Ventilateur", "fan", "%")]


def nvidia_sensors() -> list[Sensor]:
    exe = shutil.which("nvidia-smi")
    if not exe:
        return []
    q = "name," + ",".join(f for f, *_ in _NV_FIELDS)
    try:
        out = subprocess.run([exe, f"--query-gpu={q}", "--format=csv,noheader,nounits"], capture_output=True,
                             text=True, timeout=5, creationflags=_NO_WINDOW).stdout
    except (OSError, subprocess.TimeoutExpired):
        return []
    sensors = []
    for line in out.strip().splitlines():
        cols = [c.strip() for c in line.split(",")]
        group = f"GPU · {cols[0]}"
        for (_, name, kind, unit), raw in zip(_NV_FIELDS, cols[1:]):
            try:
                value = float(raw)
            except ValueError:
                value = None  # « [N/A] » : capteur absent (ex. ventilateur sur portable)
            sensors.append(Sensor(group, name, kind, value, unit))
    return sensors


# --- LibreHardwareMonitor ---------------------------------------------------------
_LHM_KINDS = {"Temperatures": "temperature", "Powers": "power", "Clocks": "clock", "Load": "load",
              "Fans": "fan", "Voltages": "voltage", "Data": "data", "Throughput": "throughput"}


def lhm_sensors(timeout: float = 0.6) -> list[Sensor] | None:
    """None si LibreHardwareMonitor n'est pas joignable."""
    try:
        with urllib.request.urlopen(LHM_URL, timeout=timeout) as resp:
            tree = json.load(resp)
    except (OSError, ValueError):
        return None
    out: list[Sensor] = []

    def walk(node, hardware="", category=""):
        text = node.get("Text", "")
        children = node.get("Children", [])
        if not children and "Value" in node and category in _LHM_KINDS:
            raw = str(node.get("Value", "")).replace(",", ".").split()
            try:
                value = float(raw[0])
            except (ValueError, IndexError):
                value = None
            unit = raw[1] if len(raw) > 1 else ""
            out.append(Sensor(hardware, text, _LHM_KINDS[category], value, unit))
            return
        for ch in children:
            if ch.get("Text") in _LHM_KINDS:
                walk(ch, hardware, ch.get("Text"))
            elif node.get("id", 0) == 0 or not hardware:
                walk(ch, ch.get("Text", hardware), category)
            else:
                walk(ch, hardware if category else ch.get("Text", hardware), category)

    walk(tree)
    return out


# --- Instantané global ------------------------------------------------------------
class SensorHub:
    """Collecte un instantané de tous les capteurs disponibles (appelé ~toutes les 1–2 s)."""

    def __init__(self):
        self.perf = _CpuPerf()
        self.base_mhz = (psutil.cpu_freq().max or psutil.cpu_freq().current) if psutil and psutil.cpu_freq() else None
        self._net_prev = None
        self._disk_prev = None
        self.lhm_available = False
        self._cpu_prev = psutil.cpu_times(percpu=True) if psutil else None

    def _cpu_percent_per_core(self) -> list[float]:
        """Charge par cœur calculée sur nos propres échantillons : psutil ≥ 7 conserve l'état de
        cpu_percent() par thread, ce qui renverrait toujours 0 depuis un thread de travail neuf."""
        cur = psutil.cpu_times(percpu=True)
        out = []
        for a, b in zip(self._cpu_prev or cur, cur):
            busy = lambda t: sum(t) - t.idle - getattr(t, "interrupt", 0) - getattr(t, "dpc", 0)
            total = sum(b) - sum(a)
            out.append(max(0.0, min(100.0, 100 * (busy(b) - busy(a)) / total)) if total > 0 else 0.0)
        self._cpu_prev = cur
        return out

    def snapshot(self) -> dict:
        snap: dict = {"time": time.time(), "sensors": []}
        S = snap["sensors"]
        if psutil:
            per_core = self._cpu_percent_per_core()
            snap["cpu_percent"] = sum(per_core) / len(per_core) if per_core else 0.0
            S.append(Sensor("CPU", "Charge totale", "load", snap["cpu_percent"], "%"))
            for i, p in enumerate(per_core):
                S.append(Sensor("CPU", f"Charge thread #{i + 1}", "load", p, "%"))
            perf = self.perf.percent()
            if perf is not None and self.base_mhz:
                snap["cpu_mhz"] = self.base_mhz * perf / 100
                S.append(Sensor("CPU", "Fréquence effective", "clock", snap["cpu_mhz"], "MHz"))
            vm = psutil.virtual_memory()
            snap["ram"] = (vm.used, vm.total, vm.percent)
            S.append(Sensor("Mémoire", "Utilisation", "load", vm.percent, "%"))
            S.append(Sensor("Mémoire", "Utilisée", "data", vm.used / 2**30, "Go"))
            S.append(Sensor("Mémoire", "Disponible", "data", vm.available / 2**30, "Go"))
            sw = psutil.swap_memory()
            S.append(Sensor("Mémoire", "Fichier d'échange", "load", sw.percent, "%"))

            now = time.time()
            net = psutil.net_io_counters()
            disk = psutil.disk_io_counters()
            if self._net_prev:
                dt = max(now - self._net_prev[0], 1e-3)
                snap["net_down"] = (net.bytes_recv - self._net_prev[1].bytes_recv) / dt
                snap["net_up"] = (net.bytes_sent - self._net_prev[1].bytes_sent) / dt
                S.append(Sensor("Réseau", "Réception", "throughput", snap["net_down"] / 1024, "Ko/s"))
                S.append(Sensor("Réseau", "Envoi", "throughput", snap["net_up"] / 1024, "Ko/s"))
            if disk and self._disk_prev:
                dt = max(now - self._disk_prev[0], 1e-3)
                snap["disk_read"] = (disk.read_bytes - self._disk_prev[1].read_bytes) / dt
                snap["disk_write"] = (disk.write_bytes - self._disk_prev[1].write_bytes) / dt
                S.append(Sensor("Disques", "Lecture", "throughput", snap["disk_read"] / 2**20, "Mo/s"))
                S.append(Sensor("Disques", "Écriture", "throughput", snap["disk_write"] / 2**20, "Mo/s"))
            self._net_prev, self._disk_prev = (now, net), (now, disk)
            for part in psutil.disk_partitions(all=False):
                try:
                    u = psutil.disk_usage(part.mountpoint)
                except OSError:
                    continue
                S.append(Sensor("Disques", f"Occupation {part.device}", "load", u.percent, "%"))
            bat = psutil.sensors_battery()
            if bat:
                snap["battery"] = (bat.percent, bat.power_plugged)
                S.append(Sensor("Batterie", "Charge", "load", bat.percent, "%"))

        gpu = nvidia_sensors()
        S.extend(gpu)
        for s in gpu:
            if s.name == "Charge GPU":
                snap["gpu_percent"] = s.value
            elif s.name == "Température":
                snap["gpu_temp"] = s.value
            elif s.name == "Puissance":
                snap["gpu_power"] = s.value

        lhm = lhm_sensors()
        self.lhm_available = lhm is not None
        if lhm:
            S.extend(lhm)
            from .components import classify  # import tardif : components importe ce module
            cpu = [s for s in lhm if s.value and classify(s) == "cpu"]
            temps = [s for s in cpu if s.kind == "temperature"]
            package = [s.value for s in temps if "package" in s.name.lower() or "tctl" in s.name.lower()]
            if temps:
                snap["cpu_temp"] = package[0] if package else max(s.value for s in temps)
            power = [s.value for s in cpu if s.kind == "power" and "package" in s.name.lower()]
            if power:
                snap["cpu_power"] = power[0]
        return snap
