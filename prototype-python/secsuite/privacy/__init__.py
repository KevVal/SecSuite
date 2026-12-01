"""Confidentialité : accès webcam/micro (lecture + blocage par consentement) et détection d'enregistreurs de frappe."""

from .consent import ConsentError, set_app_access, set_global_access
from .devices import DeviceAccess, decode_nonpackaged, display_name, filetime_to_epoch, read_access, usage_recorded
from .hardware import Device, any_disabled, camera_in_use, list_devices, service_running
from .keyloggers import KeyloggerSuspect, scan_processes

__all__ = ["ConsentError", "Device", "DeviceAccess", "KeyloggerSuspect", "any_disabled", "camera_in_use",
           "decode_nonpackaged", "display_name", "filetime_to_epoch", "list_devices", "read_access", "scan_processes",
           "service_running", "set_app_access", "set_global_access", "usage_recorded"]
