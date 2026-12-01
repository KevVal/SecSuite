"""Blocage MATÉRIEL de la caméra / du micro : désactivation du périphérique (réversible).

Contrairement au consentement (`consent.py`, qui n'agit qu'au prochain accès et peut être contourné par une
application qui ouvre le périphérique directement), désactiver le périphérique COUPE immédiatement l'accès pour
TOUTES les applications, même celle qui filme déjà. Exige l'administrateur (tâche élevée) ; entièrement
réversible (réactivation).

Énumération via les cmdlets PnpDevice. Bascule : la CAMÉRA (vrai périphérique PnP) par Disable/Enable-PnpDevice ;
le MICRO (endpoint audio SWD\\MMDEVAPI, que PnP ne sait pas désactiver et dont la clé MMDevices est protégée par
ACL même en administrateur) par l'interface COM `IPolicyConfig::SetEndpointVisibility`, EXACTEMENT ce que font
les Réglages Son de Windows quand on « Désactive » un périphérique. C'est la seule coupure qui s'impose aussi aux
applications classiques (Discord, jeux, navigateurs) qui ouvrent le micro en direct (WASAPI) et ignorent le
magasin de consentement. Administrateur requis. Le « runner » et l'appel COM sont injectables (tests sans toucher
au matériel). La tâche élevée revalide l'InstanceId en réénumérant : on ne désactive jamais un périphérique
arbitraire, seulement une caméra / un micro de la liste.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from dataclasses import dataclass
from typing import Callable

from ..i18n import tr

_NO_WINDOW = 0x08000000 if os.name == "nt" else 0
Runner = Callable[[list[str]], "tuple[int, str]"]

# Classes PnP par type. Caméra = classe « Camera » (PAS « Image » : scanners/imprimantes). Micro = points de
# terminaison audio de CAPTURE, repérés par « {0.0.1. » dans l'InstanceId (0.0.0 = lecture, 0.0.1 = capture).
WEBCAM_CLASSES = ("Camera",)
MIC_CLASSES = ("AudioEndpoint",)

# Les micros sont des endpoints audio (SWD\MMDEVAPI) que `Disable-PnpDevice` ne sait PAS désactiver, ET qui
# DISPARAISSENT de Get-PnpDevice une fois désactivés (donc impossible à réactiver / état faux). On énumère donc
# les micros depuis le registre MMDevices\Audio\Capture, qui liste TOUS les endpoints avec leur `DeviceState`
# (lecture seule, sans admin), désactivés compris. L'ÉCRITURE de DeviceState y est refusée (ACL) même en admin :
# la bascule passe par IPolicyConfig. DeviceState porte des bits hauts (ex. 0x10000002) → on teste par MASQUE.
AUDIO_CAPTURE = r"SOFTWARE\Microsoft\Windows\CurrentVersion\MMDevices\Audio\Capture"
_STATE_ACTIVE = 0x1          # DEVICE_STATE_ACTIVE
_STATE_DISABLED = 0x2        # DEVICE_STATE_DISABLED (bit, pas une égalité : l'état réel peut valoir 0x10000002)
_CAPTURE_FLOW = "{0.0.1.00000000}"   # préfixe des endpoints de CAPTURE (lecture = {0.0.0.…})
_PKEY_FRIENDLY = "{a45c254e-df1c-4efd-8020-67d146a850e0},2"   # PKEY_Device_FriendlyName (« Microphone (Realtek…) »)
_PKEY_DESC = "{b3f8fa53-0004-438e-9003-51a46e139bfc},6"        # PKEY_Device_DeviceDesc (repli)
_ENDPOINT_GUID = re.compile(r"\{[0-9A-Fa-f-]{20,}\}$")   # GUID final de l'InstanceId (validé : jamais injectable)
_MMDEVAPI_PREFIX = re.compile(r"^SWD\\MMDEVAPI\\", re.IGNORECASE)

# read_capture() → [(guid endpoint avec accolades, DeviceState, nom lisible)] pour tous les micros du registre.
CaptureReader = Callable[[], "list[tuple[str, int, str]]"]

# IPolicyConfig (interface COM non documentée des Réglages Son) : masquer/afficher un endpoint audio.
_CLSID_POLICYCONFIG = "{870AF99C-171D-4F9E-AF0D-E63DF40C2BC9}"   # CLSID_PolicyConfigClient
_IID_IPOLICYCONFIG = "{F8679F50-850A-41CF-9C72-430F290290C8}"    # IID_IPolicyConfig
_VTBL_SET_ENDPOINT_VISIBILITY = 14                               # index vtable de SetEndpointVisibility
# MMDeviceEnumerator : lire l'état RÉEL d'un endpoint (IMMDevice::GetState) — le registre DeviceState n'est PAS
# fiable (IPolicyConfig ne le met pas à jour ; vérifié : registre 0x10000001 « actif » alors que GetState = 2).
_CLSID_MMDEVENUM = "{BCDE0395-E52F-467C-8E3D-C4579291692E}"      # CLSID_MMDeviceEnumerator
_IID_IMMDEVENUM = "{A95664D2-9614-4F35-A746-DE8DB63617E6}"       # IID_IMMDeviceEnumerator
_VTBL_GET_DEVICE = 5                                             # IMMDeviceEnumerator::GetDevice
_VTBL_GET_STATE = 6                                             # IMMDevice::GetState


def _endpoint_guid(instance_id: str) -> str | None:
    m = _ENDPOINT_GUID.search(instance_id or "")
    return m.group(0) if m else None


def _endpoint_id(instance_id: str) -> str | None:
    """InstanceId PnP (`SWD\\MMDEVAPI\\{0.0.1.x}.{guid}`) → identifiant d'endpoint MMDevice attendu par
    IPolicyConfig (`{0.0.1.x}.{guid}`). None si la forme n'est pas celle d'un endpoint de CAPTURE (`{0.0.1.`) :
    jamais une chaîne arbitraire."""
    if not instance_id or not _endpoint_guid(instance_id):
        return None
    eid = _MMDEVAPI_PREFIX.sub("", instance_id)
    return eid if eid.startswith("{0.0.1.") else None


def _reg_value(path: str, name: str):
    """Valeur HKLM en lecture seule (sans admin), ou None."""
    if os.name != "nt":
        return None
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as h:
            return winreg.QueryValueEx(h, name)[0]
    except OSError:
        return None


def _registry_capture_names() -> "list[tuple[str, str]]":
    """Énumère les endpoints audio de CAPTURE du registre MMDevices : (guid, nom). Sert à LISTER les endpoints et
    leurs noms (y compris désactivés) ; l'état réel est lu à part par COM. Lecture seule, sans administrateur."""
    out: list[tuple[str, str]] = []
    if os.name != "nt":
        return out
    import winreg
    try:
        root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, AUDIO_CAPTURE)
    except OSError:
        return out
    with root:
        i = 0
        while True:
            try:
                guid = winreg.EnumKey(root, i)
                i += 1
            except OSError:
                break
            friendly = _reg_value(f"{AUDIO_CAPTURE}\\{guid}\\Properties", _PKEY_FRIENDLY)
            desc = _reg_value(f"{AUDIO_CAPTURE}\\{guid}\\Properties", _PKEY_DESC)
            if friendly and desc:
                name = f"{friendly} ({desc})"
            else:
                name = str(friendly or desc or guid)
            out.append((guid, name))
    return out


def _endpoint_state(endpoint_id: str) -> "int | None":
    """État RÉEL d'un endpoint audio via IMMDevice::GetState (1 actif, 2 désactivé, 4 absent, 8 débranché), comme
    les Réglages Son. None si indisponible. À utiliser À LA PLACE du registre DeviceState (non mis à jour par
    IPolicyConfig). Lecture seule, sans administrateur."""
    if os.name != "nt" or not endpoint_id:
        return None
    import ctypes
    from ctypes import POINTER, byref, c_void_p, c_wchar_p, cast, wintypes

    class GUID(ctypes.Structure):
        _fields_ = [("Data1", ctypes.c_uint32), ("Data2", ctypes.c_uint16),
                    ("Data3", ctypes.c_uint16), ("Data4", ctypes.c_ubyte * 8)]

    ole32 = ctypes.WinDLL("ole32", use_last_error=True)
    ole32.CLSIDFromString.argtypes = [c_wchar_p, POINTER(GUID)]
    ole32.CoCreateInstance.argtypes = [POINTER(GUID), c_void_p, wintypes.DWORD, POINTER(GUID), POINTER(c_void_p)]
    ole32.CoCreateInstance.restype = ctypes.c_int32

    clsid, iid = GUID(), GUID()
    ole32.CLSIDFromString(_CLSID_MMDEVENUM, byref(clsid))
    ole32.CLSIDFromString(_IID_IMMDEVENUM, byref(iid))

    def vt(ptr, i):   # pointeur de fonction n° i de la vtable de l'objet COM
        return cast(cast(ptr, POINTER(c_void_p))[0], POINTER(c_void_p))[i]

    init = ole32.CoInitialize(None)
    try:
        enum = c_void_p()
        if ole32.CoCreateInstance(byref(clsid), None, 0x17, byref(iid), byref(enum)) < 0 or not enum.value:
            return None
        try:
            dev = c_void_p()
            get_device = ctypes.WINFUNCTYPE(ctypes.c_int32, c_void_p, c_wchar_p, POINTER(c_void_p))(
                vt(enum, _VTBL_GET_DEVICE))
            if get_device(enum, endpoint_id, byref(dev)) < 0 or not dev.value:
                return None
            try:
                st = wintypes.DWORD()
                get_state = ctypes.WINFUNCTYPE(ctypes.c_int32, c_void_p, POINTER(wintypes.DWORD))(
                    vt(dev, _VTBL_GET_STATE))
                if get_state(dev, byref(st)) < 0:
                    return None
                return int(st.value)
            finally:
                ctypes.WINFUNCTYPE(ctypes.c_ulong, c_void_p)(vt(dev, 2))(dev)      # IUnknown::Release
        finally:
            ctypes.WINFUNCTYPE(ctypes.c_ulong, c_void_p)(vt(enum, 2))(enum)
    finally:
        if init in (0, 1):
            ole32.CoUninitialize()


def _enumerate_capture() -> "list[tuple[str, int, str]]":
    """(guid, état RÉEL, nom) pour chaque micro : noms via le registre, état via IMMDevice::GetState (fiable)."""
    out: list[tuple[str, int, str]] = []
    for guid, name in _registry_capture_names():
        state = _endpoint_state(f"{_CAPTURE_FLOW}.{guid}")
        if state is None:
            continue
        out.append((guid, state, name))
    return out


@dataclass
class Device:
    instance_id: str
    name: str
    status: str          # OK | Error | Disabled | Unknown
    kind: str            # webcam | microphone

    @property
    def enabled(self) -> bool:
        return self.status not in ("Disabled", "Error")


def system_runner(args: list[str]) -> tuple[int, str]:
    r = subprocess.run(args, capture_output=True, text=True, creationflags=_NO_WINDOW, timeout=60,
                       encoding="utf-8", errors="replace")
    return r.returncode, (r.stdout + r.stderr).strip()


def _ps(script: str) -> list[str]:
    return ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
            "[Console]::OutputEncoding=[Text.Encoding]::UTF8; " + script]


def _classes(kind: str) -> tuple[str, ...]:
    if kind == "webcam":
        return WEBCAM_CLASSES
    if kind == "microphone":
        return MIC_CLASSES
    raise ValueError(tr("Type de périphérique inconnu."))


def list_query(kind: str) -> list[str]:
    classes = ",".join(_classes(kind))
    return _ps(f"Get-PnpDevice -Class {classes} -EA SilentlyContinue | "
               "Select-Object InstanceId,FriendlyName,Status,Class | ConvertTo-Json -Depth 3")


def parse_devices(text: str, kind: str) -> list[Device]:
    try:
        data = json.loads(text or "null")
    except ValueError:
        return []
    if isinstance(data, dict):
        data = [data]
    out = []
    for row in data or []:
        iid = str(row.get("InstanceId") or "")
        if not iid:
            continue
        if kind == "microphone" and "{0.0.1." not in iid:   # capture = {0.0.1.…}, lecture (haut-parleurs) = {0.0.0.…}
            continue
        out.append(Device(iid, str(row.get("FriendlyName") or iid), str(row.get("Status") or "Unknown"), kind))
    return out


def list_audio_capture(read_capture: "CaptureReader" = _enumerate_capture) -> list[Device]:
    """Micros = endpoints de capture présents (actifs ou désactivés) lus dans le registre MMDevices. Les endpoints
    absents / débranchés (rien à désactiver) sont écartés. L'état « désactivé » est testé par MASQUE de bit."""
    devs: list[Device] = []
    for guid, state, name in read_capture():
        if not state & (_STATE_ACTIVE | _STATE_DISABLED):   # absent / débranché : rien à faire dessus
            continue
        iid = f"SWD\\MMDEVAPI\\{_CAPTURE_FLOW}.{guid}"
        status = "Disabled" if state & _STATE_DISABLED else "OK"
        devs.append(Device(iid, name, status, "microphone"))
    return devs


def list_devices(kind: str, run: Runner = system_runner,
                 read_capture: "CaptureReader" = _enumerate_capture) -> list[Device]:
    if kind == "microphone":   # registre MMDevices : voit AUSSI les micros désactivés (Get-PnpDevice non)
        return list_audio_capture(read_capture)
    code, out = run(list_query(kind))
    return parse_devices(out, kind) if code == 0 else []


def valid_instance(kind: str, instance_id: str, run: Runner = system_runner,
                   read_capture: "CaptureReader" = _enumerate_capture) -> bool:
    return any(d.instance_id == instance_id for d in list_devices(kind, run, read_capture))


def set_enabled(kind: str, instance_id: str, enable: bool, run: Runner = system_runner,
                set_visibility: "Callable[[str, bool], None] | None" = None,
                read_capture: "CaptureReader" = _enumerate_capture) -> None:
    """Active ou désactive un périphérique APRÈS avoir vérifié qu'il appartient bien à la catégorie (caméra/micro).
    Caméra → Disable-PnpDevice ; micro (endpoint audio) → IPolicyConfig (comme les Réglages Son). `set_visibility`
    et `read_capture` sont injectables pour les tests."""
    if not valid_instance(kind, instance_id, run, read_capture):
        raise ValueError(tr("Périphérique introuvable ou non autorisé."))
    if kind == "microphone":
        return _set_audio_endpoint(instance_id, enable, set_visibility)
    verb = "Enable-PnpDevice" if enable else "Disable-PnpDevice"
    safe = instance_id.replace("'", "''")
    code, out = run(_ps(f"{verb} -InstanceId '{safe}' -Confirm:$false -EA Stop"))
    if code != 0:
        raise OSError(out.splitlines()[0] if out else verb)


def _set_audio_endpoint(instance_id: str, enable: bool,
                        set_visibility: "Callable[[str, bool], None] | None") -> None:
    """Affiche (enable) ou masque/désactive un endpoint audio de capture via IPolicyConfig, comme les Réglages Son
    de Windows. Administrateur requis. L'identifiant d'endpoint est VALIDÉ (forme `{0.0.1.x}.{guid}`) en amont :
    jamais une chaîne arbitraire. Coupe aussi les apps classiques (WASAPI direct) qui ignorent le consentement."""
    endpoint = _endpoint_id(instance_id)
    if not endpoint:
        raise OSError(tr("Endpoint audio non reconnu."))
    (set_visibility or _policyconfig_set_visibility)(endpoint, enable)


def _policyconfig_set_visibility(endpoint_id: str, visible: bool) -> None:
    """Appelle IPolicyConfig::SetEndpointVisibility(endpoint_id, visible) en COM brut (ctypes) : aucune
    bibliothèque COM tierce n'est requise. `visible=False` désactive le périphérique (il disparaît pour toutes
    les applications), `True` le réactive. Administrateur requis (sinon ACCÈS REFUSÉ)."""
    import ctypes
    from ctypes import POINTER, byref, c_void_p, c_wchar_p, c_int, cast, wintypes

    class GUID(ctypes.Structure):
        _fields_ = [("Data1", ctypes.c_uint32), ("Data2", ctypes.c_uint16),
                    ("Data3", ctypes.c_uint16), ("Data4", ctypes.c_ubyte * 8)]

    ole32 = ctypes.WinDLL("ole32", use_last_error=True)
    ole32.CLSIDFromString.argtypes = [c_wchar_p, POINTER(GUID)]
    ole32.CLSIDFromString.restype = ctypes.c_int32
    ole32.CoInitialize.argtypes = [c_void_p]
    ole32.CoInitialize.restype = ctypes.c_int32
    ole32.CoCreateInstance.argtypes = [POINTER(GUID), c_void_p, wintypes.DWORD, POINTER(GUID), POINTER(c_void_p)]
    ole32.CoCreateInstance.restype = ctypes.c_int32

    clsid, iid = GUID(), GUID()
    ole32.CLSIDFromString(_CLSID_POLICYCONFIG, byref(clsid))
    ole32.CLSIDFromString(_IID_IPOLICYCONFIG, byref(iid))

    init = ole32.CoInitialize(None)
    try:
        ptr = c_void_p()
        hr = ole32.CoCreateInstance(byref(clsid), None, 0x17, byref(iid), byref(ptr))   # CLSCTX_ALL
        if hr < 0 or not ptr.value:
            raise OSError(tr("Service audio de Windows inaccessible (0x{code:08X}).").format(code=hr & 0xFFFFFFFF))
        vtable = cast(cast(ptr, POINTER(c_void_p))[0], POINTER(c_void_p))
        try:
            set_vis = ctypes.WINFUNCTYPE(ctypes.c_int32, c_void_p, c_wchar_p, c_int)(
                vtable[_VTBL_SET_ENDPOINT_VISIBILITY])
            hr = set_vis(ptr, endpoint_id, 1 if visible else 0)
            if hr < 0:
                if hr & 0xFFFFFFFF == 0x80070005:   # E_ACCESSDENIED
                    raise OSError(tr("Accès refusé : des droits administrateur sont nécessaires."))
                raise OSError(tr("Windows a refusé la coupure du micro (0x{code:08X}).").format(code=hr & 0xFFFFFFFF))
        finally:
            ctypes.WINFUNCTYPE(ctypes.c_ulong, c_void_p)(vtable[2])(ptr)   # IUnknown::Release
    finally:
        if init in (0, 1):   # S_OK / S_FALSE : nous avons initialisé, on équilibre
            ole32.CoUninitialize()


def any_disabled(kind: str, run: Runner = system_runner) -> bool:
    return any(not d.enabled for d in list_devices(kind, run))


# ------------------------------------------------------------------- caméra en cours d'utilisation
# Le « Serveur de trame de la Caméra Windows » (FrameServer) tourne UNIQUEMENT quand une application accède à la
# caméra (vérifié : à l'arrêt il repasse « Stopped »). On interroge son état par l'API des services (instantané,
# sans lancer PowerShell), ce qui donne un indicateur fiable « caméra utilisée » valable pour toutes les apps.
_SERVICE_RUNNING = 4
_SC_MANAGER_CONNECT = 0x0001
_SERVICE_QUERY_STATUS = 0x0004


def service_running(name: str) -> bool | None:
    """True/False si le service tourne, None si l'état est indéterminable. Sans lancer de processus."""
    if os.name != "nt":
        return None
    import ctypes
    from ctypes import wintypes
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    adv.OpenSCManagerW.restype = wintypes.HANDLE
    adv.OpenServiceW.restype = wintypes.HANDLE
    scm = adv.OpenSCManagerW(None, None, _SC_MANAGER_CONNECT)
    if not scm:
        return None
    try:
        svc = adv.OpenServiceW(scm, name, _SERVICE_QUERY_STATUS)
        if not svc:
            return None
        try:
            status = (wintypes.DWORD * 7)()
            if not adv.QueryServiceStatus(svc, ctypes.byref(status)):
                return None
            return status[1] == _SERVICE_RUNNING   # SERVICE_STATUS.dwCurrentState
        finally:
            adv.CloseServiceHandle(svc)
    finally:
        adv.CloseServiceHandle(scm)


def camera_in_use() -> bool:
    return service_running("FrameServer") is True
