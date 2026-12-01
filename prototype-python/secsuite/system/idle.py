"""Détection d'inactivité pour le planificateur « Smart Idle ».

Conditions STRICTES d'inactivité : aucune entrée clavier/souris depuis un délai, aucun jeu / application en
plein écran, et aucune lecture audio ou vidéo en cours. La logique (`is_idle`, `activity_reason`) est PURE et
testable ; les collecteurs Windows sont isolés (ctypes, sans dépendance externe) :

- clavier/souris : `GetLastInputInfo` (user32) → millisecondes depuis la dernière entrée ;
- jeu / plein écran : `SHQueryUserNotificationState` (shell32) → état « occupé / jeu Direct3D / présentation » ;
- lecture média : pic de sortie audio via `IAudioMeterInformation` (COM) → un flux vidéo ou un lecteur qui joue
  produit du son, même en fenêtré (un simple onglet muet ne compte pas comme activité).
"""

from __future__ import annotations

import os
from dataclasses import dataclass

from ..i18n import tr


@dataclass
class IdleFacts:
    input_idle_s: float = 0.0       # secondes depuis la dernière entrée clavier/souris
    fullscreen_app: bool = False    # un jeu / une application plein écran est au premier plan
    audio_playing: bool = False     # du son sort des haut-parleurs (lecture média)


def is_idle(facts: IdleFacts, require_input_idle_s: float = 60.0) -> bool:
    """Vrai si TOUTES les conditions d'inactivité sont réunies."""
    return (facts.input_idle_s >= require_input_idle_s
            and not facts.fullscreen_app
            and not facts.audio_playing)


def activity_reason(facts: IdleFacts, require_input_idle_s: float = 60.0) -> str | None:
    """Ce qui empêche l'inactivité (pour l'UI), ou None si la machine est inactive."""
    if facts.input_idle_s < require_input_idle_s:
        return tr("clavier ou souris")
    if facts.fullscreen_app:
        return tr("jeu ou application plein écran")
    if facts.audio_playing:
        return tr("lecture audio ou vidéo")
    return None


# --------------------------------------------------------------------------- collecteurs Windows (ctypes)
def last_input_idle_seconds() -> float:
    """Secondes depuis la dernière entrée clavier/souris (GetLastInputInfo). 0.0 hors Windows."""
    if os.name != "nt":
        return 0.0
    import ctypes
    from ctypes import wintypes

    class LASTINPUTINFO(ctypes.Structure):
        _fields_ = [("cbSize", wintypes.UINT), ("dwTime", wintypes.DWORD)]

    info = LASTINPUTINFO()
    info.cbSize = ctypes.sizeof(info)
    if not ctypes.windll.user32.GetLastInputInfo(ctypes.byref(info)):
        return 0.0
    tick = ctypes.windll.kernel32.GetTickCount()      # ms depuis le démarrage (même base que dwTime)
    return max(0.0, (tick - info.dwTime) / 1000.0)


# SHQueryUserNotificationState : états « ne pas déranger » que l'on considère comme activité.
_QUNS_BUSY = 3                      # application plein écran (hors Direct3D)
_QUNS_RUNNING_D3D_FULL_SCREEN = 6  # jeu Direct3D en plein écran
_QUNS_PRESENTATION_MODE = 4        # mode présentation


def fullscreen_busy() -> bool:
    """Un jeu / une application plein écran ou le mode présentation est actif."""
    if os.name != "nt":
        return False
    import ctypes
    state = ctypes.c_int(0)
    try:
        if ctypes.windll.shell32.SHQueryUserNotificationState(ctypes.byref(state)) != 0:
            return False
    except (OSError, AttributeError):
        return False
    return state.value in (_QUNS_BUSY, _QUNS_PRESENTATION_MODE, _QUNS_RUNNING_D3D_FULL_SCREEN)


# COM MMDeviceEnumerator → endpoint de rendu par défaut → IAudioMeterInformation::GetPeakValue.
_CLSID_MMDEVENUM = "{BCDE0395-E52F-467C-8E3D-C4579291692E}"
_IID_IMMDEVENUM = "{A95664D2-9614-4F35-A746-DE8DB63617E6}"
_IID_IAUDIOMETER = "{C02216F6-8C67-4B5B-9D00-D008E73E0064}"
_EDATAFLOW_RENDER = 0
_EROLE_MULTIMEDIA = 1
_VTBL_GET_DEFAULT_ENDPOINT = 4     # IMMDeviceEnumerator::GetDefaultAudioEndpoint
_VTBL_ACTIVATE = 3                 # IMMDevice::Activate
_VTBL_GET_PEAK_VALUE = 3           # IAudioMeterInformation::GetPeakValue
_AUDIO_PEAK_THRESHOLD = 0.0008     # au-dessus = du son sort réellement


def audio_playing(threshold: float = _AUDIO_PEAK_THRESHOLD) -> bool:
    """Vrai si le pic de sortie audio dépasse le seuil (un média joue). False si indéterminable."""
    if os.name != "nt":
        return False
    import ctypes
    from ctypes import POINTER, byref, c_float, c_void_p, c_wchar_p, cast, wintypes

    class GUID(ctypes.Structure):
        _fields_ = [("Data1", ctypes.c_uint32), ("Data2", ctypes.c_uint16),
                    ("Data3", ctypes.c_uint16), ("Data4", ctypes.c_ubyte * 8)]

    ole32 = ctypes.WinDLL("ole32", use_last_error=True)
    ole32.CLSIDFromString.argtypes = [c_wchar_p, POINTER(GUID)]
    ole32.CoCreateInstance.argtypes = [POINTER(GUID), c_void_p, wintypes.DWORD, POINTER(GUID), POINTER(c_void_p)]
    ole32.CoCreateInstance.restype = ctypes.c_int32

    clsid, iid_enum, iid_meter = GUID(), GUID(), GUID()
    ole32.CLSIDFromString(_CLSID_MMDEVENUM, byref(clsid))
    ole32.CLSIDFromString(_IID_IMMDEVENUM, byref(iid_enum))
    ole32.CLSIDFromString(_IID_IAUDIOMETER, byref(iid_meter))

    def vt(ptr, i):
        return cast(cast(ptr, POINTER(c_void_p))[0], POINTER(c_void_p))[i]

    def release(ptr):
        ctypes.WINFUNCTYPE(ctypes.c_ulong, c_void_p)(vt(ptr, 2))(ptr)

    init = ole32.CoInitialize(None)
    try:
        enum = c_void_p()
        if ole32.CoCreateInstance(byref(clsid), None, 0x17, byref(iid_enum), byref(enum)) < 0 or not enum.value:
            return False
        try:
            dev = c_void_p()
            get_default = ctypes.WINFUNCTYPE(ctypes.c_int32, c_void_p, ctypes.c_int, ctypes.c_int,
                                             POINTER(c_void_p))(vt(enum, _VTBL_GET_DEFAULT_ENDPOINT))
            if get_default(enum, _EDATAFLOW_RENDER, _EROLE_MULTIMEDIA, byref(dev)) < 0 or not dev.value:
                return False      # aucun périphérique de sortie
            try:
                meter = c_void_p()
                activate = ctypes.WINFUNCTYPE(ctypes.c_int32, c_void_p, POINTER(GUID), wintypes.DWORD,
                                              c_void_p, POINTER(c_void_p))(vt(dev, _VTBL_ACTIVATE))
                if activate(dev, byref(iid_meter), 0x17, None, byref(meter)) < 0 or not meter.value:
                    return False
                try:
                    peak = c_float(0.0)
                    get_peak = ctypes.WINFUNCTYPE(ctypes.c_int32, c_void_p, POINTER(c_float))(
                        vt(meter, _VTBL_GET_PEAK_VALUE))
                    if get_peak(meter, byref(peak)) < 0:
                        return False
                    return peak.value > threshold
                finally:
                    release(meter)
            finally:
                release(dev)
        finally:
            release(enum)
    finally:
        if init in (0, 1):
            ole32.CoUninitialize()


def collect() -> IdleFacts:
    """Relève l'état d'inactivité réel de la machine (Windows)."""
    return IdleFacts(input_idle_s=last_input_idle_seconds(),
                     fullscreen_app=fullscreen_busy(),
                     audio_playing=audio_playing())
