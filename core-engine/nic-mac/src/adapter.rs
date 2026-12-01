//! Énumération des cartes réseau, lecture/écriture de la MAC et redémarrage des cartes.
//!
//! Principe (identique aux outils du marché) : Windows lit la valeur de registre
//! `NetworkAddress` dans la clé du pilote de la carte
//! `HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}\00XX`.
//! Si elle est présente, le pilote l'utilise à la place de l'adresse gravée en usine.
//! La carte doit être désactivée/réactivée pour que le changement prenne effet.

use crate::mac::Mac;
use std::collections::HashMap;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use winreg::RegKey;
use winreg::enums::*;

pub const NET_CLASS_GUID: &str = "{4d36e972-e325-11ce-bfc1-08002be10318}";
const CLASS_KEY: &str =
    r"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}";
const NCF_PHYSICAL: u32 = 0x4;
const NCF_HIDDEN: u32 = 0x8;

#[derive(Clone, Debug)]
pub struct Adapter {
    /// Sous-clé de registre du pilote ("0001", "0012"…)
    pub reg_subkey: String,
    /// GUID d'instance réseau (NetCfgInstanceId)
    pub instance_id: String,
    /// Description du pilote (DriverDesc)
    pub description: String,
    /// Nom de la connexion ("Ethernet", "Wi-Fi"…)
    pub connection_name: String,
    pub current_mac: Option<Mac>,
    /// Adresse gravée en usine (OID_802_3_PERMANENT_ADDRESS)
    pub permanent_mac: Option<Mac>,
    /// Valeur actuelle de `NetworkAddress` (None = pas de surcharge)
    pub registry_override: Option<String>,
    pub connected: bool,
    pub physical: bool,
}

impl Adapter {
    pub fn is_spoofed(&self) -> bool {
        self.registry_override.as_deref().is_some_and(|s| !s.trim().is_empty())
    }
}

struct LiveInfo {
    name: String,
    mac: Option<Mac>,
    up: bool,
}

/// Liste les cartes réseau. `include_virtual` inclut les cartes non physiques (VPN, Hyper-V…).
pub fn list_adapters(include_virtual: bool) -> Result<Vec<Adapter>, String> {
    let live = live_adapters();
    let class = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(CLASS_KEY, KEY_READ)
        .map_err(|e| format!("lecture du registre impossible : {e}"))?;

    let mut out = Vec::new();
    for sub in class.enum_keys().flatten() {
        if sub.len() != 4 || !sub.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let Ok(k) = class.open_subkey_with_flags(&sub, KEY_READ) else { continue };
        let Ok(instance_id) = k.get_value::<String, _>("NetCfgInstanceId") else { continue };
        let characteristics: u32 = k.get_value("Characteristics").unwrap_or(0);
        let physical = characteristics & NCF_PHYSICAL != 0 && characteristics & NCF_HIDDEN == 0;
        let info = live.get(&instance_id.to_ascii_uppercase());
        // Les cartes absentes (débranchées, fantômes) n'apparaissent pas dans GetAdaptersAddresses.
        if info.is_none() || (!physical && !include_virtual) {
            continue;
        }
        let info = info.unwrap();
        out.push(Adapter {
            reg_subkey: sub.clone(),
            description: k.get_value("DriverDesc").unwrap_or_else(|_| "(inconnu)".into()),
            connection_name: info.name.clone(),
            current_mac: info.mac,
            permanent_mac: permanent_mac(&instance_id),
            registry_override: k
                .get_value::<String, _>("NetworkAddress")
                .ok()
                .filter(|s| !s.trim().is_empty()),
            connected: info.up,
            physical,
            instance_id,
        });
    }
    out.sort_by(|a, b| a.connection_name.to_lowercase().cmp(&b.connection_name.to_lowercase()));
    Ok(out)
}

fn adapter_key(subkey: &str, write: bool) -> Result<RegKey, String> {
    let flags = if write { KEY_READ | KEY_SET_VALUE } else { KEY_READ };
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(format!(r"{CLASS_KEY}\{subkey}"), flags)
        .map_err(|e| format!("ouverture de la clé {subkey} impossible (droits admin ?) : {e}"))
}

/// Écrit (Some) ou supprime (None) la valeur `NetworkAddress`. Ne redémarre pas la carte.
pub fn set_registry_override(subkey: &str, value: Option<&str>) -> Result<(), String> {
    let k = adapter_key(subkey, true)?;
    match value {
        Some(v) => k
            .set_value("NetworkAddress", &v.to_string())
            .map_err(|e| format!("écriture de NetworkAddress impossible : {e}")),
        None => match k.delete_value("NetworkAddress") {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("suppression de NetworkAddress impossible : {e}")),
        },
    }
}

pub fn read_registry_override(subkey: &str) -> Option<String> {
    adapter_key(subkey, false)
        .ok()?
        .get_value::<String, _>("NetworkAddress")
        .ok()
        .filter(|s| !s.trim().is_empty())
}

/// Désactive puis réactive la carte pour appliquer la nouvelle adresse.
pub fn restart_adapter(subkey: &str, connection_name: &str) -> Result<(), String> {
    match setupapi::restart(subkey) {
        Ok(()) => Ok(()),
        Err(e) => {
            // Repli : cmdlet PowerShell (plus lent mais tolérant).
            let name = connection_name.replace('\'', "''");
            let status = std::process::Command::new("powershell.exe")
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    &format!("Restart-NetAdapter -Name '{name}' -Confirm:$false -ErrorAction Stop"),
                ])
                .creation_flags_no_window()
                .status()
                .map_err(|e2| format!("{e} ; repli PowerShell impossible : {e2}"))?;
            if status.success() {
                Ok(())
            } else {
                Err(format!("{e} ; Restart-NetAdapter a également échoué"))
            }
        }
    }
}

trait NoWindow {
    fn creation_flags_no_window(&mut self) -> &mut Self;
}
impl NoWindow for std::process::Command {
    fn creation_flags_no_window(&mut self) -> &mut Self {
        use std::os::windows::process::CommandExt;
        self.creation_flags(0x0800_0000) // CREATE_NO_WINDOW
    }
}

fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

// ---------------------------------------------------------------------------
// État « vivant » des cartes via GetAdaptersAddresses
// ---------------------------------------------------------------------------

fn live_adapters() -> HashMap<String, LiveInfo> {
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
    use windows_sys::Win32::NetworkManagement::IpHelper::*;
    use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

    let mut map = HashMap::new();
    let mut size: u32 = 32 * 1024;
    let mut buf: Vec<u64> = Vec::new(); // u64 => alignement correct de la structure
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut rc = ERROR_BUFFER_OVERFLOW;
    for _ in 0..4 {
        buf.resize((size as usize).div_ceil(8), 0);
        rc = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                std::ptr::null(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size,
            )
        };
        if rc != ERROR_BUFFER_OVERFLOW {
            break;
        }
    }
    if rc != ERROR_SUCCESS {
        return map;
    }
    let mut p = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !p.is_null() {
        let a = unsafe { &*p };
        let guid = unsafe { cstr(a.AdapterName) }.to_ascii_uppercase();
        let name = unsafe { wstr(a.FriendlyName) };
        let mac = (a.PhysicalAddressLength == 6).then(|| {
            let mut m = [0u8; 6];
            m.copy_from_slice(&a.PhysicalAddress[..6]);
            Mac(m)
        });
        map.insert(guid, LiveInfo { name, mac, up: a.OperStatus == 1 /* IfOperStatusUp */ });
        p = a.Next;
    }
    map
}

unsafe fn cstr(p: *const u8) -> String {
    if p.is_null() {
        return String::new();
    }
    unsafe { std::ffi::CStr::from_ptr(p as *const i8) }.to_string_lossy().into_owned()
}

unsafe fn wstr(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut n = 0;
    while unsafe { *p.add(n) } != 0 {
        n += 1;
    }
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, n) })
}

// ---------------------------------------------------------------------------
// Adresse d'usine via IOCTL NDIS (OID_802_3_PERMANENT_ADDRESS)
// ---------------------------------------------------------------------------

pub fn permanent_mac(instance_id: &str) -> Option<Mac> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::*;
    use windows_sys::Win32::System::IO::DeviceIoControl;

    const IOCTL_NDIS_QUERY_GLOBAL_STATS: u32 = 0x0017_0002;
    const OID_802_3_PERMANENT_ADDRESS: u32 = 0x0101_0101;

    let path = wide(&format!(r"\\.\{instance_id}"));
    unsafe {
        let h = CreateFileW(
            path.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        );
        if h == INVALID_HANDLE_VALUE {
            return None;
        }
        let oid = OID_802_3_PERMANENT_ADDRESS;
        let mut out = [0u8; 32];
        let mut got = 0u32;
        let ok = DeviceIoControl(
            h,
            IOCTL_NDIS_QUERY_GLOBAL_STATS,
            &oid as *const u32 as *const _,
            4,
            out.as_mut_ptr() as *mut _,
            out.len() as u32,
            &mut got,
            std::ptr::null_mut(),
        );
        CloseHandle(h);
        if ok == 0 || got < 6 {
            return None;
        }
        let mut m = [0u8; 6];
        m.copy_from_slice(&out[..6]);
        let m = Mac(m);
        (!m.is_zero()).then_some(m)
    }
}

// ---------------------------------------------------------------------------
// Désactivation / réactivation via SetupAPI
// ---------------------------------------------------------------------------

mod setupapi {
    use super::NET_CLASS_GUID;
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::*;
    use windows_sys::Win32::Foundation::{GetLastError, INVALID_HANDLE_VALUE};

    const GUID_DEVCLASS_NET: windows_sys::core::GUID = windows_sys::core::GUID {
        data1: 0x4d36e972,
        data2: 0xe325,
        data3: 0x11ce,
        data4: [0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18],
    };

    pub fn restart(subkey: &str) -> Result<(), String> {
        let wanted = format!(r"{NET_CLASS_GUID}\{subkey}").to_ascii_lowercase();
        unsafe {
            let set = SetupDiGetClassDevsW(&GUID_DEVCLASS_NET, std::ptr::null(), std::ptr::null_mut(), DIGCF_PRESENT);
            if set == INVALID_HANDLE_VALUE as HDEVINFO {
                return Err(format!("SetupDiGetClassDevs : erreur {}", GetLastError()));
            }
            let result = (|| {
                let mut i = 0;
                loop {
                    let mut dev: SP_DEVINFO_DATA = std::mem::zeroed();
                    dev.cbSize = std::mem::size_of::<SP_DEVINFO_DATA>() as u32;
                    if SetupDiEnumDeviceInfo(set, i, &mut dev) == 0 {
                        return Err("périphérique introuvable dans SetupAPI".to_string());
                    }
                    i += 1;
                    let mut buf = [0u16; 256];
                    let mut need = 0u32;
                    if SetupDiGetDeviceRegistryPropertyW(
                        set,
                        &dev,
                        SPDRP_DRIVER,
                        std::ptr::null_mut(),
                        buf.as_mut_ptr() as *mut u8,
                        (buf.len() * 2) as u32,
                        &mut need,
                    ) == 0
                    {
                        continue;
                    }
                    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
                    if String::from_utf16_lossy(&buf[..len]).to_ascii_lowercase() != wanted {
                        continue;
                    }
                    change_state(set, &mut dev, DICS_DISABLE)?;
                    std::thread::sleep(std::time::Duration::from_millis(800));
                    change_state(set, &mut dev, DICS_ENABLE)?;
                    return Ok(());
                }
            })();
            SetupDiDestroyDeviceInfoList(set);
            result
        }
    }

    unsafe fn change_state(set: HDEVINFO, dev: &mut SP_DEVINFO_DATA, state: u32) -> Result<(), String> {
        unsafe {
            let mut params: SP_PROPCHANGE_PARAMS = std::mem::zeroed();
            params.ClassInstallHeader.cbSize = std::mem::size_of::<SP_CLASSINSTALL_HEADER>() as u32;
            params.ClassInstallHeader.InstallFunction = DIF_PROPERTYCHANGE;
            params.StateChange = state;
            params.Scope = DICS_FLAG_GLOBAL;
            params.HwProfile = 0;
            if SetupDiSetClassInstallParamsW(
                set,
                dev,
                &params.ClassInstallHeader,
                std::mem::size_of::<SP_PROPCHANGE_PARAMS>() as u32,
            ) == 0
            {
                return Err(format!("SetupDiSetClassInstallParams : erreur {}", GetLastError()));
            }
            if SetupDiCallClassInstaller(DIF_PROPERTYCHANGE, set, dev) == 0 {
                let what = if state == DICS_DISABLE { "désactivation" } else { "réactivation" };
                return Err(format!("{what} de la carte : erreur {}", GetLastError()));
            }
            Ok(())
        }
    }
}
