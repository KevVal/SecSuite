//! Appels Windows du canal : descripteur de sécurité (SDDL), identité des jetons (SID, groupes, élévation).

use std::ffi::c_void;
use std::io;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, TOKEN_ELEVATION, TOKEN_GROUPS, TOKEN_QUERY,
    TOKEN_USER, TokenElevation, TokenGroups, TokenUser,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
};

/// Droits accordés aux clients sur le tube : lecture / écriture de DONNÉES, attributs, synchronisation —
/// SANS `FILE_CREATE_PIPE_INSTANCE` (= FILE_APPEND_DATA, inclus dans GENERIC_WRITE) : un programme utilisateur
/// ne peut donc pas créer sa propre instance du tube pour intercepter les clients du service.
pub const CLIENT_RIGHTS_SDDL: &str = "0x12018b";
/// Droits demandés par un client à l'ouverture (sous-ensemble de CLIENT_RIGHTS_SDDL).
/// FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE.
pub const CLIENT_ACCESS: u32 = 0x0010_0183;
pub const SYSTEM_SID: &str = "S-1-5-18";
pub const INTERACTIVE_SID: &str = "S-1-5-4";

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Descripteur de sécurité construit depuis une chaîne SDDL (libéré à la destruction).
pub struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

// SAFETY : le descripteur est immuable après création et libéré une seule fois (Drop).
unsafe impl Send for SecurityDescriptor {}
unsafe impl Sync for SecurityDescriptor {}

impl SecurityDescriptor {
    pub fn from_sddl(sddl: &str) -> io::Result<Self> {
        let w = wide(sddl);
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY : chaîne terminée par 0 ; `sd` reçoit un bloc alloué par LocalAlloc.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(w.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut())
        };
        if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(Self(sd)) }
    }

    pub fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY : bloc alloué par ConvertStringSecurityDescriptorToSecurityDescriptorW.
        unsafe { LocalFree(self.0 as _) };
    }
}

/// DACL du tube : refus des connexions réseau (NU), contrôle total pour SYSTEM, les administrateurs et le
/// compte qui héberge le serveur (création des instances suivantes) ; droits clients limités pour les autres.
pub fn pipe_sddl(server_sid: &str, clients: &[&str]) -> String {
    let mut s = format!("D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{server_sid})");
    for c in clients {
        s.push_str(&format!("(A;;{CLIENT_RIGHTS_SDDL};;;{c})"));
    }
    s
}

fn sid_string(sid: PSID) -> io::Result<String> {
    let mut out: *mut u16 = std::ptr::null_mut();
    // SAFETY : `sid` provient d'un TOKEN_USER / TOKEN_GROUPS valide ; `out` est libéré par LocalFree.
    unsafe {
        if ConvertSidToStringSidW(sid, &mut out) == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut n = 0;
        while *out.add(n) != 0 {
            n += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(out, n));
        LocalFree(out as _);
        Ok(s)
    }
}

fn token_info(token: HANDLE, class: i32) -> io::Result<Vec<u64>> {
    let mut len = 0u32;
    // SAFETY : premier appel pour connaître la taille, second avec un tampon aligné sur 8 octets.
    unsafe {
        GetTokenInformation(token, class, std::ptr::null_mut(), 0, &mut len);
        let mut buf = vec![0u64; (len as usize).div_ceil(8).max(1)];
        if GetTokenInformation(token, class, buf.as_mut_ptr() as *mut c_void, len, &mut len) == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(buf)
    }
}

pub fn token_user_sid(token: HANDLE) -> io::Result<String> {
    let buf = token_info(token, TokenUser)?;
    // SAFETY : le tampon contient un TOKEN_USER rempli par GetTokenInformation.
    let user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    sid_string(user.User.Sid)
}

pub fn token_groups(token: HANDLE) -> io::Result<Vec<String>> {
    let buf = token_info(token, TokenGroups)?;
    // SAFETY : le tampon contient un TOKEN_GROUPS suivi de `GroupCount` entrées.
    unsafe {
        let g = &*(buf.as_ptr() as *const TOKEN_GROUPS);
        let items = std::slice::from_raw_parts(g.Groups.as_ptr(), g.GroupCount as usize);
        items.iter().map(|i| sid_string(i.Sid)).collect()
    }
}

pub fn token_elevated(token: HANDLE) -> bool {
    token_info(token, TokenElevation)
        // SAFETY : le tampon contient un TOKEN_ELEVATION.
        .map(|b| unsafe { (*(b.as_ptr() as *const TOKEN_ELEVATION)).TokenIsElevated != 0 })
        .unwrap_or(false)
}

/// (SID utilisateur, jeton élevé ?) d'un processus.
pub fn process_identity(pid: u32) -> io::Result<(String, bool)> {
    // SAFETY : handles fermés dans tous les cas.
    unsafe {
        let p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if p.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut tok: HANDLE = std::ptr::null_mut();
        let ok = OpenProcessToken(p, TOKEN_QUERY, &mut tok);
        CloseHandle(p);
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let res = token_user_sid(tok).map(|sid| (sid, token_elevated(tok)));
        CloseHandle(tok);
        res
    }
}

pub fn current_user_sid() -> io::Result<String> {
    // SAFETY : pseudo-handle du processus courant ; jeton fermé après usage.
    unsafe {
        let mut tok: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) == 0 {
            return Err(io::Error::last_os_error());
        }
        let r = token_user_sid(tok);
        CloseHandle(tok);
        r
    }
}
