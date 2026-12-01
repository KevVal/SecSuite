//! Aides système partagées de la Security Suite AIO (répertoire de données,
//! journal, horodatage, aléa cryptographique, exécution de commandes).
//!
//! Conventions alignées sur le prototype Python (`secsuite/config.py`) :
//! - données dans `%APPDATA%\SecuritySuiteAIO` (surchargeable par `SECSUITE_DATA_DIR`),
//! - fichiers réseau sous `…/network`,
//! - journal commun `…/history.log`.

use std::path::PathBuf;

pub const APP_NAME: &str = "SecuritySuiteAIO";

/// Répertoire de données utilisateur. Identique à `secsuite.config.data_dir()`.
pub fn data_dir() -> PathBuf {
    if let Some(over) = std::env::var_os("SECSUITE_DATA_DIR") {
        return PathBuf::from(over);
    }
    #[cfg(windows)]
    let base = std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| dirs_home().join("AppData").join("Roaming"));
    #[cfg(not(windows))]
    let base = dirs_home().join(".local").join("share");
    #[cfg(windows)]
    {
        base.join(APP_NAME)
    }
    #[cfg(not(windows))]
    {
        base.join("security-suite-aio")
    }
}

fn dirs_home() -> PathBuf {
    std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Sous-répertoire des données réseau (`…/network`), créé au besoin.
pub fn network_dir() -> PathBuf {
    let p = data_dir().join("network");
    let _ = std::fs::create_dir_all(&p);
    p
}

/// Journal horodaté commun (`…/history.log`).
pub fn log(line: &str) {
    let dir = data_dir();
    let _ = std::fs::create_dir_all(&dir);
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(dir.join("history.log")) {
        let _ = writeln!(f, "[{}] {line}", now());
    }
}

pub fn computer_name() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Spécifique Windows
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod win {
    use windows_sys::Win32::Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom};
    use windows_sys::Win32::System::SystemInformation::GetLocalTime;

    pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    pub fn random_bytes(buf: &mut [u8]) {
        let status =
            unsafe { BCryptGenRandom(std::ptr::null_mut(), buf.as_mut_ptr(), buf.len() as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
        assert!(status >= 0, "BCryptGenRandom a échoué : 0x{status:08X}");
    }

    pub fn now() -> String {
        let st = unsafe {
            let mut st = std::mem::zeroed();
            GetLocalTime(&mut st);
            st
        };
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond
        )
    }

    pub fn is_admin() -> bool {
        unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 }
    }

    pub fn quiet_command(program: &str) -> std::process::Command {
        use std::os::windows::process::CommandExt;
        let mut c = std::process::Command::new(program);
        c.creation_flags(CREATE_NO_WINDOW);
        c
    }
}

#[cfg(not(windows))]
mod win {
    pub const CREATE_NO_WINDOW: u32 = 0;

    pub fn random_bytes(buf: &mut [u8]) {
        // Repli non-Windows (développement/tests uniquement).
        use std::io::Read;
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            let _ = f.read_exact(buf);
        }
    }

    pub fn now() -> String {
        "0000-00-00 00:00:00".to_string()
    }

    pub fn is_admin() -> bool {
        false
    }

    pub fn quiet_command(program: &str) -> std::process::Command {
        std::process::Command::new(program)
    }
}

pub use win::{CREATE_NO_WINDOW, is_admin, now, quiet_command, random_bytes};

/// Exécute un script PowerShell et renvoie sa sortie standard (UTF-8).
pub fn powershell(script: &str) -> Result<String, String> {
    let out = quiet_command("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script])
        .output()
        .map_err(|e| format!("PowerShell introuvable : {e}"))?;
    if !out.status.success() {
        return Err(format!("PowerShell a échoué : {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_dir_honors_override() {
        // SAFETY: test mono-thread sur cette variable.
        unsafe { std::env::set_var("SECSUITE_DATA_DIR", "C:/tmp/secsuite-test") };
        assert_eq!(data_dir(), PathBuf::from("C:/tmp/secsuite-test"));
        assert_eq!(network_dir().file_name().unwrap(), "network");
        unsafe { std::env::remove_var("SECSUITE_DATA_DIR") };
    }

    #[test]
    fn random_bytes_fills() {
        let mut a = [0u8; 16];
        random_bytes(&mut a);
        // Extrêmement improbable d'être tout à zéro.
        assert!(a.iter().any(|&b| b != 0));
    }
}
