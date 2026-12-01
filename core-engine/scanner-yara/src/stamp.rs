//! Empreinte d'état d'un fichier (taille, date de modification en ns, n° de fichier) — les MÊMES valeurs que
//! `os.stat()` de Python, pour que le cache soit partagé entre le prototype et le core-engine :
//! - `mtime_ns` = (FILETIME − 116 444 736 000 000 000) × 100 ;
//! - `ino` = index NTFS 64 bits (nFileIndexHigh << 32 | nFileIndexLow).
//!
//! Ouverture avec FILE_READ_ATTRIBUTES seulement : fonctionne même sur un fichier verrouillé en exclusivité.

use std::io;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileStamp {
    pub size: u64,
    pub mtime_ns: i64,
    pub ino: u64,
}

#[cfg(windows)]
pub fn stamp(path: impl AsRef<Path>) -> io::Result<FileStamp> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle,
        OPEN_EXISTING,
    };

    let wide: Vec<u16> = path.as_ref().as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    // SAFETY : chaîne terminée par 0, paramètres conformes à la documentation de CreateFileW ;
    // le handle est fermé dans tous les cas.
    unsafe {
        let h = CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        );
        if h == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let mut info: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
        let ok = GetFileInformationByHandle(h, &mut info);
        CloseHandle(h);
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
            return Err(io::Error::new(io::ErrorKind::IsADirectory, "dossier"));
        }
        let ft = ((info.ftLastWriteTime.dwHighDateTime as i64) << 32) | info.ftLastWriteTime.dwLowDateTime as i64;
        Ok(FileStamp {
            size: ((info.nFileSizeHigh as u64) << 32) | info.nFileSizeLow as u64,
            mtime_ns: (ft - 116_444_736_000_000_000) * 100,
            ino: ((info.nFileIndexHigh as u64) << 32) | info.nFileIndexLow as u64,
        })
    }
}

#[cfg(unix)]
pub fn stamp(path: impl AsRef<Path>) -> io::Result<FileStamp> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(path)?;
    if !m.is_file() {
        return Err(io::Error::new(io::ErrorKind::IsADirectory, "pas un fichier"));
    }
    Ok(FileStamp { size: m.size(), mtime_ns: m.mtime() * 1_000_000_000 + m.mtime_nsec(), ino: m.ino() })
}
