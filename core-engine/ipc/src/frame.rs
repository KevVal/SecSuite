//! Trame = longueur (u32 little-endian) + charge utile JSON UTF-8. Toute trame annoncée au-delà de `max` est
//! refusée AVANT allocation : un client ne peut pas faire réserver 4 Gio au service.

use std::io::{self, Read, Write};

#[derive(Debug)]
pub enum FrameError {
    /// Fin de flux propre (le pair a fermé entre deux trames).
    Closed,
    TooLarge(usize),
    Io(io::Error),
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FrameError::Closed => write!(f, "connexion fermée"),
            FrameError::TooLarge(n) => write!(f, "trame trop grande ({n} octets)"),
            FrameError::Io(e) => write!(f, "{e}"),
        }
    }
}

pub fn read_frame(r: &mut impl Read, max: usize) -> Result<Vec<u8>, FrameError> {
    let mut len = [0u8; 4];
    let mut got = 0;
    while got < 4 {
        match r.read(&mut len[got..]) {
            Ok(0) if got == 0 => return Err(FrameError::Closed),
            Ok(0) => return Err(FrameError::Io(io::ErrorKind::UnexpectedEof.into())),
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => return Err(FrameError::Closed),
            Err(e) => return Err(FrameError::Io(e)),
        }
    }
    let n = u32::from_le_bytes(len) as usize;
    if n > max {
        return Err(FrameError::TooLarge(n));
    }
    let mut buf = vec![0u8; n];
    r.read_exact(&mut buf).map_err(FrameError::Io)?;
    Ok(buf)
}

pub fn write_frame(w: &mut impl Write, payload: &[u8]) -> io::Result<()> {
    let n = u32::try_from(payload.len()).map_err(|_| io::Error::other("trame trop grande"))?;
    let mut buf = Vec::with_capacity(4 + payload.len());
    buf.extend_from_slice(&n.to_le_bytes());
    buf.extend_from_slice(payload);
    w.write_all(&buf)?;   // un seul write : la trame n'est jamais coupée par une autre écriture
    w.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_limits() {
        let mut buf = Vec::new();
        write_frame(&mut buf, b"{\"a\":1}").unwrap();
        write_frame(&mut buf, b"").unwrap();
        let mut r = &buf[..];
        assert_eq!(read_frame(&mut r, 100).unwrap(), b"{\"a\":1}");
        assert_eq!(read_frame(&mut r, 100).unwrap(), b"");
        assert!(matches!(read_frame(&mut r, 100), Err(FrameError::Closed)));

        let huge = (u32::MAX).to_le_bytes();
        assert!(matches!(read_frame(&mut &huge[..], 1024), Err(FrameError::TooLarge(_))));
        let truncated = [10u8, 0, 0, 0, b'x'];
        assert!(matches!(read_frame(&mut &truncated[..], 1024), Err(FrameError::Io(_))));
        let half_len = [1u8, 0];
        assert!(matches!(read_frame(&mut &half_len[..], 1024), Err(FrameError::Io(_))));
    }
}
