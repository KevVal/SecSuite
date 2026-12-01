//! Client du core-engine : ouverture du tube avec des droits minimaux, vérification que le SERVEUR est bien
//! le service (jeton élevé ou SYSTEM), poignée de main, puis appels.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;

use crate::frame::{read_frame, write_frame};
use crate::protocol::request;
use crate::win::{self, CLIENT_ACCESS, SYSTEM_SID};

#[derive(Debug)]
pub enum CallError {
    Io(io::Error),
    Refused { code: String, message: String },
}

impl std::fmt::Display for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CallError::Io(e) => write!(f, "{e}"),
            CallError::Refused { code, message } => write!(f, "{code} : {message}"),
        }
    }
}

pub struct CoreClient {
    pipe: File,
    next_id: u64,
    pub hello: Value,
    pub server_pid: u32,
}

/// Le serveur est-il digne de confiance ? Jeton élevé ou SYSTEM ; en développement seulement, le même
/// utilisateur que le client (`allow_unelevated_server`).
pub fn trusted_server(sid: &str, elevated: bool, me: &str, allow_unelevated_server: bool) -> bool {
    elevated || sid == SYSTEM_SID || (allow_unelevated_server && sid.eq_ignore_ascii_case(me))
}

impl CoreClient {
    pub fn connect(pipe: &str, allow_unelevated_server: bool, timeout: Duration) -> io::Result<Self> {
        let start = Instant::now();
        let file = loop {
            match OpenOptions::new().read(true).write(true).access_mode(CLIENT_ACCESS).open(pipe) {
                Ok(f) => break f,
                // 231 = ERROR_PIPE_BUSY (toutes les instances occupées), 2 = service pas encore prêt
                Err(e) if matches!(e.raw_os_error(), Some(231) | Some(2)) && start.elapsed() < timeout => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(e) => return Err(e),
            }
        };
        let mut pid = 0u32;
        // SAFETY : handle de tube valide détenu par `file`.
        if unsafe { GetNamedPipeServerProcessId(file.as_raw_handle() as _, &mut pid) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let (sid, elevated) = win::process_identity(pid)?;
        if !trusted_server(&sid, elevated, &win::current_user_sid()?, allow_unelevated_server) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied,
                                      format!("serveur non fiable (PID {pid}, compte {sid}, non élevé)")));
        }
        let mut c = Self { pipe: file, next_id: 1, hello: Value::Null, server_pid: pid };
        c.hello = c.call("core.hello", json!({"proto": crate::PROTO, "client": "rust"}))
            .map_err(|e| io::Error::other(e.to_string()))?;
        Ok(c)
    }

    pub fn call(&mut self, action: &str, params: Value) -> Result<Value, CallError> {
        let id = self.next_id;
        self.next_id += 1;
        write_frame(&mut self.pipe, &request(id, action, params)).map_err(CallError::Io)?;
        let bytes = read_frame(&mut self.pipe, crate::MAX_FRAME).map_err(|e| CallError::Io(io::Error::other(e.to_string())))?;
        let v: Value = serde_json::from_slice(&bytes).map_err(|e| CallError::Io(io::Error::other(e)))?;
        if v["ok"].as_bool() == Some(true) {
            return Ok(v["result"].clone());
        }
        Err(CallError::Refused {
            code: v["error"]["code"].as_str().unwrap_or("failed").to_owned(),
            message: v["error"]["message"].as_str().unwrap_or("").to_owned(),
        })
    }
}
