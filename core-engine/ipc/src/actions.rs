//! Liste blanche d'actions. Chaque action valide strictement ses paramètres ; aucune ne prend de commande,
//! de script ni d'exécutable à lancer. Ajouter une action = l'ajouter à [`ACTIONS`], à [`Dispatcher::handle`]
//! ET au test `action_list_is_closed`.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use scanner_yara::{Scanner, sha256_file};
use serde_json::{Map, Value, json};

use crate::protocol::{ActionError, ErrorCode, Request};

pub const ACTIONS: &[&str] = &["core.hello", "core.ping", "scanner.hash_file", "scanner.scan_file"];

/// Exécute une fermeture avec l'identité du client (ImpersonateNamedPipeClient) : le service ne lit un fichier
/// pour le compte de l'utilisateur que si l'utilisateur pouvait le lire lui-même (pas d'« oracle SYSTEM »).
pub type AsClient<'a> = dyn Fn(&mut dyn FnMut()) -> Result<(), String> + 'a;

pub struct Session<'a> {
    pub sid: String,
    pub authenticated: bool,
    pub client: String,
    pub as_client: Option<&'a AsClient<'a>>,
}

impl<'a> Session<'a> {
    pub fn new(sid: impl Into<String>, as_client: Option<&'a AsClient<'a>>) -> Self {
        Self { sid: sid.into(), authenticated: false, client: String::new(), as_client }
    }

    fn run_as_client<T>(&self, mut f: impl FnMut() -> T) -> Result<T, ActionError> {
        let mut out = None;
        match self.as_client {
            Some(imp) => imp(&mut || out = Some(f())).map_err(|e| ActionError::new(ErrorCode::Denied, e))?,
            None => out = Some(f()),
        }
        out.ok_or_else(|| ActionError::new(ErrorCode::Failed, "action non exécutée"))
    }
}

pub struct Dispatcher {
    pub scanner: Scanner,
    pub version: String,
    last_save: Mutex<Instant>,
    save_every: Duration,
}

fn only(p: &Map<String, Value>, allowed: &[&str]) -> Result<(), ActionError> {
    let mut extra: Vec<&str> = p.keys().map(String::as_str).filter(|k| !allowed.contains(k)).collect();
    if extra.is_empty() {
        return Ok(());
    }
    extra.sort();
    Err(ActionError::invalid(format!("Paramètre inattendu : {}", extra.join(", "))))
}

/// Chemin de FICHIER absolu sur un lecteur (`C:\…`) ou un partage (`\\serveur\partage\…`). Refusés : chemins
/// relatifs, espaces de noms de périphériques (`\\.\PhysicalDrive0`, `\\?\…`), caractère nul.
pub fn file_path(p: &Map<String, Value>, key: &str) -> Result<PathBuf, ActionError> {
    let text = p.get(key).and_then(Value::as_str).ok_or_else(|| ActionError::invalid(format!("« {key} » attendu (texte)")))?;
    if text.contains('\0') || text.len() > 32_767 {
        return Err(ActionError::invalid("chemin invalide"));
    }
    let t = text.replace('/', "\\");
    if t.starts_with(r"\\.\") || t.starts_with(r"\\?\") || t.starts_with(r"\??\") {
        return Err(ActionError::invalid("chemin de périphérique refusé"));
    }
    let bytes = t.as_bytes();
    let drive = bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\';
    let unc = t.starts_with(r"\\") && t[2..].contains('\\');
    if !(drive || unc) || !Path::new(&t).is_absolute() {
        return Err(ActionError::invalid("chemin absolu attendu (C:\\… ou \\\\serveur\\partage\\…)"));
    }
    Ok(PathBuf::from(t))
}

impl Dispatcher {
    pub fn new(scanner: Scanner) -> Self {
        Self { scanner, version: env!("CARGO_PKG_VERSION").to_owned(), last_save: Mutex::new(Instant::now()),
               save_every: Duration::from_secs(30) }
    }

    /// Enregistre le cache du scanner au plus toutes les 30 s (et à l'arrêt du service).
    pub fn flush(&self, force: bool) {
        let mut last = self.last_save.lock().unwrap_or_else(|p| p.into_inner());
        if force || last.elapsed() >= self.save_every {
            if let Some(c) = &self.scanner.cache {
                let _ = c.save();
            }
            *last = Instant::now();
        }
    }

    pub fn handle(&self, s: &mut Session, req: &Request) -> Result<Value, ActionError> {
        let p = &req.params;
        if !s.authenticated && req.action != "core.hello" {
            return Err(ActionError::new(ErrorCode::Unauthenticated, "« core.hello » doit être la première requête"));
        }
        match req.action.as_str() {
            "core.hello" => {
                only(p, &["proto", "client"])?;
                if p.get("proto").and_then(Value::as_u64) != Some(crate::PROTO) {
                    return Err(ActionError::invalid(format!("protocole {} attendu", crate::PROTO)));
                }
                s.client = p.get("client").and_then(Value::as_str).unwrap_or("").chars().take(64).collect();
                s.authenticated = true;
                Ok(json!({"server": "secsuite-core", "version": self.version, "proto": crate::PROTO,
                          "sid": s.sid, "actions": ACTIONS}))
            }
            "core.ping" => {
                only(p, &[])?;
                Ok(json!({"pong": true, "version": self.version}))
            }
            "scanner.hash_file" => {
                only(p, &["path"])?;
                let path = file_path(p, "path")?;
                let digest = s.run_as_client(|| sha256_file(&path))?;
                let digest = digest.map_err(|e| match e.kind() {
                    std::io::ErrorKind::NotFound => ActionError::new(ErrorCode::NotFound, e.to_string()),
                    std::io::ErrorKind::PermissionDenied => ActionError::new(ErrorCode::Denied, e.to_string()),
                    _ => ActionError::new(ErrorCode::Failed, e.to_string()),
                })?;
                Ok(json!({"sha256": digest}))
            }
            "scanner.scan_file" => {
                only(p, &["path"])?;
                let path = file_path(p, "path")?;
                let res = s.run_as_client(|| self.scanner.scan_file(&path))?;
                self.flush(false);
                serde_json::to_value(res).map_err(|e| ActionError::new(ErrorCode::Failed, e.to_string()))
            }
            other => Err(ActionError::new(ErrorCode::UnknownAction, format!("action inconnue : {}",
                                                                            other.chars().take(80).collect::<String>()))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::parse_request;

    fn req(action: &str, params: Value) -> Request {
        parse_request(&crate::protocol::request(1, action, params)).unwrap()
    }

    fn hello(d: &Dispatcher, s: &mut Session) {
        d.handle(s, &req("core.hello", json!({"proto": 1, "client": "test"}))).unwrap();
    }

    #[test]
    fn action_list_is_closed() {
        assert_eq!(ACTIONS, ["core.hello", "core.ping", "scanner.hash_file", "scanner.scan_file"]);
        for a in ACTIONS {
            assert!(!["exec", "run", "cmd", "shell", "script", "powershell"].iter().any(|w| a.contains(w)), "{a}");
        }
    }

    #[test]
    fn hello_is_mandatory_and_checked() {
        let d = Dispatcher::new(Scanner::default());
        let mut s = Session::new("S-1-5-21-test", None);
        let e = d.handle(&mut s, &req("core.ping", json!({}))).unwrap_err();
        assert_eq!(e.code, ErrorCode::Unauthenticated);
        let e = d.handle(&mut s, &req("core.hello", json!({"proto": 99}))).unwrap_err();
        assert_eq!(e.code, ErrorCode::InvalidParams);
        let r = d.handle(&mut s, &req("core.hello", json!({"proto": 1, "client": "x".repeat(500)}))).unwrap();
        assert_eq!(r["sid"], "S-1-5-21-test");
        assert_eq!(s.client.len(), 64);
        assert_eq!(d.handle(&mut s, &req("core.ping", json!({}))).unwrap()["pong"], true);
    }

    #[test]
    fn unknown_action_and_unexpected_params() {
        let d = Dispatcher::new(Scanner::default());
        let mut s = Session::new("S", None);
        hello(&d, &mut s);
        assert_eq!(d.handle(&mut s, &req("system.exec", json!({"cmd": "calc"}))).unwrap_err().code,
                   ErrorCode::UnknownAction);
        let e = d.handle(&mut s, &req("core.ping", json!({"cmd": "x"}))).unwrap_err();
        assert_eq!((e.code, e.message.as_str()), (ErrorCode::InvalidParams, "Paramètre inattendu : cmd"));
    }

    #[test]
    fn request_envelope_is_strict() {
        assert!(parse_request(br#"{"v":1,"id":1,"action":"core.ping","params":{},"extra":1}"#).is_err());
        assert!(parse_request(br#"{"v":2,"id":1,"action":"core.ping"}"#).is_err());
        assert!(parse_request(b"pas du json").is_err());
        assert!(parse_request(br#"{"v":1,"id":1,"action":"core.ping"}"#).is_ok());   // params facultatif
    }

    #[cfg(windows)]
    #[test]
    fn file_paths_are_restricted() {
        let ok = |t: &str| file_path(json!({"path": t}).as_object().unwrap(), "path");
        assert!(ok(r"C:\Users\a\x.exe").is_ok());
        assert!(ok("C:/Users/a/x.exe").is_ok());
        assert!(ok(r"\\serveur\partage\x.doc").is_ok());
        for bad in [r"x.exe", r"..\x.exe", r"\\.\PhysicalDrive0", r"\\?\C:\x", r"\??\C:\x", r"C:x.exe", "C:\\a\0b", r"\\serveur"] {
            assert_eq!(ok(bad).unwrap_err().code, ErrorCode::InvalidParams, "{bad:?}");
        }
        assert!(file_path(json!({"path": 3}).as_object().unwrap(), "path").is_err());
    }

    #[test]
    fn scan_and_hash_through_dispatcher() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("a.bin");
        std::fs::write(&f, b"hello world").unwrap();
        let d = Dispatcher::new(Scanner::default());
        let mut s = Session::new("S", None);
        hello(&d, &mut s);
        let path = f.to_string_lossy().into_owned();
        let h = d.handle(&mut s, &req("scanner.hash_file", json!({"path": path}))).unwrap();
        assert_eq!(h["sha256"], "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9");
        let r = d.handle(&mut s, &req("scanner.scan_file", json!({"path": path}))).unwrap();
        assert_eq!(r["verdict"], "unknown");
        let missing = dir.path().join("absent.bin").to_string_lossy().into_owned();
        assert_eq!(d.handle(&mut s, &req("scanner.hash_file", json!({"path": missing}))).unwrap_err().code,
                   ErrorCode::NotFound);
    }

    #[test]
    fn impersonation_failure_is_denied_not_run() {
        let d = Dispatcher::new(Scanner::default());
        let refuse = |_: &mut dyn FnMut()| -> Result<(), String> { Err("impersonation impossible".into()) };
        let mut s = Session::new("S", Some(&refuse));
        hello(&d, &mut s);
        let e = d.handle(&mut s, &req("scanner.hash_file", json!({"path": r"C:\Windows\win.ini"}))).unwrap_err();
        assert_eq!(e.code, ErrorCode::Denied);
    }
}
