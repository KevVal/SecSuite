//! Commandes Tauri : la page web n'a aucun accès au système ; chaque commande relaie vers le core-engine par le
//! canal IPC sécurisé (`core-engine/ipc`). Aucune commande n'exécute de programme ni ne touche au pare-feu
//! elle-même : l'application tourne SANS droits administrateur.

use std::time::{Duration, Instant};

use ipc::client::CoreClient;
use serde::Serialize;
use serde_json::{Value, json};

#[derive(Debug, Serialize, PartialEq)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum CoreStatus {
    Connected { version: String, proto: u64, sid: String, actions: Vec<String>, latency_ms: u64 },
    Unavailable { reason: String },
    Untrusted { reason: String },
}

/// Réglages de connexion. En version de développement UNIQUEMENT, deux variables permettent de viser un
/// `secsuite-core --dev` lancé sous le même compte : `SECSUITE_CORE_DEV=1` (serveur non élevé accepté) et
/// `SECSUITE_CORE_PIPE=<nom>`. Une version release ignore les deux : seul le vrai service est accepté.
pub struct Settings {
    pub pipe: String,
    pub allow_unelevated_server: bool,
}

pub fn settings(debug: bool, var: impl Fn(&str) -> Option<String>) -> Settings {
    let dev = debug && var("SECSUITE_CORE_DEV").as_deref() == Some("1");
    let pipe = if debug { var("SECSUITE_CORE_PIPE").filter(|p| p.starts_with(r"\\.\pipe\")) } else { None };
    Settings { pipe: pipe.unwrap_or_else(|| ipc::DEFAULT_PIPE.to_owned()), allow_unelevated_server: dev }
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_owned)).collect()).unwrap_or_default()
}

pub fn status_from(hello: &Value, latency: Duration) -> CoreStatus {
    CoreStatus::Connected {
        version: hello["version"].as_str().unwrap_or("?").to_owned(),
        proto: hello["proto"].as_u64().unwrap_or(0),
        sid: hello["sid"].as_str().unwrap_or("").to_owned(),
        actions: strings(&hello["actions"]),
        latency_ms: latency.as_millis() as u64,
    }
}

pub fn status_from_error(e: &std::io::Error) -> CoreStatus {
    if e.kind() == std::io::ErrorKind::PermissionDenied {
        CoreStatus::Untrusted { reason: e.to_string() }
    } else {
        CoreStatus::Unavailable { reason: e.to_string() }
    }
}

fn probe(s: &Settings) -> CoreStatus {
    let t0 = Instant::now();
    match CoreClient::connect(&s.pipe, s.allow_unelevated_server, Duration::from_millis(800)) {
        Ok(mut c) => match c.call("core.ping", json!({})) {
            Ok(_) => status_from(&c.hello, t0.elapsed()),
            Err(e) => CoreStatus::Unavailable { reason: e.to_string() },
        },
        Err(e) => status_from_error(&e),
    }
}

#[tauri::command]
async fn core_status() -> CoreStatus {
    let s = settings(cfg!(debug_assertions), |k| std::env::var(k).ok());
    // Appel bloquant (tube nommé) : hors du fil de l'interface
    tauri::async_runtime::spawn_blocking(move || probe(&s))
        .await
        .unwrap_or_else(|e| CoreStatus::Unavailable { reason: e.to_string() })
}

pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![core_status])
        .run(tauri::generate_context!())
        .expect("échec du démarrage de l'interface");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dev_overrides_only_in_debug_builds() {
        let env = |k: &str| match k {
            "SECSUITE_CORE_DEV" => Some("1".to_owned()),
            "SECSUITE_CORE_PIPE" => Some(r"\\.\pipe\test".to_owned()),
            _ => None,
        };
        let release = settings(false, env);
        assert!(!release.allow_unelevated_server);
        assert_eq!(release.pipe, ipc::DEFAULT_PIPE);
        let debug = settings(true, env);
        assert!(debug.allow_unelevated_server);
        assert_eq!(debug.pipe, r"\\.\pipe\test");
        let bad = settings(true, |k: &str| (k == "SECSUITE_CORE_PIPE").then(|| r"C:\fichier".to_owned()));
        assert_eq!(bad.pipe, ipc::DEFAULT_PIPE);   // pas un nom de tube : ignoré
    }

    #[test]
    fn status_mapping_and_json_shape() {
        let hello = json!({"version": "0.1.0", "proto": 1, "sid": "S-1-5-21-1", "actions": ["core.ping", 3]});
        let s = status_from(&hello, Duration::from_millis(4));
        let v = serde_json::to_value(&s).unwrap();
        assert_eq!(v, json!({"state": "connected", "version": "0.1.0", "proto": 1, "sid": "S-1-5-21-1",
                             "actions": ["core.ping"], "latency_ms": 4}));
        let denied = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "serveur non fiable");
        assert_eq!(serde_json::to_value(status_from_error(&denied)).unwrap()["state"], "untrusted");
        let gone = std::io::Error::new(std::io::ErrorKind::NotFound, "absent");
        assert_eq!(serde_json::to_value(status_from_error(&gone)).unwrap()["state"], "unavailable");
    }

    #[cfg(windows)]
    #[test]
    fn talks_to_a_real_core_server() {
        use std::sync::Arc;
        let pipe = format!(r"\\.\pipe\SecuritySuiteAIO.tauri-test.{}", std::process::id());
        let me = ipc::win::current_user_sid().unwrap();
        let server = ipc::server::PipeServer::bind(ipc::server::ServerConfig::new(
            &pipe, ipc::server::ClientPolicy::Sids(vec![me.clone()]))).unwrap();
        let stopper = server.stopper();
        let t = std::thread::spawn(move || {
            server.serve(Arc::new(ipc::actions::Dispatcher::new(scanner_yara::Scanner::default()))).unwrap()
        });
        match probe(&Settings { pipe: pipe.clone(), allow_unelevated_server: true }) {
            CoreStatus::Connected { sid, actions, .. } => {
                assert_eq!(sid, me);
                assert!(actions.contains(&"scanner.scan_file".to_owned()));
            }
            other => panic!("{other:?}"),
        }
        stopper.stop();
        t.join().unwrap();
        // service arrêté : indisponible, jamais d'erreur bloquante
        assert!(matches!(probe(&Settings { pipe, allow_unelevated_server: true }), CoreStatus::Unavailable { .. }));
    }
}
