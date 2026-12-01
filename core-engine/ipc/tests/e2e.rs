//! Bout en bout sur de vrais Named Pipes (noms uniques par test). Le serveur tourne sous l'utilisateur courant :
//! ces tests exigent donc `allow_unelevated_server` côté client, sauf celui qui vérifie justement le refus.
#![cfg(windows)]

use std::fs::{File, OpenOptions};
use std::os::windows::fs::OpenOptionsExt;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use ipc::actions::Dispatcher;
use ipc::client::{CallError, CoreClient};
use ipc::frame::{read_frame, write_frame};
use ipc::server::{ClientPolicy, PipeServer, ServerConfig, Stopper};
use ipc::win::{self, CLIENT_ACCESS, SecurityDescriptor, wide};
use scanner_yara::Scanner;
use serde_json::{Value, json};

fn unique(tag: &str) -> String {
    format!(r"\\.\pipe\SecuritySuiteAIO.test.{tag}.{}.{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos())
}

fn me() -> String {
    win::current_user_sid().unwrap()
}

fn start(cfg: ServerConfig) -> (Stopper, thread::JoinHandle<()>) {
    let server = PipeServer::bind(cfg).unwrap();
    let stopper = server.stopper();
    let t = thread::spawn(move || server.serve(Arc::new(Dispatcher::new(Scanner::default()))).unwrap());
    (stopper, t)
}

fn stop(s: (Stopper, thread::JoinHandle<()>)) {
    s.0.stop();
    s.1.join().unwrap();
}

fn raw(pipe: &str) -> File {
    OpenOptions::new().read(true).write(true).access_mode(CLIENT_ACCESS).open(pipe).unwrap()
}

fn rpc(f: &mut File, frame: &[u8]) -> Value {
    write_frame(f, frame).unwrap();
    serde_json::from_slice(&read_frame(f, ipc::MAX_FRAME).unwrap()).unwrap()
}

#[test]
fn full_roundtrip_ping_hash_scan() {
    let pipe = unique("rt");
    let srv = start(ServerConfig::new(&pipe, ClientPolicy::Sids(vec![me()])));
    let mut c = CoreClient::connect(&pipe, true, Duration::from_secs(2)).unwrap();
    assert_eq!(c.hello["sid"].as_str().unwrap(), me());
    assert!(c.hello["actions"].as_array().unwrap().iter().any(|a| a == "scanner.scan_file"));
    assert_eq!(c.call("core.ping", json!({})).unwrap()["pong"], true);

    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("x.bin");
    std::fs::write(&f, b"hello world").unwrap();
    let p = f.to_string_lossy().into_owned();
    let h = c.call("scanner.hash_file", json!({"path": p})).unwrap();
    assert_eq!(h["sha256"], "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9");
    assert_eq!(c.call("scanner.scan_file", json!({"path": p})).unwrap()["verdict"], "unknown");

    match c.call("system.exec", json!({"cmd": "calc.exe"})) {
        Err(CallError::Refused { code, .. }) => assert_eq!(code, "unknown_action"),
        other => panic!("action arbitraire acceptée : {other:?}"),
    }
    match c.call("scanner.hash_file", json!({"path": r"\\.\PhysicalDrive0"})) {
        Err(CallError::Refused { code, .. }) => assert_eq!(code, "invalid_params"),
        other => panic!("périphérique accepté : {other:?}"),
    }
    // plusieurs clients en parallèle
    let handles: Vec<_> = (0..4).map(|_| {
        let pipe = pipe.clone();
        thread::spawn(move || CoreClient::connect(&pipe, true, Duration::from_secs(3)).unwrap()
            .call("core.ping", json!({})).unwrap()["pong"] == true)
    }).collect();
    assert!(handles.into_iter().all(|h| h.join().unwrap()));
    stop(srv);
}

#[test]
fn client_refuses_unelevated_server_by_default() {
    let pipe = unique("trust");
    let srv = start(ServerConfig::new(&pipe, ClientPolicy::Sids(vec![me()])));
    let (_, elevated) = win::process_identity(std::process::id()).unwrap();
    let res = CoreClient::connect(&pipe, false, Duration::from_secs(2));
    if elevated {
        assert!(res.is_ok(), "tests lancés en administrateur : le serveur est élevé, donc fiable");
    } else {
        let e = res.err().expect("un serveur non élevé doit être refusé");
        assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied);
    }
    stop(srv);
}

#[test]
fn pipe_name_cannot_be_squatted() {
    let pipe = unique("squat");
    let srv = start(ServerConfig::new(&pipe, ClientPolicy::Sids(vec![me()])));
    let second = PipeServer::bind(ServerConfig::new(&pipe, ClientPolicy::Sids(vec![me()])));
    assert_eq!(second.err().unwrap().kind(), std::io::ErrorKind::AddrInUse);
    stop(srv);
}

/// Avec les droits CLIENTS (0x12018b), on ne peut ni créer une instance du tube (interception), ni l'ouvrir
/// en GENERIC_WRITE ; les droits minimaux CLIENT_ACCESS suffisent pour dialoguer.
#[test]
fn client_rights_cannot_create_pipe_instances() {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
    use windows_sys::Win32::System::Pipes::{CreateNamedPipeW, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES};

    let pipe = unique("acl");
    let sd = SecurityDescriptor::from_sddl(&format!("D:P(A;;{};;;{})", win::CLIENT_RIGHTS_SDDL, me())).unwrap();
    let sa = sd.attributes();
    let name = wide(&pipe);
    let create = |flags| unsafe {
        CreateNamedPipeW(name.as_ptr(), PIPE_ACCESS_DUPLEX | flags, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, 4096, 4096, 0, &sa)
    };
    let first = create(FILE_FLAG_FIRST_PIPE_INSTANCE);
    assert_ne!(first, INVALID_HANDLE_VALUE);
    let intruder = create(0);
    let err = std::io::Error::last_os_error();
    assert_eq!(intruder, INVALID_HANDLE_VALUE, "une seconde instance a pu être créée avec les droits clients");
    assert_eq!(err.raw_os_error(), Some(5));
    let generic = OpenOptions::new().read(true).write(true).open(&pipe);
    assert_eq!(generic.err().unwrap().raw_os_error(), Some(5), "GENERIC_WRITE doit être refusé");
    assert!(OpenOptions::new().read(true).write(true).access_mode(CLIENT_ACCESS).open(&pipe).is_ok());
    unsafe { CloseHandle(first) };
}

#[test]
fn unauthorised_account_is_rejected() {
    let pipe = unique("deny");
    // ACL : le compte serveur (= nous) et un SID étranger ; l'ouverture passe (compte serveur) mais le jeton
    // n'est pas dans la politique → « unauthenticated »
    let server = PipeServer::bind(ServerConfig::new(&pipe, ClientPolicy::Sids(vec!["S-1-5-21-1-2-3-500".into()]))).unwrap();
    let stopper = server.stopper();
    let t = thread::spawn(move || server.serve(Arc::new(Dispatcher::new(Scanner::default()))).unwrap());
    let mut f = raw(&pipe);
    let r = rpc(&mut f, &ipc::protocol::request(1, "core.hello", json!({"proto": 1})));
    assert_eq!(r["error"]["code"], "unauthenticated");
    stopper.stop();
    t.join().unwrap();
}

#[test]
fn first_frame_must_be_hello_and_oversize_is_refused() {
    let pipe = unique("hello");
    let srv = start(ServerConfig::new(&pipe, ClientPolicy::Sids(vec![me()])));
    let mut f = raw(&pipe);
    let r = rpc(&mut f, &ipc::protocol::request(1, "core.ping", json!({})));
    assert_eq!(r["error"]["code"], "unauthenticated");
    assert!(read_frame(&mut f, 1024).is_err(), "la connexion doit être fermée");

    let mut f = raw(&pipe);
    use std::io::Write;
    f.write_all(&(64u32 * 1024 * 1024).to_le_bytes()).unwrap();   // annonce 64 Mio
    let r: Value = serde_json::from_slice(&read_frame(&mut f, 4096).unwrap()).unwrap();
    assert_eq!(r["error"]["code"], "too_large");
    stop(srv);
}

#[test]
fn silent_client_is_dropped_after_hello_timeout() {
    let pipe = unique("idle");
    let mut cfg = ServerConfig::new(&pipe, ClientPolicy::Sids(vec![me()]));
    cfg.hello_timeout = Duration::from_millis(300);
    let srv = start(cfg);
    let mut f = raw(&pipe);
    let t0 = Instant::now();
    assert!(read_frame(&mut f, 1024).is_err());   // le serveur coupe sans rien envoyer
    assert!(t0.elapsed() < Duration::from_secs(3), "{:?}", t0.elapsed());
    stop(srv);
}

#[test]
fn connection_limit_answers_busy() {
    let pipe = unique("busy");
    let mut cfg = ServerConfig::new(&pipe, ClientPolicy::Sids(vec![me()]));
    cfg.max_clients = 1;
    let srv = start(cfg);
    let mut first = CoreClient::connect(&pipe, true, Duration::from_secs(2)).unwrap();
    let mut second = raw(&pipe);
    let r: Value = serde_json::from_slice(&read_frame(&mut second, 4096).unwrap()).unwrap();
    assert_eq!(r["error"]["code"], "busy");
    assert_eq!(first.call("core.ping", json!({})).unwrap()["pong"], true);
    stop(srv);
}
