//! Serveur Named Pipe : création exclusive du nom, ACL stricte, authentification du client par son jeton
//! (ImpersonateNamedPipeClient), nombre de clients borné, délais d'inactivité, une connexion = un fil.

use std::fs::File;
use std::io;
use std::os::windows::io::{FromRawHandle, RawHandle};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_PIPE_CONNECTED, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::{RevertToSelf, TOKEN_QUERY};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_SHARE_NONE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::IO::CancelSynchronousIo;
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, ImpersonateNamedPipeClient, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{GetCurrentThread, GetCurrentThreadId, OpenThread, OpenThreadToken, THREAD_TERMINATE};

use crate::actions::{Dispatcher, Session};
use crate::frame::{FrameError, read_frame, write_frame};
use crate::protocol::{ActionError, ErrorCode, err, ok, parse_request};
use crate::win::{self, CLIENT_ACCESS, INTERACTIVE_SID, SecurityDescriptor, pipe_sddl, wide};

/// Qui peut se connecter.
#[derive(Debug, Clone)]
pub enum ClientPolicy {
    /// Production : toute session interactive (groupe S-1-5-4).
    Interactive,
    /// Développement / tests : SID explicites (en général l'utilisateur courant).
    Sids(Vec<String>),
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub pipe: String,
    pub policy: ClientPolicy,
    pub max_clients: usize,
    pub hello_timeout: Duration,
    pub idle_timeout: Duration,
}

impl ServerConfig {
    pub fn new(pipe: impl Into<String>, policy: ClientPolicy) -> Self {
        Self { pipe: pipe.into(), policy, max_clients: 8, hello_timeout: Duration::from_secs(5),
               idle_timeout: Duration::from_secs(600) }
    }
}

struct Handle(HANDLE);
// SAFETY : un handle de tube peut être utilisé depuis un autre fil ; un seul propriétaire à la fois.
unsafe impl Send for Handle {}

pub struct PipeServer {
    cfg: ServerConfig,
    sd: SecurityDescriptor,
    first: Option<Handle>,
    stop: Arc<AtomicBool>,
    active: Arc<AtomicUsize>,
}

/// Permet d'arrêter le serveur depuis un autre fil.
#[derive(Clone)]
pub struct Stopper {
    stop: Arc<AtomicBool>,
    pipe: String,
}

impl Stopper {
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        // Débloque ConnectNamedPipe en se connectant soi-même (connexion aussitôt fermée)
        let w = wide(&self.pipe);
        // SAFETY : chaîne terminée par 0 ; handle fermé aussitôt.
        unsafe {
            let h = CreateFileW(w.as_ptr(), CLIENT_ACCESS, FILE_SHARE_NONE, std::ptr::null(), OPEN_EXISTING, 0,
                                std::ptr::null_mut());
            if h != INVALID_HANDLE_VALUE {
                CloseHandle(h);
            }
        }
    }
}

fn create_instance(name: &[u16], sd: &SecurityDescriptor, first: bool) -> io::Result<HANDLE> {
    let sa = sd.attributes();
    let flags = PIPE_ACCESS_DUPLEX | if first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 };
    // SAFETY : nom terminé par 0, attributs de sécurité valides pendant l'appel.
    let h = unsafe {
        CreateNamedPipeW(name.as_ptr(), flags, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                         PIPE_UNLIMITED_INSTANCES, 64 * 1024, 64 * 1024, 0, &sa)
    };
    if h == INVALID_HANDLE_VALUE {
        let e = io::Error::last_os_error();
        if first && e.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) {
            return Err(io::Error::new(io::ErrorKind::AddrInUse,
                                      "nom de tube déjà pris par un autre processus : démarrage refusé (usurpation ?)"));
        }
        return Err(e);
    }
    Ok(h)
}

impl PipeServer {
    pub fn bind(cfg: ServerConfig) -> io::Result<Self> {
        let me = win::current_user_sid()?;
        let clients: Vec<&str> = match &cfg.policy {
            ClientPolicy::Interactive => vec!["IU"],
            ClientPolicy::Sids(v) => v.iter().map(String::as_str).collect(),
        };
        let sd = SecurityDescriptor::from_sddl(&pipe_sddl(&me, &clients))?;
        let first = create_instance(&wide(&cfg.pipe), &sd, true)?;
        Ok(Self { cfg, sd, first: Some(Handle(first)), stop: Arc::new(AtomicBool::new(false)),
                  active: Arc::new(AtomicUsize::new(0)) })
    }

    pub fn stopper(&self) -> Stopper {
        Stopper { stop: self.stop.clone(), pipe: self.cfg.pipe.clone() }
    }

    /// Boucle d'acceptation (bloquante) jusqu'à `Stopper::stop`.
    pub fn serve(mut self, dispatcher: Arc<Dispatcher>) -> io::Result<()> {
        let name = wide(&self.cfg.pipe);
        loop {
            let h = match self.first.take() {
                Some(h) => h.0,
                None => create_instance(&name, &self.sd, false)?,
            };
            // SAFETY : handle de tube valide ; ERROR_PIPE_CONNECTED = client arrivé avant l'appel (succès).
            let connected = unsafe { ConnectNamedPipe(h, std::ptr::null_mut()) != 0 || GetLastError() == ERROR_PIPE_CONNECTED };
            if self.stop.load(Ordering::SeqCst) {
                // SAFETY : handle possédé ici.
                unsafe { CloseHandle(h) };
                dispatcher.flush(true);
                return Ok(());
            }
            if !connected {
                unsafe { CloseHandle(h) };
                continue;
            }
            let (d, cfg, active) = (dispatcher.clone(), self.cfg.clone(), self.active.clone());
            let h = Handle(h);
            thread::spawn(move || {
                let h = h;
                serve_client(h.0, &d, &cfg, &active);
            });
        }
    }
}

/// Annule la lecture bloquante du fil de connexion si le client reste muet trop longtemps.
struct Watchdog {
    deadline: Arc<Mutex<Option<Instant>>>,
    done: Arc<AtomicBool>,
}

impl Watchdog {
    fn start() -> Self {
        let deadline: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
        let done = Arc::new(AtomicBool::new(false));
        // SAFETY : handle du fil courant avec le droit THREAD_TERMINATE requis par CancelSynchronousIo.
        let th = Handle(unsafe { OpenThread(THREAD_TERMINATE, 0, GetCurrentThreadId()) });
        let (dl, dn) = (deadline.clone(), done.clone());
        thread::spawn(move || {
            let th = th;
            while !dn.load(Ordering::SeqCst) {
                thread::sleep(Duration::from_millis(100));
                let expired = dl.lock().unwrap_or_else(|p| p.into_inner()).is_some_and(|d| Instant::now() > d);
                if expired && !th.0.is_null() {
                    // SAFETY : handle de fil valide jusqu'à CloseHandle ci-dessous.
                    unsafe { CancelSynchronousIo(th.0) };
                }
            }
            if !th.0.is_null() {
                unsafe { CloseHandle(th.0) };
            }
        });
        Self { deadline, done }
    }

    fn arm(&self, d: Duration) {
        *self.deadline.lock().unwrap_or_else(|p| p.into_inner()) = Some(Instant::now() + d);
    }

    fn disarm(&self) {
        *self.deadline.lock().unwrap_or_else(|p| p.into_inner()) = None;
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        self.done.store(true, Ordering::SeqCst);
    }
}

/// Exécute `f` sous l'identité du client. Si le retour à l'identité du service échoue, le processus s'arrête :
/// continuer à agir avec un jeton emprunté serait une faille.
fn with_client_identity<T>(h: HANDLE, f: impl FnOnce() -> T) -> Result<T, String> {
    // SAFETY : handle de tube connecté ; une trame a déjà été lue (condition de ImpersonateNamedPipeClient).
    if unsafe { ImpersonateNamedPipeClient(h) } == 0 {
        return Err(format!("identité du client indisponible ({})", io::Error::last_os_error()));
    }
    let out = f();
    if unsafe { RevertToSelf() } == 0 {
        std::process::abort();
    }
    Ok(out)
}

fn authenticate(h: HANDLE, policy: &ClientPolicy) -> Result<String, String> {
    with_client_identity(h, || -> io::Result<(String, Vec<String>)> {
        let mut tok: HANDLE = std::ptr::null_mut();
        // SAFETY : jeton d'emprunt du fil courant, ouvert avec l'identité du processus (OpenAsSelf = 1).
        if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut tok) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let r = win::token_user_sid(tok).and_then(|sid| Ok((sid, win::token_groups(tok)?)));
        unsafe { CloseHandle(tok) };
        r
    })?
    .map_err(|e| e.to_string())
    .and_then(|(sid, groups)| {
        let allowed = match policy {
            ClientPolicy::Interactive => groups.iter().any(|g| g == INTERACTIVE_SID),
            ClientPolicy::Sids(list) => list.iter().any(|s| s.eq_ignore_ascii_case(&sid)),
        };
        if allowed { Ok(sid) } else { Err(format!("compte non autorisé : {sid}")) }
    })
}

fn serve_client(h: HANDLE, d: &Dispatcher, cfg: &ServerConfig, active: &AtomicUsize) {
    // SAFETY : le handle appartient désormais au File (fermé à la fin de la fonction).
    let mut pipe = unsafe { File::from_raw_handle(h as RawHandle) };
    if active.fetch_add(1, Ordering::SeqCst) >= cfg.max_clients {
        active.fetch_sub(1, Ordering::SeqCst);
        let _ = write_frame(&mut pipe, &err(0, &ActionError::new(ErrorCode::Busy, "trop de connexions simultanées")));
        return;
    }
    let wd = Watchdog::start();
    let as_client = move |f: &mut dyn FnMut()| with_client_identity(h, f);
    let mut session: Option<Session> = None;
    let mut timeout = cfg.hello_timeout;
    loop {
        wd.arm(timeout);
        let frame = read_frame(&mut pipe, crate::MAX_FRAME);
        wd.disarm();
        let bytes = match frame {
            Ok(b) => b,
            Err(FrameError::TooLarge(n)) => {
                let _ = write_frame(&mut pipe, &err(0, &ActionError::new(ErrorCode::TooLarge, format!("trame de {n} octets refusée"))));
                break;
            }
            Err(_) => break,   // fermeture, délai dépassé (lecture annulée) ou erreur
        };
        if session.is_none() {
            match authenticate(h, &cfg.policy) {
                Ok(sid) => {
                    eprintln!("[ipc] client authentifié : {sid}");   // journal local du service (audit)
                    session = Some(Session::new(sid, Some(&as_client)));
                }
                Err(e) => {
                    eprintln!("[ipc] connexion refusée : {e}");
                    let _ = write_frame(&mut pipe, &err(0, &ActionError::new(ErrorCode::Unauthenticated, e)));
                    break;
                }
            }
            timeout = cfg.idle_timeout;
        }
        let s = session.as_mut().unwrap();
        let reply = match parse_request(&bytes) {
            Ok(req) => match d.handle(s, &req) {
                Ok(v) => ok(req.id, v),
                Err(e) => err(req.id, &e),
            },
            Err(e) => err(0, &e),
        };
        if write_frame(&mut pipe, &reply).is_err() {
            break;
        }
        if !s.authenticated {
            break;   // première trame autre qu'un « hello » valide : connexion fermée
        }
    }
    active.fetch_sub(1, Ordering::SeqCst);
}
