//! Canal IPC sécurisé entre l'interface (sans privilèges) et le core-engine (SYSTEM). Voir `docs/ipc.md`.
//!
//! - [`frame`] : trames « longueur u32 LE + JSON », taille bornée ;
//! - [`protocol`] : requêtes / réponses / codes d'erreur ;
//! - [`actions`] : liste blanche d'actions et validation stricte des paramètres ;
//! - [`server`] / [`client`] (Windows) : Named Pipe avec ACL, authentification mutuelle.

pub mod actions;
pub mod frame;
pub mod protocol;
#[cfg(windows)]
pub mod client;
#[cfg(windows)]
pub mod server;
#[cfg(windows)]
pub mod win;

pub const PROTO: u64 = 1;
pub const DEFAULT_PIPE: &str = r"\\.\pipe\SecuritySuiteAIO.core";
pub const MAX_FRAME: usize = 1024 * 1024;
