//! Moteur d'analyse de fichiers de la Security Suite AIO — portage de `prototype-python/secsuite/scanner/`.
//!
//! Ordre de décision pour chaque fichier (identique au prototype) :
//!   1. whitelist par chemin (aucune lecture) ;
//!   2. empreinte SHA-256 — reprise du cache si le fichier est inchangé (taille, date, n° de fichier) ;
//!   3. whitelist par empreinte ; 4. signatures (blocklist SHA-256) ;
//!   5. règles YARA (trait [`RuleEngine`] ; moteur `yara-x` derrière la feature `yara`).
//!
//! VirusTotal (réseau) reste côté Python pour l'instant : sans couche active, le verdict est `Unknown`,
//! jamais `Clean`.
//!
//! Fichiers partagés avec le prototype (mêmes formats, vérifiés par `tests/compat.rs`) :
//! `whitelist.json`, `scan-exclusions.json`, `scan-cache.json` (version 1).

pub mod batch;
pub mod cache;
pub mod engine;
pub mod exclusions;
pub mod fnmatch;
pub mod paths;
pub mod stamp;
pub mod walk;
pub mod whitelist;
#[cfg(feature = "yara")]
pub mod yara;

pub use batch::scan_many;
pub use cache::ScanCache;
pub use engine::{RuleEngine, ScanResult, Scanner, Verdict, rules_fingerprint, sha256_file};
pub use exclusions::Exclusions;
pub use stamp::FileStamp;
pub use walk::iter_files;
pub use whitelist::Whitelist;
