//! Outil de démonstration / vérification croisée avec le prototype.
//!
//!   cargo run -p scanner_yara --example scan -- --stamp <fichiers…>   → empreintes d'état (JSON, une ligne par fichier)
//!   cargo run -p scanner_yara --example scan -- [--data <dossier>] <chemins…> → analyse (JSON, une ligne par fichier)
//!
//! `--data` : dossier de données du prototype (whitelist.json, scan-exclusions.json, scan-cache.json).

use std::path::PathBuf;
use std::sync::atomic::AtomicBool;

use scanner_yara::{Exclusions, ScanCache, Scanner, Whitelist, iter_files, scan_many, stamp::stamp};

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("--stamp") {
        for a in &args[1..] {
            match stamp(a) {
                Ok(s) => println!("{}", serde_json::json!({"path": a, "size": s.size, "mtime_ns": s.mtime_ns, "ino": s.ino})),
                Err(e) => println!("{}", serde_json::json!({"path": a, "error": e.to_string()})),
            }
        }
        return;
    }
    let mut data: Option<PathBuf> = None;
    if args.first().map(String::as_str) == Some("--data") && args.len() > 1 {
        data = Some(PathBuf::from(args.remove(1)));
        args.remove(0);
    }
    let (wl, ex, cache) = match &data {
        Some(d) => (Whitelist::load(d.join("whitelist.json")).unwrap_or_default(),
                    Exclusions::load(d.join("scan-exclusions.json")).with_builtin([d.join("quarantine")]),
                    ScanCache::load(d.join("scan-cache.json"))),
        None => (Whitelist::default(), Exclusions::default(), ScanCache::default()),
    };
    let scanner = Scanner::new(wl).with_cache(cache);
    let roots: Vec<PathBuf> = args.iter().map(PathBuf::from).collect();
    let no_stop = || false;
    scan_many(&scanner, iter_files(&roots, Some(&ex), None, &no_stop), scanner_yara::batch::default_workers(),
              &AtomicBool::new(false), |r, _| println!("{}", serde_json::to_string(&r).unwrap()));
    if data.is_some() {
        let _ = scanner.cache.as_ref().unwrap().save();
    }
}
