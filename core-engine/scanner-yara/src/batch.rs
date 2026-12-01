//! Analyse parallèle bornée : `workers` fils tirent les fichiers un par un (file bornée à workers × 2 pour
//! les résultats), « arrêter » est pris en compte au fichier près, un plantage sur UN fichier donne un
//! verdict Error sans interrompre l'analyse (profil de test ; le profil release est en `panic = "abort"`).

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, mpsc};
use std::thread;

use crate::engine::{ScanResult, Scanner};

pub const MAX_WORKERS: usize = 4;

pub fn default_workers() -> usize {
    thread::available_parallelism().map(|n| n.get().saturating_sub(1)).unwrap_or(1).clamp(1, MAX_WORKERS)
}

/// `on_result(résultat, taille)` est appelé dans le fil appelant, dans l'ordre de fin d'analyse.
pub fn scan_many<I, F>(scanner: &Scanner, items: I, workers: usize, stop: &AtomicBool, mut on_result: F)
where
    I: Iterator<Item = (PathBuf, u64)> + Send,
    F: FnMut(ScanResult, u64),
{
    let workers = workers.max(1);
    let items = Mutex::new(items);
    let (tx, rx) = mpsc::sync_channel::<(ScanResult, u64)>(workers * 2);
    thread::scope(|s| {
        for _ in 0..workers {
            let tx = tx.clone();
            let items = &items;
            s.spawn(move || loop {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let next = items.lock().unwrap_or_else(|p| p.into_inner()).next();
                let Some((path, size)) = next else { break };
                let res = catch_unwind(AssertUnwindSafe(|| scanner.scan_file(&path)))
                    .unwrap_or_else(|_| ScanResult::error(&path, "erreur interne pendant l'analyse"));
                if tx.send((res, size)).is_err() {
                    break;
                }
            });
        }
        drop(tx);
        for (res, size) in rx {
            on_result(res, size);
        }
    });
}
