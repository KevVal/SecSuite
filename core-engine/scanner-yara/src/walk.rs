//! Parcours de dossiers : dossiers exclus élagués (jamais listés), liens symboliques et jonctions ignorés,
//! racines imbriquées dédoublonnées — comme `iter_files` du prototype.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::exclusions::Exclusions;
use crate::paths::norm;

/// Filtre facultatif (chemin, taille) → garder ? (ex. extensions de l'analyse rapide).
pub type Accept = dyn Fn(&Path, u64) -> bool + Sync;
/// Demande d'arrêt, consultée entre deux dossiers.
pub type Stop = dyn Fn() -> bool + Sync;

pub struct Walk<'a> {
    roots: std::vec::IntoIter<PathBuf>,
    stack: Vec<PathBuf>,
    pending: std::vec::IntoIter<(PathBuf, u64)>,
    seen: HashSet<String>,
    exclusions: Option<&'a Exclusions>,
    accept: Option<&'a Accept>,
    stop: &'a Stop,
}

/// (chemin, taille) de chaque fichier sous `roots`.
pub fn iter_files<'a>(roots: &[PathBuf], exclusions: Option<&'a Exclusions>, accept: Option<&'a Accept>,
                      stop: &'a Stop) -> Walk<'a> {
    Walk { roots: Vec::from(roots).into_iter(), stack: Vec::new(), pending: Vec::new().into_iter(),
           seen: HashSet::new(), exclusions, accept, stop }
}

impl Walk<'_> {
    fn accepted(&self, p: &Path, size: u64) -> bool {
        !self.exclusions.is_some_and(|e| e.excludes_file(p)) && self.accept.is_none_or(|f| f(p, size))
    }

    fn list(&mut self, dir: PathBuf) -> Vec<(PathBuf, u64)> {
        if !self.seen.insert(norm(&dir)) {
            return Vec::new();
        }
        let Ok(rd) = fs::read_dir(&dir) else { return Vec::new() };
        let mut files = Vec::new();
        for entry in rd.flatten() {
            let Ok(ft) = entry.file_type() else { continue };   // sans suivre les liens
            if ft.is_symlink() {
                continue;   // sous Windows, les jonctions sont aussi signalées comme liens
            }
            let p = entry.path();
            if ft.is_dir() {
                if !self.exclusions.is_some_and(|e| e.excludes_dir(&p)) {
                    self.stack.push(p);
                }
            } else if ft.is_file() {
                let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                if self.accepted(&p, size) {
                    files.push((p, size));
                }
            }
        }
        files
    }
}

impl Iterator for Walk<'_> {
    type Item = (PathBuf, u64);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(item) = self.pending.next() {
                return Some(item);
            }
            if (self.stop)() {
                return None;
            }
            if let Some(dir) = self.stack.pop() {
                self.pending = self.list(dir).into_iter();
                continue;
            }
            let root = self.roots.next()?;
            if root.is_file() {
                let size = root.metadata().map(|m| m.len()).unwrap_or(0);
                if self.accepted(&root, size) {
                    return Some((root, size));
                }
            } else if root.is_dir() && !self.exclusions.is_some_and(|e| e.excludes_dir(&root)) {
                self.stack.push(root);
            }
        }
    }
}
