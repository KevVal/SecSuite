//! Whitelist (SHA-256 + chemins absolus), fichier `whitelist.json` partagé avec le prototype :
//! `{"sha256": [...], "paths": [...]}` (empreintes en minuscules, chemins normalisés par [`crate::paths::norm`]).
//! Chargée une fois en mémoire (ensembles) : vérification O(1) AVANT toute analyse lourde (CLAUDE.md §5.3).

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::paths::norm;

#[derive(Default, Serialize, Deserialize)]
struct Doc {
    #[serde(default)]
    sha256: Vec<String>,
    #[serde(default)]
    paths: Vec<String>,
}

#[derive(Debug, Default, Clone)]
pub struct Whitelist {
    hashes: HashSet<String>,
    paths: HashSet<String>,
    storage: Option<PathBuf>,
}

pub fn is_sha256(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit())
}

impl Whitelist {
    pub fn new() -> Self {
        Self::default()
    }

    /// Fichier absent → whitelist vide (comme le prototype). JSON invalide → erreur (ne pas écraser).
    pub fn load(storage: impl AsRef<Path>) -> io::Result<Self> {
        let storage = storage.as_ref().to_path_buf();
        let doc: Doc = match fs::read_to_string(&storage) {
            Ok(text) => serde_json::from_str(&text).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Doc::default(),
            Err(e) => return Err(e),
        };
        Ok(Self {
            hashes: doc.sha256.iter().map(|h| h.trim().to_ascii_lowercase()).collect(),
            paths: doc.paths.iter().map(norm).collect(),
            storage: Some(storage),
        })
    }

    pub fn save(&self) -> io::Result<()> {
        let storage = self.storage.as_ref().ok_or_else(|| io::Error::other("aucun fichier de stockage"))?;
        if let Some(dir) = storage.parent() {
            fs::create_dir_all(dir)?;
        }
        let doc = Doc {
            sha256: self.hashes.iter().cloned().collect::<BTreeSet<_>>().into_iter().collect(),
            paths: self.paths.iter().cloned().collect::<BTreeSet<_>>().into_iter().collect(),
        };
        let tmp = storage.with_extension("json.tmp");
        fs::write(&tmp, serde_json::to_string_pretty(&doc).map_err(io::Error::other)?)?;
        fs::rename(tmp, storage)
    }

    pub fn add_hash(&mut self, sha256: &str) -> Result<(), String> {
        let h = sha256.trim().to_ascii_lowercase();
        if !is_sha256(&h) {
            return Err("Empreinte SHA-256 invalide.".into());
        }
        self.hashes.insert(h);
        Ok(())
    }

    pub fn add_path(&mut self, path: impl AsRef<Path>) {
        self.paths.insert(norm(path));
    }

    pub fn remove_hash(&mut self, sha256: &str) {
        self.hashes.remove(&sha256.trim().to_ascii_lowercase());
    }

    pub fn remove_path(&mut self, path: impl AsRef<Path>) {
        self.paths.remove(&norm(path));
    }

    pub fn allows_path(&self, path: impl AsRef<Path>) -> bool {
        !self.paths.is_empty() && self.paths.contains(&norm(path))
    }

    pub fn allows_hash(&self, sha256: &str) -> bool {
        self.hashes.contains(&sha256.to_ascii_lowercase())
    }

    pub fn hashes(&self) -> impl Iterator<Item = &String> {
        self.hashes.iter()
    }

    pub fn paths(&self) -> impl Iterator<Item = &String> {
        self.paths.iter()
    }
}
