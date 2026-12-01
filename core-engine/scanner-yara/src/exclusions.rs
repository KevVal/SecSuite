//! Exclusions d'analyse (`scan-exclusions.json` : `{"folders": [...], "patterns": [...]}`), même logique que
//! `secsuite/scanner/exclusions.py` : un dossier exclu couvre ses sous-dossiers (« C:\Jeux » n'exclut pas
//! « C:\Jeux2 ») ; un motif s'applique au nom du fichier, ou au chemin complet s'il contient un séparateur.
//! Les exclusions intégrées (`builtin`, ex. la quarantaine) ne sont jamais enregistrées.

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::fnmatch::fnmatch;
use crate::paths::{SEP, norm_dir, normcase};

#[derive(Default, Serialize, Deserialize)]
struct Doc {
    #[serde(default)]
    folders: Vec<String>,
    #[serde(default)]
    patterns: Vec<String>,
}

#[derive(Debug, Default, Clone)]
pub struct Exclusions {
    folders: HashSet<String>,
    patterns: HashSet<String>,
    builtin: HashSet<String>,
    storage: Option<PathBuf>,
}

impl Exclusions {
    pub fn new<I, J, S, T>(folders: I, patterns: J) -> Self
    where
        I: IntoIterator<Item = S>,
        J: IntoIterator<Item = T>,
        S: AsRef<Path>,
        T: AsRef<str>,
    {
        Self {
            folders: folders.into_iter().map(norm_dir).collect(),
            patterns: patterns.into_iter().map(|p| p.as_ref().trim().to_owned()).filter(|p| !p.is_empty()).collect(),
            ..Self::default()
        }
    }

    /// Fichier absent ou illisible → aucune exclusion (comme le prototype : jamais d'erreur bloquante).
    pub fn load(storage: impl AsRef<Path>) -> Self {
        let storage = storage.as_ref().to_path_buf();
        let doc: Doc = fs::read_to_string(&storage).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
        Self { storage: Some(storage), ..Self::new(doc.folders, doc.patterns) }
    }

    pub fn with_builtin(mut self, folders: impl IntoIterator<Item = impl AsRef<Path>>) -> Self {
        self.builtin.extend(folders.into_iter().map(norm_dir));
        self
    }

    pub fn save(&self) -> io::Result<()> {
        let storage = self.storage.as_ref().ok_or_else(|| io::Error::other("aucun fichier de stockage"))?;
        if let Some(dir) = storage.parent() {
            fs::create_dir_all(dir)?;
        }
        let doc = Doc {
            folders: self.folders.iter().cloned().collect::<BTreeSet<_>>().into_iter().collect(),
            patterns: self.patterns.iter().cloned().collect::<BTreeSet<_>>().into_iter().collect(),
        };
        fs::write(storage, serde_json::to_string_pretty(&doc).map_err(io::Error::other)?)
    }

    pub fn add_folder(&mut self, path: impl AsRef<Path>) {
        self.folders.insert(norm_dir(path));
    }

    pub fn add_pattern(&mut self, pattern: &str) -> Result<(), String> {
        let p = pattern.trim();
        if p.is_empty() || p == "*" || p == "*.*" {
            return Err("Motif trop large : il exclurait tous les fichiers.".into());
        }
        self.patterns.insert(p.to_owned());
        Ok(())
    }

    pub fn remove(&mut self, item: &str) {
        self.patterns.remove(item);
        if !item.is_empty() {
            self.folders.remove(&norm_dir(item));
        }
    }

    pub fn folders(&self) -> impl Iterator<Item = &String> {
        self.folders.iter()
    }

    pub fn patterns(&self) -> impl Iterator<Item = &String> {
        self.patterns.iter()
    }

    fn under(&self, n: &str) -> bool {
        self.folders.iter().chain(self.builtin.iter()).any(|f| {
            n == f || (n.len() > f.len() && n.starts_with(f.as_str()) && n[f.len()..].starts_with(SEP))
        })
    }

    fn matches(&self, n: &str, dir_only: bool) -> bool {
        let name = n.rsplit(SEP).next().unwrap_or(n);
        self.patterns.iter().any(|p| {
            let pat = normcase(p);
            if pat.contains('\\') || pat.contains('/') {
                fnmatch(n, &pat) || (dir_only && fnmatch(&format!("{n}{SEP}"), &pat))
            } else {
                !dir_only && fnmatch(name, &pat)
            }
        })
    }

    pub fn excludes_dir(&self, path: impl AsRef<Path>) -> bool {
        let n = norm_dir(path);
        self.under(&n) || self.matches(&n, true)
    }

    pub fn excludes_file(&self, path: impl AsRef<Path>) -> bool {
        let n = norm_dir(path);
        self.under(&n) || self.matches(&n, false)
    }
}
