//! Cache des verdicts (`scan-cache.json`, version 1) — même format et mêmes règles que
//! `secsuite/scanner/cache.py` :
//! `{"version": 1, "entries": {chemin_normalisé: [taille, mtime_ns, ino, sha256, yara_fp | "", horodatage]}}`.
//! Une entrée n'est valable que si taille, date et n° de fichier sont identiques et qu'elle a moins de
//! `MAX_AGE`. Menaces, erreurs et fichiers verrouillés ne sont jamais mis en cache (décision du [`crate::Scanner`]).

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value, json};

use crate::paths::norm;
use crate::stamp::FileStamp;
use crate::whitelist::is_sha256;

pub const MAX_AGE: f64 = 7.0 * 24.0 * 3600.0;
pub const MAX_ENTRIES: usize = 300_000;
pub const VERSION: u64 = 1;

#[derive(Debug, Clone, PartialEq)]
pub struct CacheEntry {
    pub stamp: FileStamp,
    pub sha256: String,
    /// Empreinte des règles YARA qui ont déclaré le fichier propre (None = YARA non passé).
    pub yara_fp: Option<String>,
    pub when: f64,
}

pub fn now() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

pub struct ScanCache {
    storage: Option<PathBuf>,
    data: Mutex<HashMap<String, CacheEntry>>,
    dirty: Mutex<bool>,
    pub max_age: f64,
    pub max_entries: usize,
    clock: fn() -> f64,
}

impl Default for ScanCache {
    fn default() -> Self {
        Self::new(None::<PathBuf>)
    }
}

impl ScanCache {
    pub fn new(storage: Option<impl AsRef<Path>>) -> Self {
        Self {
            storage: storage.map(|p| p.as_ref().to_path_buf()),
            data: Mutex::new(HashMap::new()),
            dirty: Mutex::new(false),
            max_age: MAX_AGE,
            max_entries: MAX_ENTRIES,
            clock: now,
        }
    }

    /// Horloge injectable (tests).
    pub fn with_clock(mut self, clock: fn() -> f64) -> Self {
        self.clock = clock;
        self
    }

    /// Fichier absent, corrompu ou d'une autre version → cache vide (jamais d'erreur bloquante).
    pub fn load(storage: impl AsRef<Path>) -> Self {
        Self::load_with_clock(storage, now)
    }

    pub fn load_with_clock(storage: impl AsRef<Path>, clock: fn() -> f64) -> Self {
        let cache = Self::new(Some(storage.as_ref())).with_clock(clock);
        let Ok(text) = fs::read_to_string(storage.as_ref()) else { return cache };
        let Ok(Value::Object(root)) = serde_json::from_str::<Value>(&text) else { return cache };
        if root.get("version").and_then(Value::as_u64) != Some(VERSION) {
            return cache;
        }
        let t = clock();
        let mut data = HashMap::new();
        if let Some(Value::Object(entries)) = root.get("entries") {
            for (k, v) in entries {
                let Some(e) = parse_entry(v) else { continue };
                if t - e.when <= cache.max_age && is_sha256(&e.sha256) {
                    data.insert(k.clone(), e);
                }
            }
        }
        *cache.data.lock().unwrap() = data;
        cache
    }

    pub fn save(&self) -> io::Result<()> {
        let Some(storage) = &self.storage else { return Ok(()) };
        if !*self.dirty.lock().unwrap() {
            return Ok(());
        }
        let payload = {
            let data = self.data.lock().unwrap();
            let mut items: Vec<_> = data.iter().collect();
            items.sort_by(|a, b| b.1.when.total_cmp(&a.1.when));
            let mut entries = Map::new();
            for (k, e) in items.into_iter().take(self.max_entries) {
                entries.insert(
                    k.clone(),
                    json!([e.stamp.size, e.stamp.mtime_ns, e.stamp.ino, e.sha256, e.yara_fp.clone().unwrap_or_default(),
                           (e.when * 10.0).round() / 10.0]),
                );
            }
            json!({"version": VERSION, "entries": entries})
        };
        *self.dirty.lock().unwrap() = false;
        if let Some(dir) = storage.parent() {
            fs::create_dir_all(dir)?;
        }
        let tmp = storage.with_extension("json.tmp");
        fs::write(&tmp, serde_json::to_string(&payload).map_err(io::Error::other)?)?;
        fs::rename(tmp, storage)
    }

    pub fn lookup(&self, path: impl AsRef<Path>, st: &FileStamp) -> Option<CacheEntry> {
        let e = self.data.lock().unwrap().get(&norm(path)).cloned()?;
        (e.stamp == *st && (self.clock)() - e.when <= self.max_age).then_some(e)
    }

    pub fn put(&self, path: impl AsRef<Path>, st: &FileStamp, sha256: &str, yara_fp: Option<&str>) {
        let e = CacheEntry { stamp: *st, sha256: sha256.to_owned(), yara_fp: yara_fp.map(str::to_owned), when: (self.clock)() };
        self.data.lock().unwrap().insert(norm(path), e);
        *self.dirty.lock().unwrap() = true;
    }

    pub fn forget(&self, path: impl AsRef<Path>) {
        if self.data.lock().unwrap().remove(&norm(path)).is_some() {
            *self.dirty.lock().unwrap() = true;
        }
    }

    pub fn clear(&self) {
        self.data.lock().unwrap().clear();
        *self.dirty.lock().unwrap() = true;
    }

    pub fn len(&self) -> usize {
        self.data.lock().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn parse_entry(v: &Value) -> Option<CacheEntry> {
    let a = v.as_array()?;
    if a.len() < 6 {
        return None;
    }
    let fp = a[4].as_str().unwrap_or("");
    Some(CacheEntry {
        stamp: FileStamp { size: a[0].as_u64()?, mtime_ns: a[1].as_i64()?, ino: a[2].as_u64()? },
        sha256: a[3].as_str()?.to_owned(),
        yara_fp: (!fp.is_empty()).then(|| fp.to_owned()),
        when: a[5].as_f64()?,
    })
}
