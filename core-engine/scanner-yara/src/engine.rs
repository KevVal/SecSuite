//! Décision par fichier — miroir de `secsuite/scanner/engine.py` (mêmes verdicts, mêmes sources, mêmes règles
//! de mise en cache). Les libellés de détail restent en français : l'interface les traduit à l'affichage.

use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::cache::{CacheEntry, ScanCache};
use crate::stamp::{FileStamp, stamp};
use crate::whitelist::Whitelist;

pub const CHUNK: usize = 1024 * 1024;
/// Au-delà, le fichier n'est pas gardé en mémoire : les règles le relisent depuis le disque.
pub const RULES_IN_MEMORY_LIMIT: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Whitelisted,
    Clean,
    Malicious,
    Suspicious,
    Unknown,
    /// Ouvert en exclusivité par un autre programme : illisible en mode utilisateur (le minifilter le résoudra).
    Locked,
    Error,
}

impl Verdict {
    /// Valeur texte identique à l'énumération Python (`Verdict.value`).
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Whitelisted => "whitelisted",
            Verdict::Clean => "clean",
            Verdict::Malicious => "malicious",
            Verdict::Suspicious => "suspicious",
            Verdict::Unknown => "unknown",
            Verdict::Locked => "locked",
            Verdict::Error => "error",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanResult {
    pub path: PathBuf,
    pub verdict: Verdict,
    pub sha256: Option<String>,
    pub source: String,
    pub details: Vec<String>,
    pub size: u64,
    /// Empreinte reprise du cache (fichier inchangé).
    pub cached: bool,
}

impl ScanResult {
    pub fn new(path: &Path, verdict: Verdict, sha256: Option<&str>, source: &str, details: Vec<String>) -> Self {
        Self { path: path.to_path_buf(), verdict, sha256: sha256.map(str::to_owned), source: source.to_owned(),
               details, size: 0, cached: false }
    }

    pub fn error(path: &Path, detail: impl Into<String>) -> Self {
        Self::new(path, Verdict::Error, None, "", vec![detail.into()])
    }
}

/// Moteur de règles (YARA…). `fingerprint` identifie le jeu de règles : s'il change, le cache est rejoué.
pub trait RuleEngine: Send + Sync {
    fn fingerprint(&self) -> String;
    fn scan_bytes(&self, data: &[u8]) -> Result<Vec<String>, String>;
    fn scan_path(&self, path: &Path) -> Result<Vec<String>, String> {
        std::fs::read(path).map_err(|e| e.to_string()).and_then(|d| self.scan_bytes(&d))
    }
}

/// Empreinte d'un dossier de règles `*.yar*` (noms + contenus), identique à `rules_fingerprint` du prototype.
pub fn rules_fingerprint(rules_dir: impl AsRef<Path>) -> String {
    let mut h = Sha256::new();
    if let Ok(rd) = std::fs::read_dir(rules_dir) {
        let mut files: Vec<PathBuf> = rd
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.is_file() && p.extension().and_then(|x| x.to_str()).is_some_and(|x| x.starts_with("yar")))
            .collect();
        files.sort_by_key(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()));
        for p in files {
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            h.update(name.as_bytes());
            h.update(b"\0");
            match std::fs::read(&p) {
                Ok(data) => {
                    h.update(&data);
                    h.update(b"\0");
                }
                Err(_) => h.update(b"?\0"),
            }
        }
    }
    let hex = to_hex(&h.finalize());
    hex[..32].to_owned()
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// SHA-256 d'un fichier (+ contenu s'il fait au plus `keep_limit` octets).
pub fn read_and_hash(path: &Path, keep_limit: u64) -> io::Result<(String, Option<Vec<u8>>)> {
    let mut f = File::open(path)?;   // partage lecture/écriture/suppression : comme open_for_read du prototype
    let mut h = Sha256::new();
    let mut buf = vec![0u8; CHUNK];
    let mut kept: Option<Vec<u8>> = (keep_limit > 0).then(Vec::new);
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        if let Some(k) = kept.as_mut() {
            if (k.len() + n) as u64 <= keep_limit {
                k.extend_from_slice(&buf[..n]);
            } else {
                kept = None;
            }
        }
    }
    Ok((to_hex(&h.finalize()), kept))
}

pub fn sha256_file(path: impl AsRef<Path>) -> io::Result<String> {
    read_and_hash(path.as_ref(), 0).map(|(h, _)| h)
}

/// Code Windows → verdict (mêmes catégories que `FileAccessError` du prototype).
fn access_error(path: &Path, e: &io::Error) -> ScanResult {
    match e.raw_os_error() {
        Some(32) | Some(33) => ScanResult::new(path, Verdict::Locked, None, "système",
            vec!["En cours d'utilisation par un autre programme (lecture impossible sans pilote noyau).".into()]),
        Some(225) | Some(226) => ScanResult::new(path, Verdict::Malicious, None, "système",
            vec!["Fichier bloqué par l'antivirus du système (détecté comme menace).".into()]),
        Some(5) | Some(1920) => ScanResult::error(path, "Accès refusé."),
        _ => ScanResult::error(path, e.to_string()),
    }
}

pub struct Scanner {
    pub whitelist: Whitelist,
    pub blocklist: std::collections::HashSet<String>,
    pub rules: Option<Box<dyn RuleEngine>>,
    pub cache: Option<ScanCache>,
    rules_fp: String,
}

impl Default for Scanner {
    fn default() -> Self {
        Self::new(Whitelist::new())
    }
}

impl Scanner {
    pub fn new(whitelist: Whitelist) -> Self {
        Self { whitelist, blocklist: Default::default(), rules: None, cache: None, rules_fp: String::new() }
    }

    pub fn with_blocklist(mut self, hashes: impl IntoIterator<Item = impl AsRef<str>>) -> Self {
        self.blocklist = hashes.into_iter().map(|h| h.as_ref().to_ascii_lowercase()).collect();
        self
    }

    pub fn with_rules(mut self, rules: Box<dyn RuleEngine>) -> Self {
        self.rules_fp = rules.fingerprint();
        self.rules = Some(rules);
        self
    }

    pub fn with_cache(mut self, cache: ScanCache) -> Self {
        self.cache = Some(cache);
        self
    }

    pub fn scan_file(&self, path: impl AsRef<Path>) -> ScanResult {
        let path = path.as_ref();
        if self.whitelist.allows_path(path) {
            return ScanResult::new(path, Verdict::Whitelisted, None, "whitelist:path", vec![]);
        }
        let st: Option<FileStamp> = self.cache.as_ref().and_then(|_| stamp(path).ok());
        let hit: Option<CacheEntry> = match (&self.cache, &st) {
            (Some(c), Some(s)) => c.lookup(path, s),
            _ => None,
        };
        let mut res = self.decide(path, hit.as_ref());
        res.cached = hit.as_ref().is_some_and(|h| res.sha256.as_deref() == Some(h.sha256.as_str()));
        if let (Some(cache), Some(st)) = (&self.cache, st) {
            res.size = st.size;
            let keep = matches!(res.verdict, Verdict::Clean | Verdict::Whitelisted | Verdict::Unknown);
            match (keep, res.sha256.as_deref()) {
                (true, Some(digest)) => {
                    let mut yara_ok = (self.rules.is_some() && res.source != "whitelist:sha256").then(|| self.rules_fp.clone());
                    if yara_ok.is_none()
                        && let Some(h) = hit.as_ref().filter(|h| h.sha256 == digest)
                    {
                        yara_ok = h.yara_fp.clone();   // YARA non repassé (whitelist…) : on garde l'acquis
                    }
                    cache.put(path, &st, digest, yara_ok.as_deref());
                }
                _ => cache.forget(path),
            }
        }
        res
    }

    fn decide(&self, path: &Path, hit: Option<&CacheEntry>) -> ScanResult {
        let limit = if self.rules.is_some() { RULES_IN_MEMORY_LIMIT } else { 0 };
        let (mut digest, mut data) = match hit {
            Some(h) => (h.sha256.clone(), None),   // fichier inchangé : aucune lecture pour whitelist / blocklist
            None => match read_and_hash(path, limit) {
                Ok(v) => v,
                Err(e) => return access_error(path, &e),
            },
        };
        if self.whitelist.allows_hash(&digest) {
            return ScanResult::new(path, Verdict::Whitelisted, Some(&digest), "whitelist:sha256", vec![]);
        }
        if self.blocklist.contains(&digest) {
            return ScanResult::new(path, Verdict::Malicious, Some(&digest), "signature:sha256", vec![]);
        }
        if let Some(rules) = &self.rules {
            let known_clean = hit.is_some_and(|h| h.yara_fp.as_deref() == Some(self.rules_fp.as_str()));
            if !known_clean {
                if hit.is_some() {   // règles modifiées depuis la mise en cache : relecture
                    match read_and_hash(path, limit) {
                        Ok((d, k)) => {
                            digest = d;
                            data = k;
                        }
                        Err(e) => return access_error(path, &e),
                    }
                }
                let matched = match &data {
                    Some(bytes) => rules.scan_bytes(bytes),
                    None => rules.scan_path(path),
                };
                match matched {
                    Err(e) => return ScanResult::new(path, Verdict::Error, Some(&digest), "yara", vec![e]),
                    Ok(m) if !m.is_empty() => return ScanResult::new(path, Verdict::Malicious, Some(&digest), "yara", m),
                    Ok(_) => {}
                }
            }
            return ScanResult::new(path, Verdict::Clean, Some(&digest), "yara+signatures", vec![]);
        }
        // Sans YARA (ni VirusTotal, resté côté Python), une blocklist seule ne permet pas d'affirmer « sain ».
        ScanResult::new(path, Verdict::Unknown, Some(&digest), "signatures",
                        vec!["Aucune couche d'analyse active (règles YARA absentes).".into()])
    }
}
