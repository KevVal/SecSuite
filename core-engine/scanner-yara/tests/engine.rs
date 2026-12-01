//! Moteur : mêmes scénarios que `prototype-python/tests/test_scanner.py` (cache, YARA, exclusions, parallèle).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use scanner_yara::{Exclusions, RuleEngine, ScanCache, Scanner, Verdict, Whitelist, iter_files, scan_many, sha256_file};

const HELLO_SHA: &str = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9";

struct FakeRules {
    marker: &'static [u8],
    fp: &'static str,
    calls: AtomicUsize,
}

impl FakeRules {
    fn new(marker: &'static [u8], fp: &'static str) -> Self {
        Self { marker, fp, calls: AtomicUsize::new(0) }
    }
}

impl RuleEngine for FakeRules {
    fn fingerprint(&self) -> String {
        self.fp.into()
    }
    fn scan_bytes(&self, data: &[u8]) -> Result<Vec<String>, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(if data.windows(self.marker.len()).any(|w| w == self.marker) { vec!["Fake".into()] } else { vec![] })
    }
}

/// Moteur partagé entre deux scanners (Box<dyn> exige la possession) : compteur commun.
struct Shared(&'static FakeRules);
impl RuleEngine for Shared {
    fn fingerprint(&self) -> String {
        self.0.fingerprint()
    }
    fn scan_bytes(&self, d: &[u8]) -> Result<Vec<String>, String> {
        self.0.scan_bytes(d)
    }
}

fn setup() -> (tempfile::TempDir, PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("sample.bin");
    fs::write(&f, b"hello world").unwrap();
    (d, f)
}

fn no_stop() -> bool {
    false
}

#[test]
fn sha256_and_basic_verdicts() {
    let (_d, f) = setup();
    assert_eq!(sha256_file(&f).unwrap(), HELLO_SHA);
    let r = Scanner::default().scan_file(&f);
    assert_eq!((r.verdict, r.source.as_str()), (Verdict::Unknown, "signatures"));   // jamais « sain » sans couche
    let r = Scanner::default().with_blocklist([HELLO_SHA.to_uppercase()]).scan_file(&f);
    assert_eq!((r.verdict, r.source.as_str()), (Verdict::Malicious, "signature:sha256"));
    assert_eq!(Scanner::default().scan_file(f.with_file_name("absent")).verdict, Verdict::Error);
}

#[test]
fn whitelist_path_skips_reading_and_hash_wins_over_blocklist() {
    let (_d, f) = setup();
    let mut wl = Whitelist::new();
    wl.add_path(&f);
    let r = Scanner::new(wl).scan_file(&f);
    assert_eq!((r.verdict, r.sha256), (Verdict::Whitelisted, None));
    let mut wl = Whitelist::new();
    wl.add_hash(HELLO_SHA).unwrap();
    let r = Scanner::new(wl).with_blocklist([HELLO_SHA]).scan_file(&f);
    assert_eq!(r.source, "whitelist:sha256");
    assert!(wl_invalid());
}

fn wl_invalid() -> bool {
    Whitelist::new().add_hash("pas-un-hash").is_err()
}

#[test]
fn verdict_strings_match_python_enum() {
    let names: Vec<_> = [Verdict::Whitelisted, Verdict::Clean, Verdict::Malicious, Verdict::Suspicious, Verdict::Unknown,
                         Verdict::Locked, Verdict::Error].iter().map(|v| v.as_str()).collect();
    assert_eq!(names, ["whitelisted", "clean", "malicious", "suspicious", "unknown", "locked", "error"]);
    assert_eq!(serde_json::to_string(&Verdict::Locked).unwrap(), "\"locked\"");
}

#[test]
fn yara_match_and_clean() {
    let (d, f) = setup();
    let bad = d.path().join("bad.bin");
    fs::write(&bad, b"xx MARQUEUR xx").unwrap();
    let s = Scanner::default().with_rules(Box::new(FakeRules::new(b"MARQUEUR", "v1")));
    let r = s.scan_file(&bad);
    assert_eq!((r.verdict, r.details), (Verdict::Malicious, vec!["Fake".to_string()]));
    assert_eq!(s.scan_file(&f).verdict, Verdict::Clean);
}

#[test]
fn cache_skips_reads_until_file_or_rules_change() {
    let (d, f) = setup();
    static RULES: std::sync::OnceLock<FakeRules> = std::sync::OnceLock::new();
    let rules = RULES.get_or_init(|| FakeRules::new(b"MARQUEUR", "v1"));
    let cache_file = d.path().join("cache.json");
    let s = Scanner::default().with_rules(Box::new(Shared(rules))).with_cache(ScanCache::new(Some(&cache_file)));
    assert!(!s.scan_file(&f).cached);
    let again = s.scan_file(&f);
    assert!(again.cached);
    assert_eq!(rules.calls.load(Ordering::SeqCst), 1);   // YARA pas rejoué
    s.cache.as_ref().unwrap().save().unwrap();

    // whitelist ajoutée après coup : appliquée sur l'empreinte en cache
    let mut wl = Whitelist::new();
    wl.add_hash(HELLO_SHA).unwrap();
    let s2 = Scanner::new(wl).with_rules(Box::new(Shared(rules))).with_cache(ScanCache::load(&cache_file));
    assert_eq!(s2.scan_file(&f).verdict, Verdict::Whitelisted);
    assert_eq!(rules.calls.load(Ordering::SeqCst), 1);

    // blocklist ajoutée après coup : menace, et l'entrée disparaît du cache
    let s3 = Scanner::default().with_blocklist([HELLO_SHA]).with_cache(ScanCache::load(&cache_file));
    assert_eq!(s3.scan_file(&f).verdict, Verdict::Malicious);
    assert!(s3.cache.as_ref().unwrap().is_empty());
}

#[test]
fn rules_change_forces_reread_and_can_detect() {
    let (_d, f) = setup();
    fs::write(&f, b"xx MARQUEUR xx").unwrap();
    let cache = ScanCache::default();
    let s = Scanner::default().with_rules(Box::new(FakeRules::new(b"AUTRE", "v1"))).with_cache(cache);
    assert_eq!(s.scan_file(&f).verdict, Verdict::Clean);
    let cache = s.cache.unwrap();
    let s2 = Scanner::default().with_rules(Box::new(FakeRules::new(b"MARQUEUR", "v2"))).with_cache(cache);
    assert_eq!(s2.scan_file(&f).verdict, Verdict::Malicious);
}

#[test]
fn modified_file_is_reread() {
    let (_d, f) = setup();
    let s = Scanner::default().with_cache(ScanCache::default());
    s.scan_file(&f);
    fs::write(&f, b"contenu different, plus long").unwrap();
    let r = s.scan_file(&f);
    assert!(!r.cached);
    assert_ne!(r.sha256.as_deref(), Some(HELLO_SHA));
}

#[cfg(windows)]
#[test]
fn exclusively_locked_file_is_locked_not_error() {
    use std::os::windows::fs::OpenOptionsExt;
    let (_d, f) = setup();
    let _lock = fs::OpenOptions::new().read(true).share_mode(0).open(&f).unwrap();
    let s = Scanner::default().with_cache(ScanCache::default());
    let r = s.scan_file(&f);
    assert_eq!((r.verdict, r.source.as_str()), (Verdict::Locked, "système"));
    assert!(s.cache.as_ref().unwrap().is_empty());   // jamais mis en cache
    assert!(scanner_yara::stamp::stamp(&f).is_ok());  // l'empreinte d'état reste lisible malgré le verrou
}

fn tree() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    for rel in ["jeux/a.exe", "jeux2/b.exe", "proj/node_modules/x/c.js", "proj/main.js", "vm/disk.VHDX", "q/enc.bin"] {
        let p = d.path().join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, b"x").unwrap();
    }
    d
}

fn names(it: impl Iterator<Item = (PathBuf, u64)>) -> Vec<String> {
    let mut v: Vec<_> = it.map(|(p, _)| p.file_name().unwrap().to_string_lossy().into_owned()).collect();
    v.sort();
    v
}

#[test]
fn walk_prunes_exclusions() {
    let d = tree();
    let ex = Exclusions::new([d.path().join("jeux")], ["*.vhdx", "*\\node_modules\\*"]).with_builtin([d.path().join("q")]);
    let roots = vec![d.path().to_path_buf()];
    assert_eq!(names(iter_files(&roots, Some(&ex), None, &no_stop)), ["b.exe", "main.js"]);
    assert_eq!(names(iter_files(&roots, None, None, &no_stop)).len(), 6);
    let only_exe = |p: &Path, _s: u64| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("exe"));
    assert_eq!(names(iter_files(&roots, None, Some(&only_exe), &no_stop)), ["a.exe", "b.exe"]);
    // racines imbriquées : chaque fichier une seule fois
    let nested = vec![d.path().to_path_buf(), d.path().join("proj")];
    assert_eq!(names(iter_files(&nested, None, None, &no_stop)).len(), 6);
}

#[test]
fn exclusion_guards() {
    let mut ex = Exclusions::default();
    for bad in ["*", "*.*", "  "] {
        assert!(ex.add_pattern(bad).is_err());
    }
    ex.add_folder(r"C:\Jeux\");
    assert!(ex.excludes_dir(r"c:\jeux\steam"));
    assert!(!ex.excludes_dir(r"C:\Jeux2"));
}

fn many(n: usize) -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    for i in 0..n {
        fs::write(d.path().join(format!("f{i}.bin")), vec![b'x'; i]).unwrap();
    }
    d
}

#[test]
fn parallel_matches_sequential() {
    let d = many(40);
    let roots = vec![d.path().to_path_buf()];
    let s = Scanner::default();
    let stop = AtomicBool::new(false);
    let collect = |workers| {
        let out = Mutex::new(std::collections::BTreeMap::new());
        scan_many(&s, iter_files(&roots, None, None, &no_stop), workers, &stop, |r, _| {
            out.lock().unwrap().insert(r.path.file_name().unwrap().to_string_lossy().into_owned(), r.sha256);
        });
        out.into_inner().unwrap()
    };
    let (seq, par) = (collect(1), collect(4));
    assert_eq!(seq.len(), 40);
    assert_eq!(seq, par);
}

#[test]
fn stop_is_honoured() {
    let d = many(60);
    let roots = vec![d.path().to_path_buf()];
    let stop = AtomicBool::new(false);
    let mut got = 0;
    scan_many(&Scanner::default(), iter_files(&roots, None, None, &no_stop), 4, &stop, |_, _| {
        got += 1;
        if got == 3 {
            stop.store(true, Ordering::SeqCst);
        }
    });
    assert!((3..60).contains(&got), "{got}");
}

#[test]
fn panicking_rules_on_one_file_do_not_abort() {
    struct Boom;
    impl RuleEngine for Boom {
        fn fingerprint(&self) -> String {
            "boom".into()
        }
        fn scan_bytes(&self, d: &[u8]) -> Result<Vec<String>, String> {
            assert!(d.len() != 7, "bogue simulé");
            Ok(vec![])
        }
    }
    let d = many(20);
    let roots = vec![d.path().to_path_buf()];
    let s = Scanner::default().with_rules(Box::new(Boom));
    let mut results = Vec::new();
    scan_many(&s, iter_files(&roots, None, None, &no_stop), 3, &AtomicBool::new(false), |r, _| results.push(r));
    assert_eq!(results.len(), 20);
    let f7 = results.iter().find(|r| r.path.file_name().unwrap() == "f7.bin").unwrap();
    assert_eq!(f7.verdict, Verdict::Error);
}
