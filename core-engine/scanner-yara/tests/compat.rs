//! Compatibilité avec le prototype Python : fixtures produites par `secsuite.scanner` (voir README du crate).

use std::fs;
use std::path::PathBuf;

use scanner_yara::cache::CacheEntry;
use scanner_yara::{Exclusions, FileStamp, ScanCache, Whitelist, fnmatch::fnmatch, paths::norm, rules_fingerprint};
use serde_json::Value;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name)
}

fn json(name: &str) -> Value {
    serde_json::from_str(&fs::read_to_string(fixture(name)).unwrap()).unwrap()
}

#[test]
fn fnmatch_matches_python_table() {
    let cases = json("fnmatch_cases.json");
    let mut bad = Vec::new();
    for c in cases.as_array().unwrap() {
        let (pat, name, want) = (c[0].as_str().unwrap(), c[1].as_str().unwrap(), c[2].as_bool().unwrap());
        if fnmatch(name, pat) != want {
            bad.push(format!("fnmatch({name:?}, {pat:?}) devrait valoir {want}"));
        }
    }
    assert!(bad.is_empty(), "{} écart(s) avec Python :\n{}", bad.len(), bad.join("\n"));
    assert!(cases.as_array().unwrap().len() > 500);
}

#[cfg(windows)]
#[test]
fn path_normalisation_matches_python() {
    for c in json("norm_cases.json").as_array().unwrap() {
        assert_eq!(norm(c[0].as_str().unwrap()), c[1].as_str().unwrap(), "entrée {:?}", c[0]);
    }
}

#[cfg(windows)]
#[test]
fn reads_python_whitelist() {
    let wl = Whitelist::load(fixture("python_whitelist.json")).unwrap();
    assert!(wl.allows_hash(&"a".repeat(64)));
    assert!(wl.allows_hash(&"0123456789ABCDEF".repeat(4)));
    assert!(wl.allows_path(r"c:\program files\éditeur\app.exe"));
    assert!(wl.allows_path(r"C:\Outils\scan.exe"));   // « C:/Outils/../Outils/scan.exe » côté Python
    assert!(!wl.allows_path(r"C:\Outils\autre.exe"));
}

#[cfg(windows)]
#[test]
fn exclusions_decide_like_python() {
    let ex = Exclusions::load(fixture("python_exclusions.json"));
    assert_eq!(ex.patterns().count(), 5);
    for c in json("exclusion_cases.json").as_array().unwrap() {
        let (path, is_dir, want) = (c[0].as_str().unwrap(), c[1].as_bool().unwrap(), c[2].as_bool().unwrap());
        let got = if is_dir { ex.excludes_dir(path) } else { ex.excludes_file(path) };
        assert_eq!(got, want, "{path} (dossier : {is_dir})");
    }
}

#[cfg(windows)]
#[test]
fn reads_python_cache() {
    let meta = json("python_cache_meta.json");
    fn clock() -> f64 {
        1_790_000_000.0 + 60.0
    }
    let cache = ScanCache::load_with_clock(fixture("python_cache.json"), clock);
    assert_eq!(cache.len(), 2);
    let st = FileStamp {
        size: meta["size"].as_u64().unwrap(),
        mtime_ns: meta["mtime_ns"].as_i64().unwrap(),
        ino: meta["ino"].as_u64().unwrap(),
    };
    let e: CacheEntry = cache.lookup(r"C:\Users\Test\Downloads\outil.exe", &st).expect("entrée Python relue");
    assert_eq!(e.sha256, "ab".repeat(32));
    assert_eq!(e.yara_fp.as_deref(), Some("f".repeat(32).as_str()));
    let e2 = cache.lookup(r"c:\users\test\downloads\SANS_YARA.bin", &st).unwrap();
    assert_eq!(e2.yara_fp, None);   // "" côté Python = YARA non passé
    let other = FileStamp { mtime_ns: st.mtime_ns + 1, ..st };
    assert!(cache.lookup(r"C:\Users\Test\Downloads\outil.exe", &other).is_none());
    // expirée pour une horloge 8 jours plus tard
    fn late() -> f64 {
        1_790_000_000.0 + 8.0 * 86_400.0
    }
    assert_eq!(ScanCache::load_with_clock(fixture("python_cache.json"), late).len(), 0);
}

#[test]
fn rules_fingerprint_matches_python() {
    let want = fs::read_to_string(fixture("rules_fingerprint.txt")).unwrap();
    assert_eq!(rules_fingerprint(fixture("rules")), want.trim());
}

/// Écrit les fichiers Rust relus par `prototype-python/tests/test_scanner.py` (sens Rust → Python).
#[test]
fn write_rust_fixtures_for_python() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let wl_path = dir.join("rust_whitelist.json");
    let _ = fs::remove_file(&wl_path);
    let mut wl = Whitelist::load(&wl_path).unwrap();
    wl.add_hash(&"B".repeat(64)).unwrap();
    wl.add_path(r"C:\Program Files\Rust\Outil.exe");
    wl.save().unwrap();

    let mut ex = Exclusions::load(dir.join("rust_exclusions.json"));
    for f in ex.folders().cloned().collect::<Vec<_>>() {
        ex.remove(&f);
    }
    for p in ex.patterns().cloned().collect::<Vec<_>>() {
        ex.remove(&p);
    }
    ex.add_folder(r"D:\SteamLibrary\");
    ex.add_pattern("*.iso").unwrap();
    ex.save().unwrap();

    fn clock() -> f64 {
        1_790_000_100.0
    }
    let cache_path = dir.join("rust_cache.json");
    let _ = fs::remove_file(&cache_path);
    let cache = ScanCache::new(Some(&cache_path)).with_clock(clock);
    let st = FileStamp { size: 77, mtime_ns: 1_700_000_000_000_000_100, ino: 987_654_321 };
    cache.put(r"C:\Users\Test\Rust\a.dll", &st, &"cd".repeat(32), Some("abc"));
    cache.save().unwrap();
    assert!(cache_path.is_file());
}
