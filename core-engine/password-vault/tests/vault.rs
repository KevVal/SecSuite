use std::fs;
use std::path::PathBuf;

use password_vault::{KdfParams, Vault, VaultError, generate_password};
use serde_json::Value;

/// Paramètres réduits : uniquement pour accélérer les tests.
const FAST: KdfParams = KdfParams { iterations: 1, memory_cost: 8 * 1024, lanes: 1 };

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name)
}

fn tmp_vault() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.json");
    (dir, path)
}

fn read_json(path: &PathBuf) -> Value {
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn roundtrip() {
    let (_d, path) = tmp_vault();
    let mut v = Vault::create(&path, "maitre-123", FAST).unwrap();
    v.set("netflix.com", "alice", "s3cr3t", "perso").unwrap();
    v.save().unwrap();
    let v2 = Vault::open(&path, "maitre-123").unwrap();
    let e = v2.get("netflix.com").unwrap();
    assert_eq!((e.user.as_str(), e.password.as_str(), e.note.as_str()), ("alice", "s3cr3t", "perso"));
}

#[test]
fn no_plaintext_on_disk() {
    let (_d, path) = tmp_vault();
    let mut v = Vault::create(&path, "m", FAST).unwrap();
    v.set("site", "user", "MOT-DE-PASSE-UNIQUE", "").unwrap();
    v.save().unwrap();
    assert!(!fs::read_to_string(&path).unwrap().contains("MOT-DE-PASSE-UNIQUE"));
}

#[test]
fn wrong_password() {
    let (_d, path) = tmp_vault();
    Vault::create(&path, "bon", FAST).unwrap();
    assert!(matches!(Vault::open(&path, "mauvais"), Err(VaultError::WrongPassword)));
}

#[test]
fn tampered_ciphertext_detected() {
    let (_d, path) = tmp_vault();
    Vault::create(&path, "bon", FAST).unwrap();
    let mut doc = read_json(&path);
    let ct = doc["ciphertext"].as_str().unwrap().to_owned();
    // Modifie un caractère base64 au milieu du texte chiffré
    let mut bytes = ct.into_bytes();
    let i = bytes.len() / 2;
    bytes[i] = if bytes[i] == b'A' { b'B' } else { b'A' };
    doc["ciphertext"] = Value::String(String::from_utf8(bytes).unwrap());
    fs::write(&path, doc.to_string()).unwrap();
    assert!(matches!(Vault::open(&path, "bon"), Err(VaultError::WrongPassword | VaultError::Format(_))));
}

#[test]
fn tampered_header_detected() {
    let (_d, path) = tmp_vault();
    Vault::create(&path, "bon", KdfParams { iterations: 2, ..FAST }).unwrap();
    let mut doc = read_json(&path);
    doc["kdf"]["iterations"] = 1.into();
    fs::write(&path, doc.to_string()).unwrap();
    assert!(matches!(Vault::open(&path, "bon"), Err(VaultError::WrongPassword)));
}

#[test]
fn absurd_kdf_params_rejected_before_allocation() {
    let (_d, path) = tmp_vault();
    Vault::create(&path, "bon", FAST).unwrap();
    let mut doc = read_json(&path);
    doc["kdf"]["memory_cost"] = u32::MAX.into();
    fs::write(&path, doc.to_string()).unwrap();
    assert!(matches!(Vault::open(&path, "bon"), Err(VaultError::Format(_))));
}

#[test]
fn unique_nonce_per_save() {
    let (_d, path) = tmp_vault();
    let v = Vault::create(&path, "bon", FAST).unwrap();
    let n1 = read_json(&path)["nonce"].clone();
    v.save().unwrap();
    assert_ne!(n1, read_json(&path)["nonce"]);
}

#[test]
fn corrupt_file() {
    let (_d, path) = tmp_vault();
    fs::write(&path, "pas du json").unwrap();
    assert!(matches!(Vault::open(&path, "x"), Err(VaultError::Format(_))));
}

#[test]
fn create_refuses_overwrite() {
    let (_d, path) = tmp_vault();
    Vault::create(&path, "a", FAST).unwrap();
    assert!(matches!(Vault::create(&path, "b", FAST), Err(VaultError::AlreadyExists(_))));
}

#[test]
fn empty_master_and_site_rejected() {
    let (_d, path) = tmp_vault();
    assert!(matches!(Vault::create(&path, "", FAST), Err(VaultError::InvalidInput(_))));
    let mut v = Vault::create(&path, "m", FAST).unwrap();
    assert!(v.set("   ", "u", "p", "").is_err());
}

#[test]
fn delete_entry() {
    let (_d, path) = tmp_vault();
    let mut v = Vault::create(&path, "m", FAST).unwrap();
    v.set("a", "u", "p", "").unwrap();
    assert!(v.delete("a").is_some());
    assert!(v.delete("a").is_none());
}

#[test]
fn debug_output_hides_secrets() {
    let (_d, path) = tmp_vault();
    let mut v = Vault::create(&path, "m", FAST).unwrap();
    v.set("a", "u", "SECRET-XYZ", "").unwrap();
    assert!(!format!("{v:?}").contains("SECRET-XYZ"));
}

#[test]
fn password_generator() {
    let mut seen = std::collections::HashSet::new();
    for _ in 0..50 {
        let p = generate_password(24, true).unwrap();
        assert_eq!(p.chars().count(), 24);
        assert!(p.chars().any(|c| c.is_ascii_digit()) && p.chars().any(|c| c.is_ascii_uppercase()));
        seen.insert(p);
    }
    assert_eq!(seen.len(), 50);
    assert!(generate_password(4, true).is_err());
    assert!(generate_password(12, false).unwrap().chars().all(|c| c.is_ascii_alphanumeric()));
}

#[test]
fn cards_roundtrip_and_validation() {
    use password_vault::Card;
    let (_d, path) = tmp_vault();
    let mut v = Vault::create(&path, "m", FAST).unwrap();
    let card = Card::new("  Jean   Dupont ", "4111-1111-1111-1111", "7/2029", "123", "").unwrap();
    assert_eq!((card.holder.as_str(), card.number.as_str(), card.expiry.as_str()), ("Jean Dupont", "4111111111111111", "07/29"));
    v.set_card("Visa", card).unwrap();
    v.save().unwrap();
    let v2 = Vault::open(&path, "m").unwrap();
    assert_eq!(v2.cards()["Visa"].cvv, "123");
    assert!(!std::fs::read_to_string(&path).unwrap().contains("4111111111111111"));
    assert!(Card::new("A", "4111111111111112", "07/29", "123", "").is_err()); // Luhn
    assert!(Card::new("A", "4111111111111111", "13/29", "123", "").is_err()); // mois
    assert!(Card::new("A", "4111111111111111", "07/29", "12", "").is_err()); // CVV
}

#[test]
fn generator_charsets() {
    use password_vault::{Charset, generate_with};
    let digits_only = Charset { lower: false, upper: false, digits: true, symbols: false };
    let p = generate_with(12, digits_only).unwrap();
    assert!(p.len() == 12 && p.chars().all(|c| c.is_ascii_digit()));
    let lower_upper = Charset { lower: true, upper: true, digits: false, symbols: false };
    let p = generate_with(30, lower_upper).unwrap();
    assert!(p.chars().all(|c| c.is_ascii_alphabetic()) && p.chars().any(|c| c.is_ascii_uppercase()));
    assert_eq!(lower_upper.size(), 52);
    assert!(generate_with(12, Charset { lower: false, upper: false, digits: false, symbols: false }).is_err());
}

// --- Compatibilité avec le prototype Python -------------------------------

#[test]
fn opens_vault_written_by_python_prototype() {
    let v = Vault::open(fixture("python_v1.json"), "fixture-pass").unwrap();
    let e = v.get("netflix.com").unwrap();
    assert_eq!(e.user, "alice@example.org");
    assert_eq!(e.password, "S3cr3t-é!");
    assert_eq!(e.note, "compte famille");
    assert_eq!(v.get("github.com").unwrap().note, "");
}

#[test]
fn python_fixture_rejects_wrong_password() {
    assert!(matches!(Vault::open(fixture("python_v1.json"), "faux"), Err(VaultError::WrongPassword)));
}

#[test]
fn notes_favorites_and_reprompt_roundtrip() {
    let (_d, path) = tmp_vault();
    let mut v = Vault::create(&path, "maitre", FAST).unwrap();
    v.set_entry("Banque", password_vault::Entry {
        user: "u".into(), password: "p".into(), note: String::new(),
        url: "https://banque.example".into(), favorite: true, reprompt: true,
    }).unwrap();
    // set() conserve l'URL et les options de l'entrée existante
    v.set("Banque", "u2", "p2", "").unwrap();
    v.set_note("Wi-Fi", password_vault::SecureNote {
        content: "clé".into(), favorite: true, reprompt: true, updated: String::new(),
    }).unwrap();
    v.save().unwrap();
    let mut v = Vault::open(&path, "maitre").unwrap();
    let e = v.get("Banque").unwrap();
    assert_eq!((e.user.as_str(), e.url.as_str(), e.favorite, e.reprompt), ("u2", "https://banque.example", true, true));
    let n = &v.notes()["Wi-Fi"];
    assert_eq!((n.content.as_str(), n.favorite, n.reprompt), ("clé", true, true));
    let n = n.clone();
    assert!(v.set_note("  ", n).is_err());
}

#[test]
fn verify_master_password() {
    let (_d, path) = tmp_vault();
    let v = Vault::create(&path, "maitre", FAST).unwrap();
    assert!(v.verify_master("maitre"));
    assert!(!v.verify_master("faux"));
    assert!(!v.verify_master(""));
}

#[test]
fn old_python_fixture_has_no_notes_and_default_flags() {
    let v = Vault::open(fixture("python_v1.json"), "fixture-pass").unwrap();
    assert!(v.notes().is_empty());
    assert!(v.entries().values().all(|e| !e.favorite && !e.reprompt && e.url.is_empty()));
}

#[test]
fn opens_python_vault_with_notes() {
    let v = Vault::open(fixture("python_v1_notes.json"), "fixture-pass").unwrap();
    let e = v.get("Banque").unwrap();
    assert_eq!((e.url.as_str(), e.favorite, e.reprompt), ("https://banque.example", true, true));
    let n = &v.notes()["Codes de secours"];
    assert_eq!(n.content, "1234-5678
écrit par Python");
    assert!(n.reprompt && !n.favorite);
    assert!(v.cards()["Visa test"].favorite);
}
