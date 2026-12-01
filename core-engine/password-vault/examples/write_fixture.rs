//! Génère `tests/fixtures/rust_v1.json`, relu par les tests du prototype Python
//! (prototype-python/tests/test_vault.py) pour vérifier la compatibilité Rust → Python.
//!
//! cargo run --example write_fixture

use password_vault::{Entry, KdfParams, SecureNote, Vault};
use std::path::PathBuf;

fn main() -> password_vault::Result<()> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rust_v1.json");
    let _ = std::fs::remove_file(&path);
    let mut v = Vault::create(&path, "fixture-pass", KdfParams { iterations: 1, memory_cost: 8 * 1024, lanes: 1 })?;
    v.set("proton.me", "carol", "Rust-é-Pass!", "écrit par Rust")?;
    // Numéro de test public (Visa), aucune vraie carte
    v.set_card("Visa test", password_vault::Card::new("Carol Dupont", "4111 1111 1111 1111", "07/29", "123", "fixture")?)?;
    // Champs ajoutés ensuite (URL, favori, mot de passe du coffre requis) et notes sécurisées
    v.set_entry("Banque", Entry {
        user: "carol@example.org".into(),
        password: "Banque-Pass-42!".into(),
        note: String::new(),
        url: "https://banque.example".into(),
        favorite: true,
        reprompt: true,
    })?;
    v.set_note("Wi-Fi maison", SecureNote {
        content: "SSID : maison
Clé : rust-wifi-é".into(),
        favorite: true,
        reprompt: false,
        updated: "2026-11-18T10:00:00".into(),
    })?;
    v.save()?;
    println!("Écrit : {}", path.display());
    Ok(())
}
