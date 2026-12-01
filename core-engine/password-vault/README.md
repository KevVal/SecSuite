# password-vault (Rust) — Phase 2 ✅

Bibliothèque du coffre-fort : Argon2id + AES-256-GCM, effacement mémoire des secrets (`zeroize`),
écriture atomique. Format de fichier v1 **identique** au prototype Python (`docs/architecture.md`).

```powershell
cd core-engine
cargo test -p password_vault                       # 15 tests, dont lecture d'un coffre Python
cargo run -p password_vault --example write_fixture  # régénère la fixture lue par les tests Python
```

API :
```rust
let mut v = Vault::create(path, "maitre", KdfParams::default())?;
v.set("github.com", "alice", "mot-de-passe", "note")?;
v.save()?;
let v = Vault::open(path, "maitre")?;          // Err(VaultError::WrongPassword) si incorrect
let pwd = generate_password(20, true)?;
```

Les fixtures de `tests/fixtures/` utilisent des paramètres Argon2 réduits **pour les tests uniquement**.
