//! Format de fichier v1 : Argon2id + AES-256-GCM, en-tête authentifié (AAD).
//!
//! Contrat binaire partagé avec `prototype-python/secsuite/vault/crypto.py`
//! (voir `docs/architecture.md`). Toute modification doit rester compatible.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};
use serde_json::json;
use zeroize::Zeroizing;

use crate::error::{Result, VaultError};

pub const FORMAT_NAME: &str = "secsuite-vault";
pub const FORMAT_VERSION: u32 = 1;
pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const SALT_LEN: usize = 16;

/// Bornes de sécurité appliquées aux paramètres lus depuis un fichier
/// (évite qu'un fichier forgé ne provoque une allocation mémoire démesurée).
const MAX_MEMORY_KIB: u32 = 4 * 1024 * 1024; // 4 GiB
const MAX_ITERATIONS: u32 = 64;
const MAX_LANES: u32 = 64;

pub type Key = Zeroizing<[u8; KEY_LEN]>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Nombre de passes Argon2 (time cost).
    pub iterations: u32,
    /// Mémoire en KiB.
    pub memory_cost: u32,
    /// Parallélisme.
    pub lanes: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self { iterations: 3, memory_cost: 64 * 1024, lanes: 4 }
    }
}

impl KdfParams {
    fn validate(&self) -> Result<()> {
        let ok = (1..=MAX_ITERATIONS).contains(&self.iterations)
            && (1..=MAX_LANES).contains(&self.lanes)
            && self.memory_cost >= 8 * self.lanes
            && self.memory_cost <= MAX_MEMORY_KIB;
        if ok { Ok(()) } else { Err(VaultError::Format("paramètres KDF hors limites".into())) }
    }
}

#[derive(Serialize, Deserialize)]
struct KdfSection {
    name: String,
    iterations: u32,
    memory_cost: u32,
    lanes: u32,
    salt: String,
}

#[derive(Serialize, Deserialize)]
struct CipherSection {
    name: String,
}

#[derive(Serialize, Deserialize)]
struct Document {
    format: String,
    version: u32,
    kdf: KdfSection,
    cipher: CipherSection,
    nonce: String,
    ciphertext: String,
}

pub fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    getrandom::getrandom(&mut buf).map_err(|e| VaultError::Rng(e.to_string()))?;
    Ok(buf)
}

pub fn derive_key(master_password: &str, salt: &[u8], params: KdfParams) -> Result<Key> {
    if master_password.is_empty() {
        return Err(VaultError::InvalidInput("le mot de passe maître ne peut pas être vide".into()));
    }
    params.validate()?;
    let argon_params = Params::new(params.memory_cost, params.iterations, params.lanes, Some(KEY_LEN))
        .map_err(|e| VaultError::Format(format!("paramètres Argon2 invalides : {e}")))?;
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params)
        .hash_password_into(master_password.as_bytes(), salt, key.as_mut())
        .map_err(|e| VaultError::Format(format!("échec Argon2 : {e}")))?;
    Ok(key)
}

/// Données associées : JSON canonique (clés triées, séparateurs compacts) de l'en-tête.
/// serde_json::Value utilise un BTreeMap → clés triées, identique à
/// `json.dumps(header, sort_keys=True, separators=(",", ":"))` côté Python.
fn aad(salt: &[u8], params: KdfParams) -> Vec<u8> {
    json!({
        "format": FORMAT_NAME,
        "version": FORMAT_VERSION,
        "kdf": {
            "name": "argon2id",
            "iterations": params.iterations,
            "memory_cost": params.memory_cost,
            "lanes": params.lanes,
            "salt": B64.encode(salt),
        },
        "cipher": { "name": "aes-256-gcm" },
    })
    .to_string()
    .into_bytes()
}

pub fn encrypt_document(key: &Key, salt: &[u8], params: KdfParams, plaintext: &[u8]) -> Result<String> {
    let nonce: [u8; NONCE_LEN] = random_bytes()?;
    let cipher = Aes256Gcm::new_from_slice(key.as_ref()).expect("clé de 32 octets");
    let aad = aad(salt, params);
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: plaintext, aad: &aad })
        .map_err(|_| VaultError::Format("échec du chiffrement".into()))?;
    let doc = Document {
        format: FORMAT_NAME.into(),
        version: FORMAT_VERSION,
        kdf: KdfSection {
            name: "argon2id".into(),
            iterations: params.iterations,
            memory_cost: params.memory_cost,
            lanes: params.lanes,
            salt: B64.encode(salt),
        },
        cipher: CipherSection { name: "aes-256-gcm".into() },
        nonce: B64.encode(nonce),
        ciphertext: B64.encode(ciphertext),
    };
    Ok(serde_json::to_string_pretty(&doc)?)
}

pub struct Header {
    pub salt: Vec<u8>,
    pub params: KdfParams,
    nonce: Vec<u8>,
    ciphertext: Vec<u8>,
}

pub fn parse_document(document: &str) -> Result<Header> {
    let doc: Document =
        serde_json::from_str(document).map_err(|e| VaultError::Format(format!("JSON invalide : {e}")))?;
    if doc.format != FORMAT_NAME || doc.version != FORMAT_VERSION {
        return Err(VaultError::Format("format de coffre-fort non supporté".into()));
    }
    if doc.kdf.name != "argon2id" || doc.cipher.name != "aes-256-gcm" {
        return Err(VaultError::Format("algorithmes non supportés".into()));
    }
    let b64 = |s: &str| B64.decode(s).map_err(|e| VaultError::Format(format!("base64 invalide : {e}")));
    let header = Header {
        salt: b64(&doc.kdf.salt)?,
        params: KdfParams {
            iterations: doc.kdf.iterations,
            memory_cost: doc.kdf.memory_cost,
            lanes: doc.kdf.lanes,
        },
        nonce: b64(&doc.nonce)?,
        ciphertext: b64(&doc.ciphertext)?,
    };
    if header.nonce.len() != NONCE_LEN {
        return Err(VaultError::Format("nonce de taille invalide".into()));
    }
    header.params.validate()?;
    Ok(header)
}

pub fn decrypt(key: &Key, header: &Header) -> Result<Zeroizing<Vec<u8>>> {
    let cipher = Aes256Gcm::new_from_slice(key.as_ref()).expect("clé de 32 octets");
    let aad = aad(&header.salt, header.params);
    cipher
        .decrypt(Nonce::from_slice(&header.nonce), Payload { msg: &header.ciphertext, aad: &aad })
        .map(Zeroizing::new)
        .map_err(|_| VaultError::WrongPassword)
}

/// Comparaison en temps constant (pas de sortie anticipée sur le premier octet différent).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    std::hint::black_box(diff) == 0
}
