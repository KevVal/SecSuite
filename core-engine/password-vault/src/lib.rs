//! Coffre-fort de mots de passe de la Security Suite AIO.
//!
//! - Dérivation de clé : Argon2id (64 MiB, 3 passes, 4 voies par défaut)
//! - Chiffrement : AES-256-GCM, nonce aléatoire à chaque sauvegarde, en-tête en AAD
//! - Format de fichier compatible avec le prototype Python (v1)
//! - Clé et secrets effacés de la mémoire à la libération (`zeroize`)

mod crypto;
mod error;
mod generator;

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub use crypto::KdfParams;
pub use error::{Result, VaultError};
pub use generator::{Charset, generate_password, generate_with};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Entry {
    pub user: String,
    pub password: String,
    #[serde(default)]
    pub note: String,
    /// Adresse de connexion (sert aussi à retrouver le logo du site).
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub favorite: bool,
    /// « Mot de passe du coffre-fort requis » pour afficher/copier/modifier.
    #[serde(default)]
    pub reprompt: bool,
}

/// Carte bancaire. Le numéro est stocké sans espaces, l'expiration au format MM/AA.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Card {
    pub holder: String,
    pub number: String,
    pub expiry: String,
    pub cvv: String,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub reprompt: bool,
}

/// Note sécurisée (texte libre chiffré dans le coffre).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SecureNote {
    pub content: String,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub reprompt: bool,
    /// Date ISO 8601 de dernière modification (informative, fournie par l'appelant).
    #[serde(default)]
    pub updated: String,
}

impl Card {
    /// Valide et normalise les champs (contrôle de Luhn, MM/AA, CVV à 3 ou 4 chiffres).
    pub fn new(holder: &str, number: &str, expiry: &str, cvv: &str, note: &str) -> Result<Self> {
        let invalid = |m: &str| Err(VaultError::InvalidInput(m.into()));
        let holder = holder.split_whitespace().collect::<Vec<_>>().join(" ");
        if holder.is_empty() {
            return invalid("le nom du titulaire est obligatoire");
        }
        let number: String = number.chars().filter(|c| !c.is_whitespace() && *c != '-').collect();
        if !number.chars().all(|c| c.is_ascii_digit()) || !luhn_valid(&number) {
            return invalid("numéro de carte invalide (contrôle de Luhn)");
        }
        let (m, y) = expiry.trim().split_once('/').map(|(m, y)| (m.trim(), y.trim())).unwrap_or(("", ""));
        let month: u32 = m.parse().unwrap_or(0);
        if !(1..=12).contains(&month) || !(y.len() == 2 || y.len() == 4) || !y.chars().all(|c| c.is_ascii_digit()) {
            return invalid("date d'expiration invalide (format MM/AA)");
        }
        let cvv = cvv.trim();
        if !(3..=4).contains(&cvv.len()) || !cvv.chars().all(|c| c.is_ascii_digit()) {
            return invalid("le CVV doit contenir 3 ou 4 chiffres");
        }
        Ok(Self {
            holder,
            number,
            expiry: format!("{month:02}/{}", &y[y.len() - 2..]),
            cvv: cvv.to_owned(),
            note: note.to_owned(),
            favorite: false,
            reprompt: false,
        })
    }
}

/// Algorithme de Luhn (somme de contrôle des numéros de carte).
pub fn luhn_valid(number: &str) -> bool {
    let digits: Vec<u32> = number.chars().filter_map(|c| c.to_digit(10)).collect();
    if !(12..=19).contains(&digits.len()) || digits.len() != number.len() {
        return false;
    }
    let sum: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &d)| if i % 2 == 1 { if d * 2 > 9 { d * 2 - 9 } else { d * 2 } } else { d })
        .sum();
    sum.is_multiple_of(10)
}

#[derive(Serialize, Deserialize)]
struct Payload {
    entries: BTreeMap<String, Entry>,
    /// Absent des coffres antérieurs : vide par défaut.
    #[serde(default)]
    cards: BTreeMap<String, Card>,
    /// Absent des coffres antérieurs aux notes : vide par défaut.
    #[serde(default)]
    notes: BTreeMap<String, SecureNote>,
}

/// Coffre-fort déverrouillé. La clé dérivée n'est jamais écrite sur disque.
pub struct Vault {
    path: PathBuf,
    key: crypto::Key,
    salt: Vec<u8>,
    params: KdfParams,
    entries: BTreeMap<String, Entry>,
    cards: BTreeMap<String, Card>,
    notes: BTreeMap<String, SecureNote>,
}

impl std::fmt::Debug for Vault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Ne jamais afficher la clé ni les mots de passe.
        f.debug_struct("Vault")
            .field("path", &self.path)
            .field("entries", &self.entries.len())
            .field("cards", &self.cards.len())
            .field("notes", &self.notes.len())
            .finish_non_exhaustive()
    }
}

impl Vault {
    /// Crée un nouveau coffre-fort vide et l'écrit sur disque.
    pub fn create(path: impl AsRef<Path>, master_password: &str, params: KdfParams) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if path.exists() {
            return Err(VaultError::AlreadyExists(path.display().to_string()));
        }
        let salt = crypto::random_bytes::<{ crypto::SALT_LEN }>()?.to_vec();
        let key = crypto::derive_key(master_password, &salt, params)?;
        let vault = Self { path, key, salt, params, entries: BTreeMap::new(), cards: BTreeMap::new(), notes: BTreeMap::new() };
        vault.save()?;
        Ok(vault)
    }

    /// Ouvre et déchiffre un coffre-fort existant.
    pub fn open(path: impl AsRef<Path>, master_password: &str) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let document = fs::read_to_string(&path)?;
        let header = crypto::parse_document(&document)?;
        let key = crypto::derive_key(master_password, &header.salt, header.params)?;
        let plaintext = crypto::decrypt(&key, &header)?;
        let payload: Payload = serde_json::from_slice(&plaintext)
            .map_err(|e| VaultError::Format(format!("contenu déchiffré invalide : {e}")))?;
        let Payload { entries, cards, notes } = payload;
        Ok(Self { path, key, salt: header.salt, params: header.params, entries, cards, notes })
    }

    /// Vérifie le mot de passe maître (option « mot de passe du coffre-fort requis »).
    /// Re-dérive la clé Argon2id et compare en temps constant.
    pub fn verify_master(&self, master_password: &str) -> bool {
        match crypto::derive_key(master_password, &self.salt, self.params) {
            Ok(candidate) => crypto::constant_time_eq(candidate.as_slice(), self.key.as_slice()),
            Err(_) => false,
        }
    }

    /// Chiffre et écrit le coffre-fort de manière atomique (fichier temporaire + renommage).
    pub fn save(&self) -> Result<()> {
        let payload = Zeroizing::new(serde_json::to_vec(&Payload {
            entries: self.entries.clone(),
            cards: self.cards.clone(),
            notes: self.notes.clone(),
        })?);
        let document = crypto::encrypt_document(&self.key, &self.salt, self.params, &payload)?;

        let dir = self.path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        fs::create_dir_all(dir)?;
        let suffix: [u8; 8] = crypto::random_bytes()?;
        let tmp = dir.join(format!(
            ".vault-{}.tmp",
            suffix.iter().map(|b| format!("{b:02x}")).collect::<String>()
        ));
        let result = (|| {
            let mut f = fs::File::create(&tmp)?;
            f.write_all(document.as_bytes())?;
            f.sync_all()?;
            drop(f);
            fs::rename(&tmp, &self.path) // remplace la cible de façon atomique (Windows et Unix)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        Ok(result?)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn entries(&self) -> &BTreeMap<String, Entry> {
        &self.entries
    }

    pub fn get(&self, site: &str) -> Option<&Entry> {
        self.entries.get(site)
    }

    pub fn set(&mut self, site: &str, user: &str, password: &str, note: &str) -> Result<()> {
        let site = site.trim();
        if site.is_empty() {
            return Err(VaultError::InvalidInput("le nom du site est obligatoire".into()));
        }
        // Conserve l'URL et les options (favori, protection) d'une entrée existante.
        let (url, favorite, reprompt) =
            self.entries.get(site).map(|e| (e.url.clone(), e.favorite, e.reprompt)).unwrap_or_default();
        self.entries.insert(
            site.to_owned(),
            Entry { user: user.to_owned(), password: password.to_owned(), note: note.to_owned(), url, favorite, reprompt },
        );
        Ok(())
    }

    /// Ajoute ou remplace un identifiant complet (avec URL et options).
    pub fn set_entry(&mut self, site: &str, entry: Entry) -> Result<()> {
        let site = site.trim();
        if site.is_empty() {
            return Err(VaultError::InvalidInput("le nom du site est obligatoire".into()));
        }
        self.entries.insert(site.to_owned(), entry);
        Ok(())
    }

    pub fn delete(&mut self, site: &str) -> Option<()> {
        self.entries.remove(site).map(|_| ())
    }

    pub fn cards(&self) -> &BTreeMap<String, Card> {
        &self.cards
    }

    pub fn set_card(&mut self, label: &str, card: Card) -> Result<()> {
        let label = label.trim();
        if label.is_empty() {
            return Err(VaultError::InvalidInput("donnez un nom à la carte".into()));
        }
        self.cards.insert(label.to_owned(), card);
        Ok(())
    }

    pub fn delete_card(&mut self, label: &str) -> Option<()> {
        self.cards.remove(label).map(|_| ())
    }

    pub fn notes(&self) -> &BTreeMap<String, SecureNote> {
        &self.notes
    }

    pub fn set_note(&mut self, title: &str, note: SecureNote) -> Result<()> {
        let title = title.trim();
        if title.is_empty() {
            return Err(VaultError::InvalidInput("donnez un titre à la note".into()));
        }
        self.notes.insert(title.to_owned(), note);
        Ok(())
    }

    pub fn delete_note(&mut self, title: &str) -> Option<()> {
        self.notes.remove(title).map(|_| ())
    }
}
