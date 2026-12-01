//! Générateur de mots de passe aléatoires (CSPRNG du système, tirage uniforme).

use crate::crypto::random_bytes;
use crate::error::{Result, VaultError};

const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
const SYMBOLS: &str = "!@#$%^&*()-_=+[]{};:,.?";

/// Jeux de caractères à inclure (identiques au prototype Python).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Charset {
    pub lower: bool,
    pub upper: bool,
    pub digits: bool,
    pub symbols: bool,
}

impl Default for Charset {
    fn default() -> Self {
        Self { lower: true, upper: true, digits: true, symbols: true }
    }
}

impl Charset {
    fn classes(&self) -> Vec<&'static str> {
        [(self.lower, LOWER), (self.upper, UPPER), (self.digits, DIGITS), (self.symbols, SYMBOLS)]
            .into_iter()
            .filter_map(|(on, set)| on.then_some(set))
            .collect()
    }

    /// Taille de l'alphabet (pour l'estimation d'entropie : longueur × log2(taille)).
    pub fn size(&self) -> usize {
        self.classes().iter().map(|c| c.len()).sum()
    }
}

/// Indice uniforme dans `0..n` par rejet (pas de biais modulo).
fn uniform_index(n: usize) -> Result<usize> {
    debug_assert!(n > 0 && n <= 256);
    let limit = 256 - (256 % n);
    loop {
        let [b] = random_bytes::<1>()?;
        if (b as usize) < limit {
            return Ok(b as usize % n);
        }
    }
}

/// Génère un mot de passe contenant au moins un caractère de chaque jeu sélectionné.
pub fn generate_with(length: usize, charset: Charset) -> Result<String> {
    let classes = charset.classes();
    if classes.is_empty() {
        return Err(VaultError::InvalidInput("choisissez au moins un type de caractères".into()));
    }
    if length < classes.len().max(4) || length > 256 {
        return Err(VaultError::InvalidInput("longueur autorisée : 4 à 256 caractères".into()));
    }
    let alphabet: Vec<char> = classes.concat().chars().collect();
    loop {
        let pwd: String = (0..length)
            .map(|_| uniform_index(alphabet.len()).map(|i| alphabet[i]))
            .collect::<Result<_>>()?;
        if classes.iter().all(|cls| pwd.chars().any(|c| cls.contains(c))) {
            return Ok(pwd);
        }
    }
}

/// Raccourci historique : minuscules, majuscules, chiffres (+ symboles si demandé).
pub fn generate_password(length: usize, symbols: bool) -> Result<String> {
    if length < 8 {
        return Err(VaultError::InvalidInput("longueur minimale : 8 caractères".into()));
    }
    generate_with(length, Charset { symbols, ..Charset::default() })
}
