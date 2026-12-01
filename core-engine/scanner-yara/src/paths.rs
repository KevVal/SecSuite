//! Normalisation des chemins identique à `os.path.normcase(os.path.abspath(p))` du prototype :
//! sous Windows, chemin absolu résolu (`..`, `.`, séparateurs) puis mis en minuscules avec `\`.

use std::path::Path;

/// Clé de comparaison d'un chemin (whitelist, exclusions, cache).
pub fn norm(path: impl AsRef<Path>) -> String {
    let p = path.as_ref();
    let abs = std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf());
    let text = abs.to_string_lossy().into_owned();
    if cfg!(windows) { text.replace('/', "\\").to_lowercase() } else { text }
}

/// Comme [`norm`], sans séparateur final (`C:\Jeux\` → `c:\jeux`) — forme des dossiers d'exclusion.
pub fn norm_dir(path: impl AsRef<Path>) -> String {
    let n = norm(path);
    n.trim_end_matches(['\\', '/']).to_owned()
}

/// `os.path.normcase` seul (pas de résolution) : minuscules et `\` sous Windows.
pub fn normcase(text: &str) -> String {
    if cfg!(windows) { text.replace('/', "\\").to_lowercase() } else { text.to_owned() }
}

pub const SEP: char = if cfg!(windows) { '\\' } else { '/' };
