//! Moteur YARA natif (`yara-x`, réécriture en Rust de YARA par VirusTotal) — feature `yara`.
//! Un espace de noms par fichier de règles (comme `yara.compile(filepaths={nom: chemin})` du prototype) :
//! deux fichiers peuvent définir une règle du même nom sans conflit.

use std::path::{Path, PathBuf};

use crate::engine::{RuleEngine, rules_fingerprint};

pub struct YaraRules {
    rules: yara_x::Rules,
    fingerprint: String,
}

impl YaraRules {
    /// Compile tous les `*.yar` / `*.yara` du dossier. Aucun fichier → `Ok(None)` (YARA inactif).
    pub fn from_dir(dir: impl AsRef<Path>) -> Result<Option<Self>, String> {
        let dir = dir.as_ref();
        let Ok(rd) = std::fs::read_dir(dir) else { return Ok(None) };
        let mut files: Vec<PathBuf> = rd
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.is_file() && p.extension().and_then(|x| x.to_str()).is_some_and(|x| x.starts_with("yar")))
            .collect();
        if files.is_empty() {
            return Ok(None);
        }
        files.sort();
        let mut compiler = yara_x::Compiler::new();
        for f in &files {
            let src = std::fs::read_to_string(f).map_err(|e| format!("{} : {e}", f.display()))?;
            let ns = f.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
            compiler.new_namespace(&ns);
            compiler.add_source(src.as_str()).map_err(|e| format!("{} : {e}", f.display()))?;
        }
        Ok(Some(Self { rules: compiler.build(), fingerprint: rules_fingerprint(dir) }))
    }

    pub fn from_source(source: &str, fingerprint: &str) -> Result<Self, String> {
        let rules = yara_x::compile(source).map_err(|e| e.to_string())?;
        Ok(Self { rules, fingerprint: fingerprint.to_owned() })
    }
}

impl RuleEngine for YaraRules {
    fn fingerprint(&self) -> String {
        self.fingerprint.clone()
    }

    fn scan_bytes(&self, data: &[u8]) -> Result<Vec<String>, String> {
        let mut scanner = yara_x::Scanner::new(&self.rules);   // non partageable entre fils : un par analyse
        let res = scanner.scan(data).map_err(|e| e.to_string())?;
        Ok(res.matching_rules().map(|r| r.identifier().to_owned()).collect())
    }

    fn scan_path(&self, path: &Path) -> Result<Vec<String>, String> {
        let mut scanner = yara_x::Scanner::new(&self.rules);
        let res = scanner.scan_file(path).map_err(|e| e.to_string())?;
        Ok(res.matching_rules().map(|r| r.identifier().to_owned()).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn real_yara_rules_match() {
        let r = YaraRules::from_source(r#"rule Test_Marker { strings: $a = "MARQUEUR-DE-TEST-AIO" condition: $a }"#, "t")
            .unwrap();
        assert_eq!(r.scan_bytes(b"xx MARQUEUR-DE-TEST-AIO xx").unwrap(), ["Test_Marker"]);
        assert!(r.scan_bytes(b"hello world").unwrap().is_empty());
    }

    #[test]
    fn rules_dir_uses_one_namespace_per_file() {
        let d = tempfile::tempdir().unwrap();
        for (n, m) in [("a.yar", "AAA"), ("b.yara", "BBB")] {
            std::fs::write(d.path().join(n), format!(r#"rule Same {{ strings: $x = "{m}" condition: $x }}"#)).unwrap();
        }
        let r = YaraRules::from_dir(d.path()).unwrap().unwrap();
        assert_eq!(r.scan_bytes(b"-- BBB --").unwrap(), ["Same"]);
        assert_eq!(r.fingerprint(), rules_fingerprint(d.path()));
        assert!(YaraRules::from_dir(d.path().join("absent")).unwrap().is_none());
    }
}
