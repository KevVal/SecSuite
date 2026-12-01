//! Sauvegarde persistante de l'état d'origine de chaque carte et restauration.
//!
//! Fichier : `%APPDATA%\SecuritySuiteAIO\nic\backup.json` (+ journal commun history.log).
//! Une entrée n'est JAMAIS écrasée automatiquement : la première capture est la référence
//! « d'origine ». Seule une re-sauvegarde explicite (`force`) la remplace.

use crate::adapter::{self, Adapter};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct BackupEntry {
    pub instance_id: String,
    pub reg_subkey: String,
    pub description: String,
    pub connection_name: String,
    /// Valeur de `NetworkAddress` au moment de la sauvegarde (None = absente, MAC d'usine utilisée).
    pub original_registry_value: Option<String>,
    /// MAC effective au moment de la sauvegarde.
    pub original_mac: Option<String>,
    /// MAC gravée en usine, si lisible.
    pub permanent_mac: Option<String>,
    pub saved_at: String,
}

#[derive(Serialize, Deserialize, Default, Debug)]
pub struct BackupStore {
    pub version: u32,
    pub computer: String,
    pub entries: Vec<BackupEntry>,
    #[serde(skip)]
    path: PathBuf,
}

/// Répertoire des données du module MAC.
pub fn nic_dir() -> PathBuf {
    platform::data_dir().join("nic")
}

impl BackupStore {
    pub fn load() -> Result<BackupStore, String> {
        Self::load_from(nic_dir().join("backup.json"))
    }

    pub fn load_from(path: PathBuf) -> Result<BackupStore, String> {
        let mut store = match std::fs::read_to_string(&path) {
            Ok(s) => serde_json::from_str::<BackupStore>(&s)
                .map_err(|e| format!("fichier de sauvegarde illisible ({}) : {e}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BackupStore {
                version: 1,
                computer: platform::computer_name(),
                ..Default::default()
            },
            Err(e) => return Err(format!("lecture de {} impossible : {e}", path.display())),
        };
        store.path = path;
        Ok(store)
    }

    /// Écriture atomique (fichier temporaire + renommage) pour ne jamais corrompre la sauvegarde.
    pub fn save(&self) -> Result<(), String> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("création de {} impossible : {e}", dir.display()))?;
        }
        let json = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, json).map_err(|e| format!("écriture de la sauvegarde impossible : {e}"))?;
        std::fs::rename(&tmp, &self.path).map_err(|e| format!("finalisation de la sauvegarde impossible : {e}"))
    }

    pub fn path(&self) -> &PathBuf {
        &self.path
    }

    pub fn get(&self, instance_id: &str) -> Option<&BackupEntry> {
        self.entries.iter().find(|e| e.instance_id.eq_ignore_ascii_case(instance_id))
    }

    /// Ajoute la carte si elle n'est pas encore sauvegardée. Renvoie true si une entrée a été créée.
    /// `force` remplace une entrée existante.
    pub fn capture(&mut self, a: &Adapter, force: bool) -> bool {
        if let Some(pos) = self.entries.iter().position(|e| e.instance_id.eq_ignore_ascii_case(&a.instance_id)) {
            if !force {
                return false;
            }
            self.entries.remove(pos);
        }
        self.entries.push(BackupEntry {
            instance_id: a.instance_id.clone(),
            reg_subkey: a.reg_subkey.clone(),
            description: a.description.clone(),
            connection_name: a.connection_name.clone(),
            original_registry_value: a.registry_override.clone(),
            original_mac: a.current_mac.map(|m| m.to_string()),
            permanent_mac: a.permanent_mac.map(|m| m.to_string()),
            saved_at: platform::now(),
        });
        true
    }
}

/// Indique si l'état actuel du registre diffère de la sauvegarde.
pub fn differs_from_backup(e: &BackupEntry) -> bool {
    norm(adapter::read_registry_override(&e.reg_subkey).as_deref()) != norm(e.original_registry_value.as_deref())
}

fn norm(v: Option<&str>) -> Option<String> {
    v.map(|s| s.trim().to_ascii_uppercase()).filter(|s| !s.is_empty())
}

/// Restaure une carte à son état sauvegardé et la redémarre.
pub fn restore_entry(e: &BackupEntry, restart: bool) -> Result<(), String> {
    adapter::set_registry_override(&e.reg_subkey, e.original_registry_value.as_deref())?;
    if restart {
        adapter::restart_adapter(&e.reg_subkey, &e.connection_name)?;
    }
    platform::log(&format!(
        "RESTAURATION {} [{}] -> {}",
        e.connection_name,
        e.instance_id,
        e.original_registry_value.as_deref().unwrap_or("(MAC d'usine)")
    ));
    Ok(())
}

/// Restaure toutes les cartes modifiées. Renvoie (succès, erreurs).
pub fn restore_all(store: &BackupStore) -> (Vec<String>, Vec<String>) {
    let mut ok = Vec::new();
    let mut err = Vec::new();
    for e in &store.entries {
        if !differs_from_backup(e) {
            continue;
        }
        match restore_entry(e, true) {
            Ok(()) => ok.push(e.connection_name.clone()),
            Err(x) => err.push(format!("{} : {x}", e.connection_name)),
        }
    }
    (ok, err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mac::Mac;

    fn fake(id: &str, over: Option<&str>) -> Adapter {
        Adapter {
            reg_subkey: "0001".into(),
            instance_id: id.into(),
            description: "Test NIC".into(),
            connection_name: "Ethernet".into(),
            current_mac: Some(Mac([0, 0x11, 0x22, 0x33, 0x44, 0x55])),
            permanent_mac: Some(Mac([0, 0x11, 0x22, 0x33, 0x44, 0x55])),
            registry_override: over.map(Into::into),
            connected: true,
            physical: true,
        }
    }

    #[test]
    fn capture_never_overwrites_without_force() {
        let mut s = BackupStore::default();
        assert!(s.capture(&fake("{A}", None), false));
        assert!(!s.capture(&fake("{a}", Some("021122334455")), false));
        assert_eq!(s.get("{A}").unwrap().original_registry_value, None);
        assert!(s.capture(&fake("{A}", Some("021122334455")), true));
        assert_eq!(s.entries.len(), 1);
        assert_eq!(s.get("{A}").unwrap().original_registry_value.as_deref(), Some("021122334455"));
    }

    #[test]
    fn roundtrip_file() {
        let dir = std::env::temp_dir().join(format!("secsuite-nic-test-{}", std::process::id()));
        let path = dir.join("backup.json");
        let mut s = BackupStore::load_from(path.clone()).unwrap();
        s.capture(&fake("{B}", None), false);
        s.save().unwrap();
        let s2 = BackupStore::load_from(path).unwrap();
        assert_eq!(s2.entries.len(), 1);
        assert_eq!(s2.entries[0].original_mac.as_deref(), Some("00-11-22-33-44-55"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn norm_ignores_case_and_blank() {
        assert_eq!(norm(Some(" 02aabb ")), Some("02AABB".into()));
        assert_eq!(norm(Some("")), None);
        assert_eq!(norm(None), None);
    }
}
