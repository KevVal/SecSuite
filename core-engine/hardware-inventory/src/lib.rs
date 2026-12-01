//! `hardware_inventory` — inventaire matériel en LECTURE SEULE + détection de
//! changement de composant (rôle « Moniteur d'intégrité système / FIM »).
//!
//! Ce crate n'écrit JAMAIS d'identifiant matériel. Il lit les informations exposées
//! par Windows (WMI/CIM), les sauvegarde et compare l'état courant à la dernière
//! sauvegarde pour signaler un composant remplacé, ajouté ou retiré.
//! Équivalent Rust de `prototype-python/secsuite/pcinfo/` (partie identifiants).

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct HwItem {
    pub category: String,
    /// Nom lisible du composant ("Intel Core i7-…", "Samsung SSD 980").
    pub label: String,
    /// Identifiant stable : numéro de série ou ID matériel (peut être vide).
    pub serial: String,
    /// Détails complémentaires affichés à l'utilisateur.
    pub info: String,
}

impl HwItem {
    /// Clé d'identité d'un emplacement matériel (indépendante du numéro de série,
    /// pour détecter un composant *remplacé* au même emplacement).
    fn slot_key(&self) -> String {
        format!("{}|{}", self.category, self.label)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct HwSnapshot {
    pub version: u32,
    pub computer: String,
    pub captured_at: String,
    pub items: Vec<HwItem>,
}

pub fn snapshot_path() -> PathBuf {
    platform::data_dir().join("hardware.json")
}

/// Résultat d'une comparaison entre l'inventaire courant et la sauvegarde.
#[derive(Debug, Default)]
pub struct HwDiff {
    pub added: Vec<HwItem>,
    pub removed: Vec<HwItem>,
    /// (emplacement, ancien numéro de série, nouveau numéro de série)
    pub changed: Vec<(String, String, String)>,
}

impl HwDiff {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.changed.is_empty()
    }
}

// Un seul appel PowerShell récupère tout l'inventaire (coûteux sinon).
const SCRIPT: &str = r#"
$ErrorActionPreference='SilentlyContinue'
$o=[ordered]@{}
$o.cpu   = Get-CimInstance Win32_Processor      | Select-Object Name,ProcessorId,NumberOfCores,NumberOfLogicalProcessors,MaxClockSpeed
$o.gpu   = Get-CimInstance Win32_VideoController | Select-Object Name,PNPDeviceID,DriverVersion,AdapterRAM
$o.ram   = Get-CimInstance Win32_PhysicalMemory  | Select-Object DeviceLocator,Manufacturer,PartNumber,SerialNumber,Capacity,Speed
$o.board = Get-CimInstance Win32_BaseBoard       | Select-Object Manufacturer,Product,SerialNumber
$o.bios  = Get-CimInstance Win32_BIOS            | Select-Object Manufacturer,SerialNumber,SMBIOSBIOSVersion
$o.csp   = Get-CimInstance Win32_ComputerSystemProduct | Select-Object Name,IdentifyingNumber,UUID
$o.disk  = Get-CimInstance Win32_DiskDrive       | Select-Object Model,SerialNumber,InterfaceType,Size,MediaType
$o | ConvertTo-Json -Depth 4 -Compress
"#;

/// Lit l'inventaire matériel courant (lecture seule).
pub fn gather() -> Result<Vec<HwItem>, String> {
    let json = platform::powershell(SCRIPT)?;
    let v: serde_json::Value =
        serde_json::from_str(json.trim()).map_err(|e| format!("inventaire illisible : {e}"))?;
    Ok(parse_inventory(&v))
}

/// Construit la liste des composants à partir du JSON CIM (séparé pour être testable).
pub fn parse_inventory(v: &serde_json::Value) -> Vec<HwItem> {
    let mut items = Vec::new();

    for obj in section(v, "cpu") {
        items.push(HwItem {
            category: "Processeur".into(),
            label: s(obj, "Name"),
            serial: s(obj, "ProcessorId"),
            info: format!(
                "{} cœurs / {} threads · {} MHz",
                s(obj, "NumberOfCores"),
                s(obj, "NumberOfLogicalProcessors"),
                s(obj, "MaxClockSpeed")
            ),
        });
    }
    for obj in section(v, "gpu") {
        let vram = num(obj, "AdapterRAM");
        items.push(HwItem {
            category: "Carte graphique".into(),
            label: s(obj, "Name"),
            serial: s(obj, "PNPDeviceID"),
            info: format!("Pilote {} · {}", s(obj, "DriverVersion"), human_bytes(vram)),
        });
    }
    for obj in section(v, "ram") {
        items.push(HwItem {
            category: "Mémoire (RAM)".into(),
            label: format!("{} — {}", s(obj, "DeviceLocator"), trim_or(s(obj, "PartNumber"), "barrette")),
            serial: s(obj, "SerialNumber"),
            info: format!(
                "{} · {} · {} MHz",
                human_bytes(num(obj, "Capacity")),
                trim_or(s(obj, "Manufacturer"), "fabricant inconnu"),
                s(obj, "Speed")
            ),
        });
    }
    for obj in section(v, "board") {
        items.push(HwItem {
            category: "Carte mère".into(),
            label: format!("{} {}", s(obj, "Manufacturer"), s(obj, "Product")),
            serial: s(obj, "SerialNumber"),
            info: String::new(),
        });
    }
    for obj in section(v, "bios") {
        items.push(HwItem {
            category: "BIOS / UEFI".into(),
            label: format!("{} {}", s(obj, "Manufacturer"), s(obj, "SMBIOSBIOSVersion")),
            serial: s(obj, "SerialNumber"),
            info: String::new(),
        });
    }
    for obj in section(v, "csp") {
        items.push(HwItem {
            category: "Machine".into(),
            label: trim_or(s(obj, "Name"), "Système"),
            serial: s(obj, "IdentifyingNumber"),
            info: format!("UUID {}", s(obj, "UUID")),
        });
    }
    for obj in section(v, "disk") {
        let media = s(obj, "MediaType");
        let kind = if media.to_lowercase().contains("ssd") { "SSD" } else { "HDD/SSD" };
        items.push(HwItem {
            category: "Disque".into(),
            label: s(obj, "Model"),
            serial: s(obj, "SerialNumber").trim().to_string(),
            info: format!("{} · {} · {}", human_bytes(num(obj, "Size")), trim_or(s(obj, "InterfaceType"), "?"), kind),
        });
    }
    items
}

pub fn load_snapshot() -> Option<HwSnapshot> {
    let txt = std::fs::read_to_string(snapshot_path()).ok()?;
    serde_json::from_str(&txt).ok()
}

pub fn save_snapshot(items: &[HwItem]) -> Result<HwSnapshot, String> {
    let snap = HwSnapshot {
        version: 1,
        computer: platform::computer_name(),
        captured_at: platform::now(),
        items: items.to_vec(),
    };
    let path = snapshot_path();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    let json = serde_json::to_string_pretty(&snap).map_err(|e| e.to_string())?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, json).map_err(|e| format!("écriture impossible : {e}"))?;
    std::fs::rename(&tmp, &path).map_err(|e| format!("finalisation impossible : {e}"))?;
    platform::log(&format!("INVENTAIRE matériel sauvegardé ({} composants)", items.len()));
    Ok(snap)
}

/// Compare l'inventaire courant à une sauvegarde.
pub fn diff(current: &[HwItem], saved: &[HwItem]) -> HwDiff {
    let mut d = HwDiff::default();
    for c in current {
        match saved.iter().find(|s| s.slot_key() == c.slot_key()) {
            None => d.added.push(c.clone()),
            Some(s) if s.serial != c.serial && !s.serial.is_empty() => {
                d.changed.push((c.slot_key(), s.serial.clone(), c.serial.clone()));
            }
            _ => {}
        }
    }
    for s in saved {
        if !current.iter().any(|c| c.slot_key() == s.slot_key()) {
            d.removed.push(s.clone());
        }
    }
    d
}

// --- helpers de parsing JSON -----------------------------------------------

/// Renvoie toujours une liste d'objets, qu'une section soit un objet unique,
/// un tableau ou absente (WMI sérialise un objet seul sans tableau).
fn section<'a>(v: &'a serde_json::Value, key: &str) -> Vec<&'a serde_json::Value> {
    match v.get(key) {
        Some(serde_json::Value::Array(a)) => a.iter().collect(),
        Some(serde_json::Value::Object(_)) => vec![&v[key]],
        _ => Vec::new(),
    }
}

fn s(obj: &serde_json::Value, key: &str) -> String {
    match obj.get(key) {
        Some(serde_json::Value::String(x)) => x.trim().to_string(),
        Some(serde_json::Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

fn num(obj: &serde_json::Value, key: &str) -> u64 {
    match obj.get(key) {
        Some(serde_json::Value::Number(n)) => n.as_u64().unwrap_or(0),
        Some(serde_json::Value::String(x)) => x.trim().parse().unwrap_or(0),
        _ => 0,
    }
}

fn trim_or(s: String, fallback: &str) -> String {
    let t = s.trim();
    if t.is_empty() { fallback.to_string() } else { t.to_string() }
}

fn human_bytes(b: u64) -> String {
    if b == 0 {
        return "—".into();
    }
    const U: [&str; 5] = ["o", "Ko", "Mo", "Go", "To"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i >= 3 { format!("{v:.1} {}", U[i]) } else { format!("{v:.0} {}", U[i]) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(cat: &str, label: &str, serial: &str) -> HwItem {
        HwItem { category: cat.into(), label: label.into(), serial: serial.into(), info: String::new() }
    }

    #[test]
    fn diff_detects_added_removed_changed() {
        let saved = vec![
            item("Disque", "SSD A", "SN-1"),
            item("Mémoire (RAM)", "Slot0 — PN1", "RAM-1"),
        ];
        let current = vec![
            item("Disque", "SSD A", "SN-2"),      // même emplacement, série différente -> changed
            item("Carte graphique", "RTX", "GPU"), // nouveau -> added
            // RAM disparue -> removed
        ];
        let d = diff(&current, &saved);
        assert_eq!(d.changed.len(), 1);
        assert_eq!(d.changed[0].1, "SN-1");
        assert_eq!(d.changed[0].2, "SN-2");
        assert_eq!(d.added.len(), 1);
        assert_eq!(d.removed.len(), 1);
        assert_eq!(d.removed[0].label, "Slot0 — PN1");
    }

    #[test]
    fn empty_serial_is_not_a_change() {
        let saved = vec![item("Carte mère", "ASUS", "")];
        let current = vec![item("Carte mère", "ASUS", "To be filled by O.E.M.")];
        assert!(diff(&current, &saved).is_empty());
    }

    #[test]
    fn parse_inventory_handles_object_and_array() {
        // cpu = objet unique, disk = tableau (comportement réel de ConvertTo-Json).
        let v: serde_json::Value = serde_json::from_str(
            r#"{"cpu":{"Name":"CPU X","ProcessorId":"ID1","NumberOfCores":4},
                "disk":[{"Model":"SSD A","SerialMumber":"x","Size":1000},{"Model":"HDD B","Size":2000}]}"#,
        )
        .unwrap();
        let items = parse_inventory(&v);
        assert_eq!(items.iter().filter(|i| i.category == "Processeur").count(), 1);
        assert_eq!(items.iter().filter(|i| i.category == "Disque").count(), 2);
    }

    #[test]
    fn human_bytes_scales() {
        assert_eq!(human_bytes(0), "—");
        assert_eq!(human_bytes(1024), "1 Ko");
        assert_eq!(human_bytes(16 * 1024 * 1024 * 1024), "16.0 Go");
    }
}
