//! `nic_mac` — changement d'adresse MAC des cartes réseau, avec sauvegarde et
//! restauration de l'état d'origine.
//!
//! Porté depuis l'outil autonome MacVault. L'interface graphique n'est pas incluse :
//! ce crate n'expose que la logique (le `desktop-ui` ou l'IPC du `core-engine`
//! l'appellera). Toute écriture dans le registre nécessite des droits administrateur.
//! Cible : Windows.
//!
//! Principe : Windows lit la valeur `NetworkAddress` dans la clé du pilote de la carte
//! (`HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-…}\00XX`). Si elle est
//! présente, le pilote l'utilise à la place de l'adresse gravée en usine ; la carte
//! doit être désactivée/réactivée pour appliquer le changement.

pub mod adapter;
pub mod backup;
pub mod mac;

pub use adapter::Adapter;
pub use mac::Mac;
