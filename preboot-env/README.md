# preboot-env — Environnement Pre-OS (Phase 4)

Environnement autonome chargé en RAM via UEFI/BCD **avant** l'OS principal.
Règle absolue : **lecture seule**. Aucune écriture sur la table de partition, aucun formatage ;
la quarantaine n'est appliquée qu'après validation explicite de l'utilisateur.

| Sous-dossier | Rôle | Techno pressentie |
|---|---|---|
| `boot-scanner/` | Analyse MBR/GPT, ESP, détection bootkits, scan des fichiers critiques montés en RO | C/C++ (EDK2) ou Rust `no_std` |
| `ui-preboot/` | Interface graphique légère | ImGui / Qt sur LiveLinux ou WinPE |

Statut : **non commencé**. Tests uniquement en VM (QEMU + OVMF), jamais sur la machine hôte.
