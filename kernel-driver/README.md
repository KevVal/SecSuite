# kernel-driver — Couche Ring 0 (Phase 4)

| Sous-dossier | Windows | Linux |
|---|---|---|
| `minifilter/` | Minifilter FS (WDK) : interception I/O + requête au cache whitelist | eBPF LSM `file_open` |
| `process-monitor/` | `PsSetCreateProcessNotifyRoutineEx`, `ObRegisterCallbacks`, heuristique anti-ransomware | eBPF LSM `bprm_check_security` |

Le pilote ne prend **aucune décision lourde** : il consulte le cache whitelist en mémoire partagée,
puis délègue l'analyse au `core-engine` (CLAUDE.md §5.3).

## Tests (obligatoire : en VM uniquement)
1. VM Windows 11 avec `bcdedit /set testsigning on` et `bcdedit /debug on`.
2. Débogage noyau WinDbg via réseau (KDNET) depuis l'hôte.
3. Snapshot de la VM avant chaque chargement du pilote.

Statut : **non commencé — prérequis manquants sur le poste de développement** :
- Windows Driver Kit (WDK) : seul le SDK est installé (pas d'en-têtes `km/`).
- Une VM de test (Hyper-V ou VMware) avec débogage noyau : ne jamais charger un pilote en cours
  de développement sur la machine hôte (un bug = écran bleu, voire système qui ne démarre plus).
- Un pilote doit être signé (mode test signing en VM ; signature Microsoft/EV pour la diffusion).

Ce pilote résoudra les limites actuelles du prototype : lecture des fichiers verrouillés en
exclusivité, protection en temps réel, températures/puissance CPU sans outil tiers.
