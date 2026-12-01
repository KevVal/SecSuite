"""Guide illustré des composants du PC : contenu des fiches (en français, traduit à l'affichage).

Format d'une fiche :
  {"name", "summary", "detect" (clé pcinfo.components ou None),
   "sections": [(titre, [puces])], "table": (titre, [en-têtes], [[cellules]]) | None}
Les valeurs numériques (formats, débits…) sont des ordres de grandeur courants, pas des garanties.
"""

from __future__ import annotations

HARDWARE = {
    "cpu": {
        "name": "Processeur (CPU)",
        "detect": "cpu",
        "summary": "Le cerveau du PC : il exécute les programmes et coordonne tous les autres composants.",
        "sections": [
            ("Son rôle", [
                "Exécute les instructions du système, des logiciels et des jeux.",
                "Plus il a de cœurs, plus il traite de tâches en parallèle (montage vidéo, compilation, multitâche).",
                "Une fréquence élevée accélère les tâches qui utilisent peu de cœurs (beaucoup de jeux).",
            ]),
            ("Caractéristiques à connaître", [
                "Cœurs / threads : unités de calcul réelles et virtuelles (Hyper-Threading, SMT).",
                "Fréquence de base et boost (GHz) : vitesse normale et vitesse maximale temporaire.",
                "Cache L2 / L3 : mémoire ultra-rapide intégrée, utile surtout en jeu.",
                "TDP (W) : chaleur à évacuer, détermine le refroidissement nécessaire.",
                "Socket : format du support sur la carte mère (ex. Intel LGA 1700 / 1851, AMD AM4 / AM5) ; il doit correspondre.",
                "Partie graphique intégrée (iGPU) : permet d'afficher une image sans carte graphique.",
            ]),
        ],
        "table": None,
    },
    "motherboard": {
        "name": "Carte mère",
        "detect": "temp",
        "summary": "Le circuit principal sur lequel tous les composants se branchent et communiquent.",
        "sections": [
            ("Son rôle", [
                "Relie le processeur, la mémoire, la carte graphique, le stockage et les périphériques.",
                "Son chipset détermine les fonctions disponibles (nombre de ports USB, de SSD, overclocking).",
                "Contient le BIOS / UEFI, le micrologiciel qui démarre le PC.",
            ]),
            ("Ce qu'il faut vérifier", [
                "Le socket doit correspondre au processeur, et le type de mémoire (DDR4 ou DDR5) aux barrettes.",
                "Les emplacements M.2 pour les SSD NVMe et les ports PCIe pour la carte graphique.",
                "Les étages d'alimentation (VRM) : plus robustes pour un processeur haut de gamme.",
                "Le format doit entrer dans le boîtier (voir tableau).",
            ]),
        ],
        "table": ("Formats de carte mère", ["Format", "Dimensions", "Usage typique"], [
            ["E-ATX", "305 × 330 mm", "Stations de travail, très haut de gamme"],
            ["ATX", "305 × 244 mm", "Le standard : le plus de ports et d'emplacements"],
            ["Micro-ATX", "244 × 244 mm", "PC compacts, budget maîtrisé"],
            ["Mini-ITX", "170 × 170 mm", "Très petits boîtiers, un seul port PCIe"],
        ]),
    },
    "ram": {
        "name": "Mémoire vive (RAM)",
        "detect": "ram",
        "summary": "La mémoire de travail rapide où le PC garde les programmes et les données en cours d'utilisation.",
        "sections": [
            ("Son rôle", [
                "Stocke temporairement ce que le processeur utilise : elle est vidée à l'extinction.",
                "Trop peu de RAM oblige Windows à utiliser le disque, beaucoup plus lent : le PC rame.",
            ]),
            ("Bien choisir", [
                "Capacité : 16 Go pour la bureautique et le jeu, 32 Go pour le jeu exigeant et le montage, 64 Go et plus pour la création lourde.",
                "Type : DDR4 ou DDR5, imposé par la carte mère (ils ne sont pas interchangeables).",
                "Toujours par paires (2 barrettes identiques) pour profiter du double canal (dual channel).",
                "Fréquence (MT/s) et latence (CL) : une fréquence élevée avec une latence basse est plus rapide.",
            ]),
            ("Profils XMP / EXPO", [
                "Par défaut, la mémoire démarre à une fréquence standard (JEDEC), souvent plus basse que celle annoncée sur la boîte.",
                "XMP (Intel) ou EXPO (AMD, DDR5) est un profil enregistré dans la barrette : il s'active en un clic dans le BIOS.",
                "Sans lui, une mémoire vendue 3600 MT/s peut tourner à 2133 ou 2400 MT/s.",
            ]),
        ],
        "table": None,
    },
    "gpu": {
        "name": "Carte graphique (GPU)",
        "detect": "gpu",
        "summary": "Calcule les images affichées à l'écran : jeux, vidéo, 3D et intelligence artificielle.",
        "sections": [
            ("Son rôle", [
                "Transforme les données en images, des dizaines ou centaines de fois par seconde (FPS).",
                "Accélère aussi l'encodage vidéo, le rendu 3D et l'IA.",
                "Graphique intégré (dans le processeur) : suffisant pour la bureautique et la vidéo ; carte dédiée : indispensable pour le jeu exigeant.",
            ]),
            ("Caractéristiques à connaître", [
                "Mémoire vidéo (VRAM) : 8 Go minimum pour jouer en 1080p récent, 12 à 16 Go pour la 1440p et la 4K.",
                "Consommation (W) : détermine la puissance d'alimentation et les connecteurs (8 broches PCIe ou 12V-2x6).",
                "Longueur de la carte : vérifiez qu'elle entre dans le boîtier.",
            ]),
        ],
        "table": None,
    },
    "storage": {
        "name": "Stockage (SSD / disque dur)",
        "detect": "disk",
        "summary": "Conserve durablement le système, les logiciels et vos fichiers, même PC éteint.",
        "sections": [
            ("Son rôle", [
                "Contient Windows, les programmes et les données ; sa vitesse détermine les temps de démarrage et de chargement.",
                "Installez toujours le système sur un SSD : le gain par rapport à un disque dur est spectaculaire.",
            ]),
            ("Bons usages", [
                "SSD NVMe pour le système et les jeux, disque dur pour stocker beaucoup de fichiers à moindre coût.",
                "Gardez 10 à 20 % d'espace libre pour préserver les performances et la durée de vie du SSD.",
                "Un disque peut tomber en panne sans prévenir : appliquez la règle de sauvegarde 3-2-1.",
            ]),
        ],
        "table": ("Débits typiques en lecture", ["Type", "Débit", "Connexion"], [
            ["Disque dur (HDD)", "≈ 150-250 Mo/s", "SATA"],
            ["SSD SATA", "≈ 550 Mo/s", "SATA"],
            ["SSD NVMe PCIe 3.0", "≈ 3 500 Mo/s", "M.2"],
            ["SSD NVMe PCIe 4.0", "≈ 7 000 Mo/s", "M.2"],
            ["SSD NVMe PCIe 5.0", "≈ 12 000 Mo/s et plus", "M.2"],
        ]),
    },
    "psu": {
        "name": "Alimentation (PSU)",
        "detect": None,
        "summary": "Convertit le courant de la prise en tensions stables pour tous les composants.",
        "sections": [
            ("Son rôle", [
                "Fournit 12 V, 5 V et 3,3 V à la carte mère, au processeur, à la carte graphique et aux disques.",
                "Une alimentation de mauvaise qualité peut provoquer des plantages, voire endommager les composants.",
            ]),
            ("Bien choisir", [
                "Puissance : additionnez la consommation du processeur et de la carte graphique, puis ajoutez 30 à 40 % de marge.",
                "Certification 80 PLUS (Bronze, Gold, Platinum, Titanium) : indique le rendement ; Gold est un bon compromis.",
                "Modulaire : on ne branche que les câbles utiles, ce qui améliore la circulation de l'air.",
                "Norme ATX 3.x avec connecteur 12V-2x6 pour les cartes graphiques récentes très gourmandes.",
            ]),
        ],
        "table": None,
    },
    "cooling": {
        "name": "Refroidissement (ventirad, watercooling, ventilateurs)",
        "detect": "temp",
        "summary": "Évacue la chaleur pour que les composants restent rapides, silencieux et durables.",
        "sections": [
            ("Son rôle", [
                "Un composant trop chaud réduit sa fréquence (throttling) pour se protéger : le PC ralentit.",
                "Le refroidissement du processeur se fait par ventirad (radiateur + ventilateur) ou watercooling AIO.",
                "Les ventilateurs du boîtier renouvellent l'air : entrée à l'avant ou en bas, sortie à l'arrière ou en haut.",
            ]),
            ("Températures en charge (repères)", [
                "Processeur : jusqu'à 80-90 °C est courant en charge ; au-delà, vérifiez le refroidissement.",
                "Carte graphique : jusqu'à 80-85 °C est normal en jeu.",
                "SSD NVMe : au-delà de 70 °C, un dissipateur est utile.",
                "Au repos, un PC sain reste généralement entre 30 et 50 °C.",
            ]),
            ("Entretien", [
                "Dépoussiérez les filtres et les ventilateurs tous les 3 à 6 mois (air sec, PC débranché).",
                "Changez la pâte thermique du processeur tous les 3 à 5 ans ou si les températures grimpent.",
            ]),
        ],
        "table": None,
    },
    "case": {
        "name": "Boîtier",
        "detect": None,
        "summary": "Protège les composants, organise la circulation de l'air et fixe le format du PC.",
        "sections": [
            ("Son rôle", [
                "Accueille la carte mère, l'alimentation, le stockage et les ventilateurs.",
                "Un boîtier bien ventilé (façade ajourée) garde tous les composants plus frais.",
            ]),
            ("Compatibilité", [
                "Le format de carte mère pris en charge (ATX, Micro-ATX, Mini-ITX).",
                "La longueur maximale de carte graphique et la hauteur maximale de ventirad.",
                "Les emplacements pour radiateurs de watercooling et ventilateurs supplémentaires.",
            ]),
        ],
        "table": ("Formats de boîtier", ["Format", "Cartes mères acceptées"], [
            ["Grand tour (Full tower)", "E-ATX, ATX, Micro-ATX, Mini-ITX"],
            ["Moyen tour (Mid tower)", "ATX, Micro-ATX, Mini-ITX"],
            ["Mini tour", "Micro-ATX, Mini-ITX"],
            ["Mini-ITX (SFF)", "Mini-ITX"],
        ]),
    },
}

# Titres communs des fiches (affichés par l'interface)
UI_TEXTS = ["Composants du PC", "Sécurité Internet", "Survolez un composant pour voir son nom, cliquez pour tout savoir.",
            "Dans votre PC", "Aucune information détectée pour ce composant.", "←  Tous les composants"]


def texts() -> list[str]:
    """Tous les textes français des fiches (pour l'inventaire des traductions)."""
    out = list(UI_TEXTS)
    for c in HARDWARE.values():
        out += [c["name"], c["summary"]]
        for title, items in c["sections"]:
            out += [title, *items]
        if c["table"]:
            title, headers, rows = c["table"]
            out += [title, *headers, *(cell for row in rows for cell in row)]
    return out


# --- Diagnostic XMP / EXPO --------------------------------------------------------------------------
RAM_TYPES = {20: "DDR", 21: "DDR2", 24: "DDR3", 26: "DDR4", 34: "DDR5", 30: "LPDDR4", 35: "LPDDR5"}
JEDEC_MAX = {"DDR3": 1600, "DDR4": 3200, "DDR5": 5600}  # fréquence standard la plus haute (MT/s)


def xmp_status(inventory: dict | None) -> tuple[str, str, dict]:
    """(état, message français, paramètres) : on | off | standard | soldered | unknown.

    Méthode : Win32_PhysicalMemory donne la vitesse configurée (ConfiguredClockSpeed) et la vitesse
    nominale de la barrette (Speed). Au-dessus du maximum JEDEC → profil actif ; vitesse configurée
    inférieure à la nominale → profil non activé. Résultat présenté comme « probable »."""
    inv = inventory or {}
    sticks = [m for m in inv.get("ram") or [] if m]
    if not sticks:
        return "unknown", "Informations mémoire indisponibles.", {}
    m = sticks[0]
    kind = RAM_TYPES.get(m.get("SMBIOSMemoryType"), "")
    configured = int(m.get("ConfiguredClockSpeed") or 0)
    rated = int(m.get("Speed") or 0)
    cpu = " ".join(str(c.get("Manufacturer", "")) + " " + str(c.get("Name", "")) for c in inv.get("cpu") or []).lower()
    profile = "EXPO" if ("amd" in cpu and kind == "DDR5") else "DOCP / XMP" if "amd" in cpu else "XMP"
    params = {"speed": configured, "rated": rated, "kind": kind or "?", "profile": profile}
    if not configured:
        return "unknown", "Fréquence de la mémoire non communiquée par le système.", params
    if kind.startswith("LP"):
        return "soldered", "Mémoire soudée (LPDDR, ordinateur portable) : la fréquence est fixée par le fabricant, pas de profil à activer.", params
    jedec = JEDEC_MAX.get(kind)
    if jedec and configured > jedec:
        return "on", "Profil {profile} probablement activé : la mémoire fonctionne à {speed} MT/s, au-delà de la norme {kind}.", params
    if rated and configured < rated:
        return "off", ("La mémoire fonctionne à {speed} MT/s alors qu'elle est prévue pour {rated} MT/s : activez le "
                       "profil {profile} dans le BIOS pour gagner en performances."), params
    return "standard", ("Fréquence standard {kind} ({speed} MT/s). Si vos barrettes sont vendues pour une fréquence "
                        "plus élevée, activez le profil {profile} dans le BIOS."), params


XMP_MESSAGES = [
    "Informations mémoire indisponibles.",
    "Fréquence de la mémoire non communiquée par le système.",
    "Mémoire soudée (LPDDR, ordinateur portable) : la fréquence est fixée par le fabricant, pas de profil à activer.",
    "Profil {profile} probablement activé : la mémoire fonctionne à {speed} MT/s, au-delà de la norme {kind}.",
    "La mémoire fonctionne à {speed} MT/s alors qu'elle est prévue pour {rated} MT/s : activez le profil {profile} dans le BIOS pour gagner en performances.",
    "Fréquence standard {kind} ({speed} MT/s). Si vos barrettes sont vendues pour une fréquence plus élevée, activez le profil {profile} dans le BIOS.",
    "Profil mémoire (XMP / EXPO)",
]
