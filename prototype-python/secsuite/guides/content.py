"""Contenu des guides pratiques (navigateurs, Windows, comptes, arnaques, réseau, Tor, sauvegardes).

Format d'un guide :
  {"id", "category", "title", "summary", "minutes",
   "blocks": [("steps", titre, [étapes]) | ("text", texte) | ("tip", texte) | ("warn", texte)],
   "links": [(libellé, uri)]}
Les uri « ms-settings: » ouvrent directement l'écran des Paramètres Windows ; les uri
« edge:// », « chrome:// », « about: » sont à coller dans la barre d'adresse du navigateur.
Les intitulés de menus peuvent légèrement varier selon la version du logiciel.
"""

CATEGORIES = ["Navigateurs", "Windows", "Comptes & mots de passe", "Arnaques & phishing",
              "Réseau & Wi-Fi", "Tor & dark web", "Sauvegardes", "Smartphone"]

GUIDES = [
    # ------------------------------------------------------------------ Navigateurs
    {
        "id": "edge-cookies", "category": "Navigateurs", "minutes": 4,
        "title": "Microsoft Edge : bloquer la collecte de cookies et le pistage",
        "summary": "Bloquer les cookies tiers, activer la protection stricte contre le suivi et effacer les données à la fermeture.",
        "blocks": [
            ("steps", "Bloquer les cookies tiers", [
                "Ouvrez Edge, menu « … » (en haut à droite) → Paramètres.",
                "Section « Cookies et autorisations de site » → « Gérer et supprimer les cookies et les données de site ».",
                "Activez « Bloquer les cookies tiers ».",
                "Optionnel : dans « Bloquer », ajoutez les sites dont vous refusez tout cookie.",
            ]),
            ("steps", "Protection contre le suivi", [
                "Paramètres → « Confidentialité, recherche et services ».",
                "« Protection contre le suivi » : choisissez « Strict ».",
                "Si un site ne fonctionne plus, ajoutez-le en exception plutôt que de baisser le niveau global.",
            ]),
            ("steps", "Effacer automatiquement à la fermeture", [
                "« Confidentialité, recherche et services » → « Effacer les données de navigation ».",
                "« Choisir les éléments à effacer chaque fois que vous fermez le navigateur ».",
                "Activez « Cookies et autres données de site » (et éventuellement l'historique).",
                "Ajoutez en exception les sites où vous voulez rester connecté (messagerie, banque…).",
            ]),
            ("steps", "Limiter les données envoyées à Microsoft", [
                "« Confidentialité, recherche et services » → désactivez « Améliorer la recherche et les produits Microsoft » "
                "et l'envoi des données de diagnostic facultatives.",
                "Désactivez « Publicités personnalisées ».",
            ]),
            ("tip", "Les cookies « tiers » sont ceux des régies publicitaires présentes sur les sites : les bloquer "
                    "supprime l'essentiel du pistage sans casser les connexions aux sites."),
        ],
        "links": [("Cookies Edge", "edge://settings/content/cookies"), ("Confidentialité Edge", "edge://settings/privacy"),
                  ("Effacement à la fermeture", "edge://settings/clearBrowsingDataOnClose")],
    },
    {
        "id": "chrome-privacy", "category": "Navigateurs", "minutes": 4,
        "title": "Google Chrome : cookies, pistage et navigation sécurisée",
        "summary": "Bloquer les cookies tiers, régler les sujets publicitaires et activer la protection renforcée.",
        "blocks": [
            ("steps", "Cookies tiers", [
                "Menu « ⋮ » → Paramètres → « Confidentialité et sécurité » → « Cookies tiers ».",
                "Choisissez « Bloquer les cookies tiers ».",
            ]),
            ("steps", "Confidentialité de la publicité", [
                "« Confidentialité et sécurité » → « Confidentialité de la publicité ».",
                "Désactivez « Sujets des annonces », « Annonces suggérées par le site » et « Mesure des annonces ».",
            ]),
            ("steps", "Navigation sécurisée", [
                "« Confidentialité et sécurité » → « Sécurité ».",
                "Choisissez « Protection renforcée » (alerte sur les sites et téléchargements dangereux).",
                "Activez « Toujours utiliser des connexions sécurisées » (HTTPS).",
            ]),
            ("tip", "Le « Guide de confidentialité » de Chrome (même menu) passe en revue tous ces réglages."),
        ],
        "links": [("Cookies Chrome", "chrome://settings/cookies"), ("Sécurité Chrome", "chrome://settings/security"),
                  ("Publicité Chrome", "chrome://settings/adPrivacy")],
    },
    {
        "id": "firefox-privacy", "category": "Navigateurs", "minutes": 3,
        "title": "Mozilla Firefox : protection renforcée contre le pistage",
        "summary": "Activer le mode Strict et supprimer les cookies à la fermeture.",
        "blocks": [
            ("steps", "Mode Strict", [
                "Menu ☰ → Paramètres → « Vie privée et sécurité ».",
                "« Protection renforcée contre le pistage » : sélectionnez « Stricte ».",
            ]),
            ("steps", "Cookies à la fermeture", [
                "Même page, section « Cookies et données de sites ».",
                "Cochez « Supprimer les cookies et les données des sites à la fermeture de Firefox ».",
                "« Gérer les exceptions » pour garder certaines sessions.",
            ]),
            ("steps", "Mode HTTPS uniquement", [
                "Section « Mode HTTPS uniquement » → « Activer dans toutes les fenêtres ».",
            ]),
        ],
        "links": [("Vie privée Firefox", "about:preferences#privacy")],
    },
    {
        "id": "secure-dns", "category": "Navigateurs", "minutes": 3,
        "title": "Activer le DNS sécurisé (DNS-over-HTTPS)",
        "summary": "Chiffrer vos requêtes DNS pour que votre réseau ou votre FAI ne voie pas les sites consultés.",
        "blocks": [
            ("text", "Chaque visite d'un site commence par une requête DNS, habituellement envoyée en clair. "
                     "Le DNS-over-HTTPS (DoH) la chiffre."),
            ("steps", "Dans Windows 11 (pour toutes les applications)", [
                "Paramètres → Réseau et Internet → Wi-Fi (ou Ethernet) → propriétés de votre connexion.",
                "« Attribution du serveur DNS » → Modifier → Manuel → IPv4 activé.",
                "Saisissez un résolveur compatible (ex. 1.1.1.1 / 1.0.0.1, ou 9.9.9.9 / 149.112.112.112).",
                "« Chiffrement DNS sur HTTPS » : « Activé (modèle automatique) ».",
            ]),
            ("steps", "Dans le navigateur", [
                "Edge : Confidentialité, recherche et services → Sécurité → « Utiliser un DNS sécurisé ».",
                "Chrome : Confidentialité et sécurité → Sécurité → « Utiliser un DNS sécurisé ».",
                "Firefox : Vie privée et sécurité → « DNS via HTTPS » → Protection accrue.",
            ]),
            ("tip", "Quad9 (9.9.9.9) bloque en plus les domaines malveillants connus."),
        ],
        "links": [("Paramètres Wi-Fi", "ms-settings:network-wifi"), ("Paramètres Ethernet", "ms-settings:network-ethernet")],
    },
    {
        "id": "extensions", "category": "Navigateurs", "minutes": 3,
        "title": "Extensions de navigateur : bien les choisir",
        "summary": "Un bloqueur de publicités fiable, et le ménage dans les extensions inutiles.",
        "blocks": [
            ("text", "Une extension peut lire tout ce que vous affichez. Chacune doit être indispensable et provenir "
                     "d'un éditeur reconnu."),
            ("steps", "Bonnes pratiques", [
                "Installez uniquement depuis la boutique officielle du navigateur.",
                "Un bloqueur de contenu open source reconnu (ex. uBlock Origin / uBlock Origin Lite) suffit ; "
                "inutile d'en cumuler plusieurs.",
                "Vérifiez les autorisations demandées : « Lire et modifier toutes vos données sur tous les sites » "
                "doit être justifié.",
                "Supprimez les extensions que vous n'utilisez plus (edge://extensions, chrome://extensions).",
            ]),
            ("warn", "Méfiez-vous des extensions « VPN gratuit », « téléchargeur vidéo » ou « coupons » : "
                     "beaucoup revendent l'historique de navigation."),
        ],
        "links": [("Extensions Edge", "edge://extensions"), ("Extensions Chrome", "chrome://extensions")],
    },
    # ---------------------------------------------------------------------- Windows
    {
        "id": "win-privacy", "category": "Windows", "minutes": 5,
        "title": "Windows 11 : réglages de confidentialité essentiels",
        "summary": "Identifiant publicitaire, données de diagnostic, historique d'activité, localisation, caméra et micro.",
        "blocks": [
            ("steps", "Général", [
                "Paramètres → Confidentialité et sécurité → Général.",
                "Désactivez l'identifiant de publicité, le suivi des lancements d'applications et le contenu suggéré.",
            ]),
            ("steps", "Diagnostics", [
                "« Diagnostics et commentaires » : désactivez « Envoyer des données de diagnostic facultatives ».",
                "Désactivez « Expériences personnalisées » et supprimez les données de diagnostic existantes.",
            ]),
            ("steps", "Historique d'activité", [
                "« Historique des activités » : désactivez la conservation et effacez l'historique.",
            ]),
            ("steps", "Autorisations des applications", [
                "Localisation, Caméra, Microphone : n'autorisez que les applications qui en ont réellement besoin.",
                "Désactivez l'accès pour les applications de bureau que vous ne reconnaissez pas.",
            ]),
        ],
        "links": [("Général", "ms-settings:privacy-general"), ("Diagnostics", "ms-settings:privacy-feedback"),
                  ("Historique", "ms-settings:privacy-activityhistory"), ("Localisation", "ms-settings:privacy-location"),
                  ("Caméra", "ms-settings:privacy-webcam"), ("Microphone", "ms-settings:privacy-microphone")],
    },
    {
        "id": "win-security", "category": "Windows", "minutes": 5,
        "title": "Sécurité Windows : activer les protections intégrées",
        "summary": "Protection en temps réel, anti-ransomware (dossiers contrôlés), SmartScreen et isolation du noyau.",
        "blocks": [
            ("steps", "Protection contre les virus", [
                "Ouvrez « Sécurité Windows » → « Protection contre les virus et menaces ».",
                "Vérifiez que la protection en temps réel, la protection cloud et l'envoi d'échantillons sont activés.",
            ]),
            ("steps", "Protection contre les ransomwares", [
                "Même écran → « Gérer la protection contre les ransomwares ».",
                "Activez « Dispositif d'accès contrôlé aux dossiers ».",
                "Si une application légitime est bloquée, autorisez-la via « Autoriser une application ».",
            ]),
            ("steps", "Contrôle des applications et du navigateur", [
                "Activez « Protection fondée sur la réputation » (SmartScreen) pour les applications et Edge.",
                "Activez le blocage des applications potentiellement indésirables.",
            ]),
            ("steps", "Sécurité de l'appareil", [
                "« Isolation du noyau » → activez « Intégrité de la mémoire » (si vos pilotes sont compatibles).",
            ]),
            ("tip", "Cette suite complète Windows Defender sans le remplacer : gardez-le actif."),
        ],
        "links": [("Sécurité Windows", "ms-settings:windowsdefender")],
    },
    {
        "id": "win-update", "category": "Windows", "minutes": 2,
        "title": "Mises à jour : Windows, pilotes et logiciels",
        "summary": "La majorité des attaques exploitent des failles déjà corrigées.",
        "blocks": [
            ("steps", "Windows Update", [
                "Paramètres → Windows Update → « Rechercher des mises à jour ».",
                "Activez « Recevoir les dernières mises à jour dès qu'elles sont disponibles ».",
                "Options avancées → activez les mises à jour des autres produits Microsoft.",
            ]),
            ("steps", "Logiciels tiers", [
                "Dans un terminal : « winget upgrade » liste les logiciels à mettre à jour, "
                "« winget upgrade --all » les met tous à jour.",
                "Mettez à jour le BIOS/UEFI et les pilotes depuis le site du fabricant du PC uniquement.",
            ]),
        ],
        "links": [("Windows Update", "ms-settings:windowsupdate")],
    },
    {
        "id": "win-encryption", "category": "Windows", "minutes": 4,
        "title": "Chiffrer le disque (BitLocker / chiffrement de l'appareil)",
        "summary": "Protéger vos données en cas de vol ou de perte du PC.",
        "blocks": [
            ("steps", "Activer le chiffrement", [
                "Paramètres → Confidentialité et sécurité → « Chiffrement de l'appareil » (ou BitLocker "
                "sur les éditions Pro).",
                "Activez le chiffrement du lecteur système.",
            ]),
            ("warn", "Sauvegardez la clé de récupération (compte Microsoft, impression ou clé USB) AVANT d'en avoir "
                     "besoin : sans elle, les données sont définitivement perdues en cas de problème."),
        ],
        "links": [("Chiffrement de l'appareil", "ms-settings:deviceencryption")],
    },
    # ------------------------------------------------------- Comptes & mots de passe
    {
        "id": "2fa", "category": "Comptes & mots de passe", "minutes": 4,
        "title": "Activer la double authentification (2FA)",
        "summary": "Même avec votre mot de passe, un pirate ne pourra pas se connecter.",
        "blocks": [
            ("steps", "Par ordre de sécurité", [
                "Clé de sécurité physique / passkey (le plus sûr, résiste au phishing).",
                "Application d'authentification (codes à 6 chiffres générés sur le téléphone).",
                "SMS (mieux que rien, mais vulnérable au détournement de ligne).",
            ]),
            ("steps", "Priorités", [
                "Votre messagerie principale : elle permet de réinitialiser tous les autres comptes.",
                "Banque, Apple/Google/Microsoft, réseaux sociaux, gestionnaire de mots de passe.",
                "Conservez les codes de secours dans le coffre-fort de cette suite.",
            ]),
        ],
        "links": [("Options de connexion Windows", "ms-settings:signinoptions")],
    },
    {
        "id": "passwords", "category": "Comptes & mots de passe", "minutes": 3,
        "title": "Créer et gérer de bons mots de passe",
        "summary": "Un mot de passe unique par site, généré et stocké par un gestionnaire.",
        "blocks": [
            ("steps", "Règles simples", [
                "Un mot de passe différent pour chaque service (la réutilisation est la première cause de piratage).",
                "Mot de passe maître : une phrase de passe de 5 mots aléatoires ou plus.",
                "Laissez le générateur du coffre-fort créer les autres (20 caractères).",
                "Lancez l'audit dans « Identité » pour repérer les mots de passe faibles, réutilisés ou fuités.",
            ]),
            ("warn", "Aucun service légitime ne vous demandera votre mot de passe par e-mail, SMS ou téléphone."),
        ],
        "links": [],
    },
    # ----------------------------------------------------------- Arnaques & phishing
    {
        "id": "phishing", "category": "Arnaques & phishing", "minutes": 5,
        "title": "Reconnaître un e-mail ou un SMS de phishing",
        "summary": "Les signes qui doivent alerter, et les bons réflexes.",
        "blocks": [
            ("steps", "Signaux d'alerte", [
                "Urgence ou menace : « compte suspendu », « dernier rappel », « amende majorée ».",
                "Adresse de l'expéditeur ou lien qui ne correspond pas au vrai domaine (vérifiez-le dans « Sites web »).",
                "Demande de données sensibles : mot de passe, code reçu par SMS, numéro de carte.",
                "Petits frais à régler (colis, renouvellement de carte Vitale, péage…).",
            ]),
            ("steps", "Bons réflexes", [
                "Ne cliquez pas : rendez-vous sur le site officiel en tapant vous-même l'adresse.",
                "SMS frauduleux : transférez-le au 33700.",
                "E-mail frauduleux : signalez-le sur signal-spam.fr.",
                "Victime ? Consultez cybermalveillance.gouv.fr et prévenez votre banque immédiatement.",
            ]),
        ],
        "links": [("Cybermalveillance.gouv.fr", "https://www.cybermalveillance.gouv.fr"),
                  ("Signal Spam", "https://www.signal-spam.fr"),
                  ("Signalement PHAROS", "https://www.internet-signalement.gouv.fr")],
    },
    {
        "id": "tech-support-scam", "category": "Arnaques & phishing", "minutes": 2,
        "title": "Faux support technique et fausses alertes virus",
        "summary": "Une page qui bloque le navigateur en affichant un numéro à appeler est toujours une arnaque.",
        "blocks": [
            ("steps", "Que faire", [
                "N'appelez jamais le numéro affiché et n'installez aucun logiciel de prise en main à distance.",
                "Fermez le navigateur (Ctrl+Maj+Échap → Gestionnaire des tâches → Fin de tâche si nécessaire).",
                "Rouvrez-le sans restaurer les onglets, puis lancez une analyse depuis la page Antivirus.",
            ]),
            ("warn", "Microsoft, Apple ou votre banque ne vous contacteront jamais via une alerte dans le navigateur."),
        ],
        "links": [],
    },
    # -------------------------------------------------------------- Réseau & Wi-Fi
    {
        "id": "public-wifi", "category": "Réseau & Wi-Fi", "minutes": 3,
        "title": "Utiliser un Wi-Fi public sans risque",
        "summary": "Gares, hôtels, cafés : les précautions à prendre.",
        "blocks": [
            ("steps", "Précautions", [
                "Vérifiez le nom exact du réseau auprès de l'établissement (les faux points d'accès sont courants).",
                "Choisissez le profil réseau « Public » dans Windows (désactive le partage).",
                "N'acceptez que des sites en https://, ou activez un VPN de confiance.",
                "Désactivez la connexion automatique aux réseaux ouverts.",
            ]),
        ],
        "links": [("Paramètres Wi-Fi", "ms-settings:network-wifi")],
    },
    {
        "id": "router", "category": "Réseau & Wi-Fi", "minutes": 5,
        "title": "Sécuriser sa box / son routeur",
        "summary": "Les réglages qui empêchent un voisin ou un pirate d'entrer sur votre réseau.",
        "blocks": [
            ("steps", "Réglages", [
                "Changez le mot de passe d'administration par défaut de la box.",
                "Chiffrement Wi-Fi : WPA3 (ou WPA2-AES si un appareil ne le supporte pas) ; jamais WEP ni WPA/TKIP.",
                "Désactivez le WPS et l'administration à distance.",
                "Créez un réseau « invités » séparé pour les visiteurs et les objets connectés.",
                "Appliquez les mises à jour du micrologiciel.",
            ]),
        ],
        "links": [],
    },
    # -------------------------------------------------------------- Tor & dark web
    {
        "id": "tor", "category": "Tor & dark web", "minutes": 5,
        "title": "Tor et les sites .onion : utilisation sûre et légale",
        "summary": "Tor protège l'anonymat, à condition de respecter quelques règles.",
        "blocks": [
            ("text", "Utiliser Tor est légal en France. Il sert aux journalistes, aux lanceurs d'alerte et à toute "
                     "personne souhaitant protéger sa vie privée. Beaucoup de grands sites ont une adresse .onion officielle."),
            ("steps", "Bonnes pratiques", [
                "Téléchargez Tor Browser uniquement depuis torproject.org.",
                "Réglez le « niveau de sécurité » sur « Plus sûr » ou « Le plus sûr ».",
                "N'installez pas d'extensions et ne redimensionnez pas la fenêtre (empreinte du navigateur).",
                "Ne vous connectez pas à vos comptes personnels si vous cherchez l'anonymat.",
                "N'ouvrez pas les documents téléchargés pendant que vous êtes connecté.",
            ]),
            ("steps", "Éviter les faux sites .onion", [
                "Récupérez l'adresse .onion depuis le site officiel en clearweb (en-tête Onion-Location, "
                "bouton « .onion disponible » de Tor Browser).",
                "Ajoutez-la à la base de confiance dans « Sites web » : les clones seront détectés.",
                "Une adresse v3 fait 56 caractères ; les adresses de 16 caractères (v2) ne fonctionnent plus.",
            ]),
            ("warn", "Sur le dark web, la majorité des « boutiques » sont des arnaques. N'y envoyez jamais d'argent."),
        ],
        "links": [("Tor Project", "https://www.torproject.org")],
    },
    # -------------------------------------------------------------- Sauvegardes
    {
        "id": "backup", "category": "Sauvegardes", "minutes": 4,
        "title": "La règle de sauvegarde 3-2-1",
        "summary": "La meilleure protection contre les ransomwares, les pannes et les vols.",
        "blocks": [
            ("steps", "Principe", [
                "3 copies de vos données importantes,",
                "sur 2 supports différents (PC + disque externe, par exemple),",
                "dont 1 hors de chez vous ou hors ligne (cloud chiffré, disque débranché).",
            ]),
            ("steps", "Mise en place sous Windows", [
                "Paramètres → Comptes → Sauvegarde Windows, pour les dossiers et les paramètres.",
                "« Historique des fichiers » (Panneau de configuration) vers un disque externe.",
                "Débranchez le disque après la sauvegarde : un ransomware chiffre aussi les disques connectés.",
                "Testez une restauration de temps en temps.",
            ]),
        ],
        "links": [("Sauvegarde Windows", "ms-settings:backup")],
    },
    # -------------------------------------------------------------- Smartphone
    {
        "id": "smartphone", "category": "Smartphone", "minutes": 4,
        "title": "Smartphone : autorisations, mises à jour et verrouillage",
        "summary": "Les réglages de base pour Android et iPhone.",
        "blocks": [
            ("steps", "Réglages", [
                "Code de verrouillage à 6 chiffres minimum et biométrie.",
                "Mises à jour automatiques du système et des applications.",
                "Revoyez les autorisations : localisation « pendant l'utilisation » seulement, micro et caméra au cas par cas.",
                "Installez les applications uniquement depuis le Play Store ou l'App Store.",
                "Activez la localisation et l'effacement à distance (Localiser / Find My Device).",
            ]),
            ("tip", "Activez la protection contre le transfert de carte SIM auprès de votre opérateur "
                    "(code PIN de SIM + demande de verrouillage)."),
        ],
        "links": [],
    },
]
