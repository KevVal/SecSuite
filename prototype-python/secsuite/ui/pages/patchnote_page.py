"""Page « Notes de version » (patchnote) : historique des versions avec un menu déroulant.

Le contenu des notes est stocké en français (le français EST la clé i18n) et TRADUIT À L'AFFICHAGE :
titres de version et puces passent par tr() ; les chaînes sont enregistrées pour l'extracteur dans
i18n/extract.display_keys() (sinon test_i18n ne les verrait pas). Chaque version liste ses Ajouts ;
les Modifications / Suppressions référencent la version concernée."""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk

from ...i18n import tr
from .. import theme as T
from ..widgets import Card, label, page_header

# Historique, de la plus ANCIENNE à la plus récente.
#   add : ajouts ; mod : {version: [modifications]} ; del : {version: [suppressions]} ; fix : corrections.
CHANGELOG = [
    {"version": "0.1", "title": "Socle de la suite",
     "add": [
         "Antivirus : analyse rapide, complète, ou d'un fichier/dossier — signatures SHA-256, règles YARA, "
         "VirusTotal ; liste blanche (hash, signature, chemin) et liste noire ; cache de verdicts et exclusions.",
         "Analyse approfondie statique (archives zip/tar/Office, exécutables PE, scripts, macros, PDF, .lnk) : "
         "rien n'est exécuté.",
         "Quarantaine chiffrée des menaces détectées.",
         "Effacement sécurisé de fichiers (zéros, aléatoire, DoD 5220.22-M, Gutmann) avec avertissement HDD/SSD.",
         "Coffre-fort de mots de passe chiffré (Argon2id + AES-256-GCM) : identifiants, cartes, notes, favoris, "
         "générateur et audit de robustesse.",
         "Protection de l'identité : recherche de fuites (e-mail, mot de passe…) via Have I Been Pwned / "
         "XposedOrNot en k-anonymity ; audit des mots de passe du coffre.",
         "Réseau & VPN : VPN WireGuard et OpenVPN, proxy SOCKS5 multi-saut, réseau Tor, kill switch manuel et "
         "automatique, blocage DNS, pare-feu applicatif.",
         "Confidentialité : voir et bloquer l'accès à la caméra et au micro, détection d'enregistreurs de frappe.",
         "Analyse du trafic réseau (style Wireshark) et Menaces actives (détection d'attaques réseau + riposte).",
         "Changement d'adresse MAC (saisie ou aléatoire).",
         "Mon PC : inventaire matériel et HWID, capteurs en temps réel, gestionnaire de processus (type System "
         "Informer), affichages épinglés à l'écran.",
         "Sites web (bases phishing / malware / arnaques / popularité), Sandbox (Windows Sandbox + AppContainer), "
         "Guides pratiques.",
         "8 langues, démarrage automatique, icône de notification.",
     ]},
    {"version": "0.2", "title": "Analyse du comportement d'un fichier",
     "add": [
         "Analyse approfondie : liste désormais tout ce qu'un fichier touche — clés de registre, chemins C:\\ et "
         "périphériques, variables d'environnement, persistance au démarrage.",
         "Sandbox : rapport « éléments touchés » (fichiers, registre, réseau, processus) pendant l'exécution isolée.",
     ],
     "mod": {"0.1": ["La page Antivirus signale ces éléments dans la carte « Analyse approfondie »."]}},
    {"version": "0.3", "title": "Désinstallation complète (type Revo Uninstaller)",
     "add": [
         "Nouvelle page Désinstallation : liste des programmes installés, lancement du désinstalleur, puis "
         "recherche et suppression des restes (dossiers, raccourcis, clés de registre), avec garde-fous système.",
     ]},
    {"version": "0.4", "title": "Nouveau menu en catégories",
     "add": [
         "Barre latérale regroupée en 4 grandes catégories repliables : Protection, Réseau, Confidentialité, Système.",
     ],
     "mod": {"0.1": [
         "Toutes les pages existantes sont réparties dans ces 4 catégories.",
         "L'Effacement sécurisé est déplacé en onglet de Mon PC (essai).",
     ]}},
    {"version": "0.5", "title": "Ajustements du menu",
     "mod": {
         "0.4": [
             "« Désinstallation » passe en deux onglets accessibles entre eux : « Désinstallation simple » et "
             "« Désinstallation avancée » (recherche des restes).",
             "Les fonctions Réseau (VPN, Proxy & Tor, Kill switch, Adresse MAC) deviennent de vraies pages "
             "distinctes (plus de barre d'onglets qui saute de l'une à l'autre).",
             "Dans la recherche des restes, « Restes » est renommé « Éléments liés trouvés ».",
         ],
         "0.1": ["L'Effacement sécurisé redevient une page autonome (sous Système) : il n'a pas sa place dans Mon PC."],
     },
     "del": {"0.1": ["Le bouton « Mettre en quarantaine » est retiré de la page Antivirus (la page Quarantaine reste)."]}},
    {"version": "0.6", "title": "Proxy et Tor séparés, ordre du menu Réseau",
     "mod": {
         "0.5": ["« Proxy & Tor » est séparé en deux pages distinctes : « Proxy » et « Tor »."],
         "0.4": ["Réordonnancement du menu Réseau : Menaces actives, Analyse du trafic, Kill switch & pare-feu, "
                 "VPN, Proxy, Tor, Adresse MAC."],
     }},
    {"version": "0.7", "title": "DNS, Pare-feu réel et éditeur hosts",
     "add": [
         "Page « DNS » dédiée (blocage DNS anti-traceurs / malwares).",
         "Page « Pare-feu » affichant les VRAIES règles du pare-feu Windows (nom, sens, action, état, profil), "
         "en plus du pare-feu applicatif de la suite.",
         "Éditeur du fichier hosts intégré dans Mon PC (modifie uniquement C:\\Windows\\System32\\drivers\\etc\\hosts, "
         "avec autorisation administrateur).",
     ],
     "mod": {"0.6": ["« Kill switch & pare-feu » est séparé en trois pages : Kill switch, DNS, Pare-feu."]}},
    {"version": "0.8", "title": "Services et applications au démarrage",
     "add": [
         "Mon PC — onglet « Services » : tous les services Windows (état, type de démarrage, PID…) avec "
         "démarrer / arrêter / redémarrer.",
         "Mon PC — onglet « Démarrage » : les applications lancées au démarrage, avec activer / désactiver "
         "(même mécanisme réversible que le Gestionnaire des tâches).",
     ]},
    {"version": "0.9", "title": "Confort d'affichage",
     "add": [
         "Barre latérale défilante : on voit tout le menu même entièrement déplié en fenêtré.",
         "Tri des tableaux par clic sur les en-têtes de colonnes (sur toutes les pages).",
     ]},
    {"version": "0.10", "title": "Micro, affichage et Terminal",
     "add": [
         "Nouvelle page Terminal : console CMD et PowerShell intégrée.",
         "Cette page « Notes de version ».",
     ],
     "mod": {"0.1": [
         "Confidentialité : « Bloquer l'accès » au micro / à la caméra utilise désormais le blocage par "
         "consentement de Windows (fiable, sans administrateur), la désactivation matérielle restant en option.",
     ]},
     "fix": ["Le texte des descriptions n'est plus coupé quand la fenêtre est réduite (repli automatique)."]},
    {"version": "0.11", "title": "Confidentialité : coupure matérielle fiable du micro",
     "add": [
         "Désactivation matérielle du MICRO : coupe réellement le micro pour toutes les applications "
         "(Discord, jeux, navigateurs compris), via l'interface des Réglages Son de Windows — exactement "
         "comme la caméra. Réversible, administrateur demandé.",
         "Colonne « Type » (Store / Classique) dans la liste des applications : indique lesquelles respectent "
         "le blocage de Windows et lesquelles peuvent l'ignorer.",
     ],
     "mod": {"0.10": [
         "La page Confidentialité affiche la liste des applications pour INFORMATION seulement ; la coupure "
         "fiable passe désormais par le bouton « Désactiver le périphérique » (micro et caméra).",
         "La barre de la page Confidentialité est défilante : les contrôles restent visibles en fenêtré.",
     ]},
     "del": {"0.10": [
         "Boutons « Autoriser » / « Bloquer » par application retirés : Windows n'impose ce blocage qu'aux "
         "applications du Store, pas aux applications classiques — il donnait une fausse impression de protection.",
     ]},
     "fix": [
         "L'état « désactivé » du micro s'affiche enfin correctement : on peut le réactiver depuis l'application "
         "(l'état réel est lu via l'API audio de Windows, le registre n'étant pas fiable pour cela).",
     ]},
    {"version": "0.12", "title": "Analyses planifiées et historique des rapports",
     "add": [
         "Nouvelle page « Planification » (sous Protection) : analyses automatiques quotidiennes, hebdomadaires, "
         "mensuelles, trimestrielles, semestrielles ou annuelles, à une heure choisie.",
         "Mode « détection d'inactivité » (Smart Idle) : à l'heure programmée, l'analyse attend que le PC soit "
         "totalement au repos (ni clavier/souris, ni jeu plein écran, ni lecture audio/vidéo) pendant une durée "
         "configurable avant de démarrer ; toute activité remet le compteur à zéro.",
         "Option de redémarrage automatique de l'ordinateur une fois l'analyse planifiée terminée.",
         "Nouvelle page « Historique » (sous Protection) : le rapport de chaque analyse, avec un menu déroulant "
         "pour passer d'une date à l'autre. Les menaces y apparaissent au format « chemin [action] [type] — info ».",
     ],
     "mod": {"0.1": [
         "Chaque analyse enregistre désormais un rapport daté (disques analysés, menaces, actions effectuées).",
     ]}},
    {"version": "0.13", "title": "Gestionnaire 2FA (type Google Authenticator) et app mobile",
     "add": [
         "Nouvelle page « 2FA » (sous Confidentialité) : un gestionnaire de codes à usage unique (TOTP, RFC 6238) "
         "comme Google Authenticator. Ajoutez vos comptes nécessitant la double authentification (ex. Nexus Mods) "
         "par URI otpauth:// ou saisie manuelle ; les codes à 6 chiffres s'actualisent toutes les 30 s.",
         "Coffre 2FA chiffré séparément (Argon2id + AES-256-GCM) : les secrets ne quittent jamais la machine.",
         "Export QR de chaque compte (généré localement) à scanner avec Google Authenticator, Authy ou Microsoft "
         "Authenticator pour retrouver vos codes sur téléphone.",
         "Amorce d'une application mobile compagnon (Android / iOS, Tauri 2 + React) dans « mobile-app/ » : moteur "
         "TOTP identique au bureau (mêmes codes), structure prête à compléter.",
     ]},
    {"version": "0.14", "title": "Clés de secours 2FA, copier-coller et correctifs",
     "add": [
         "2FA — bouton « Clés de secours… » : collez ou importez un fichier .txt de codes de récupération (ceux que "
         "certains sites, comme Nexus Mods, fournissent) ; ils sont enregistrés CHIFFRÉS dans le Coffre-fort "
         "(note « Clés de secours — <service> »), pour les retrouver en cas de perte du téléphone.",
         "2FA — à la création du coffre, bouton « Générer » (mot de passe fort) avec enregistrement optionnel dans "
         "le Coffre-fort (entrée « 2FA Master Password »).",
         "Menu clic droit « Couper / Copier / Coller / Tout sélectionner » sur tous les champs de saisie.",
     ],
     "fix": [
         "Le jour du mois (planification mensuelle et +) s'affiche de nouveau (menu déroulant au lieu d'un compteur "
         "illisible).",
         "La barre latérale défile correctement en fenêtré, même en survolant les éléments du menu.",
     ]},
    {"version": "0.15", "title": "Protection en temps réel",
     "add": [
         "Nouvelle page « Protection temps réel » (sous Protection) : chaque nouveau programme est analysé au "
         "moment où il démarre (réutilise le moteur : whitelist, signature, YARA, heuristiques PE), avec un journal "
         "des processus et la possibilité de terminer un processus suspect.",
         "Source ETW (administrateur) pour capter même les processus très brefs, avec repli automatique sur un "
         "sondage haute fréquence (sans administrateur).",
     ],
     "fix": [
         "Le copier-coller fonctionne partout, y compris depuis un navigateur (lecture du presse-papiers via l'API "
         "Windows quand Tk échoue).",
         "Les « Clés de secours » ajoutées depuis le 2FA apparaissent aussitôt dans le Coffre-fort (rechargement).",
     ]},
    {"version": "0.16", "title": "Installeur et mises à jour automatiques",
     "add": [
         "Installeur « SecSuite_install.exe » : installe l'application dans C:\\Program Files\\SecSuite, crée les "
         "raccourcis (Menu Démarrer / Bureau) et l'entrée « Ajouter/Supprimer des programmes ».",
         "Nouvelle page « Mises à jour » : l'application reçoit automatiquement les nouvelles versions publiées par "
         "l'auteur (modèle pull). Rien n'est téléchargé tant que l'auteur n'a pas déployé.",
         "Sécurité des mises à jour : manifeste signé en Ed25519 (seul l'auteur, avec sa clé privée, peut publier "
         "une mise à jour acceptée) et vérification de l'empreinte SHA-256 de l'exécutable téléchargé.",
         "Bouton « Déployer la mise à jour » (auteur) : signe et prépare une version. Fonctionne aussi avec une "
         "source LOCALE pour tester sans rien partager.",
         "La copie INSTALLÉE (Program Files) a désormais ses propres données (coffre, 2FA, préférences), "
         "distinctes de la copie de développement lancée depuis le dossier projet.",
         "L'exécutable installé s'appelle « SecSuite.exe » ; la copie de développement « SecSuite_Dev.exe » et "
         "affiche un marqueur « DEV » dans le titre et la barre latérale.",
         "Publication GitHub : « Déployer » peut téléverser automatiquement la mise à jour sur une release GitHub "
         "(dépôt dans settings.py, jeton local côté auteur) ; toutes les installations la reçoivent.",
     ]},
    {"version": "0.17", "title": "Intégrité système, Zéro Confiance, surveillance USB et Santé de la suite",
     "add": [
         "Moniteur d'intégrité système (FIM) : établit une référence des points de persistance de Windows "
         "(démarrage automatique, Winlogon, détournement d'exécutable IFEO, fichier hosts) et signale toute "
         "altération silencieuse. Lecture seule : rien n'est modifié.",
         "Mode Zéro Confiance (Default-Deny) : n'autorise que les programmes de confiance (liste d'autorisation, "
         "dossiers système, binaires signés) ; tout autre nouveau programme est signalé et peut être terminé. "
         "Un testeur indique la décision pour un exécutable sans l'exécuter.",
         "Surveillance des périphériques USB : à l'insertion d'une clé ou d'une carte mémoire, son contenu est "
         "analysé automatiquement (activée par défaut, lecture seule du périphérique).",
         "Page « Santé de la suite » : vue d'ensemble de l'état des protections et des composants externes "
         "requis (Npcap, YARA, clés API…), avec un accès direct à la page pour corriger chaque point.",
     ]},
    {"version": "0.18", "title": "Défilement au pavé tactile et traductions complétées",
     "add": [
         "Défilement au pavé tactile (trackpad) partout : barre latérale et contenu des pages. Les pavés de "
         "précision utilisent un événement distinct de la molette classique, désormais pris en charge.",
     ],
     "fix": [
         "Traductions manquantes corrigées : la page « Santé de la suite » et l'intégralité des notes de version "
         "s'affichent désormais dans les 8 langues.",
     ]},
]


class PatchnotePage(tk.Frame):
    def __init__(self, master, app):
        super().__init__(master, bg=T.BG)
        self.app = app
        page_header(self, tr("Notes de version"),
                    tr("Historique des mises à jour de l'application.")).pack(fill="x", pady=(0, 14))
        self._versions = list(reversed(CHANGELOG))   # la plus récente d'abord
        card = Card(self, padding=0)
        card.pack(fill="both", expand=True)
        head = tk.Frame(card.body, bg=T.SURFACE)
        head.pack(fill="x", padx=18, pady=(16, 10))
        label(head, tr("Version"), 11, "bold").pack(side="left")
        self.choice = tk.StringVar()
        values = [f"v{c['version']} — {tr(c['title'])}" for c in self._versions]
        self.combo = ttk.Combobox(head, textvariable=self.choice, values=values, state="readonly", width=48)
        self.combo.pack(side="left", padx=10)
        self.combo.current(0)
        self.combo.bind("<<ComboboxSelected>>", lambda e: self._show(self.combo.current()))

        box = tk.Frame(card.body, bg=T.SURFACE)
        box.pack(fill="both", expand=True, padx=18, pady=(0, 14))
        self.text = tk.Text(box, bg=T.SURFACE_2, fg=T.TEXT, relief="flat", font=T.font(10), wrap="word",
                            padx=14, pady=12, state="disabled", spacing1=1, spacing3=3)
        sb = ttk.Scrollbar(box, orient="vertical", command=self.text.yview)
        self.text.configure(yscrollcommand=sb.set)
        self.text.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        self.text.tag_configure("h1", foreground=T.ACCENT, font=T.font(15, "bold"), spacing3=8)
        self.text.tag_configure("h2", foreground=T.TEXT, font=T.font(11, "bold"), spacing1=8, spacing3=4)
        self.text.tag_configure("body", foreground=T.MUTED, lmargin1=14, lmargin2=28)
        self._show(0)

    def _show(self, idx: int):
        if idx < 0 or idx >= len(self._versions):
            return
        c = self._versions[idx]
        t = self.text
        t.configure(state="normal")
        t.delete("1.0", "end")
        t.insert("end", f"v{c['version']} — {tr(c['title'])}\n", "h1")

        def section(title: str, items):
            if not items:
                return
            t.insert("end", title + "\n", "h2")
            for it in items:
                t.insert("end", "•  " + tr(it) + "\n", "body")

        section(tr("Ajouts"), c.get("add"))
        for v, items in c.get("mod", {}).items():
            section(tr("Modifications de la v{v}", v=v), items)
        for v, items in c.get("del", {}).items():
            section(tr("Suppressions de la v{v}", v=v), items)
        section(tr("Corrections"), c.get("fix"))
        t.configure(state="disabled")
        t.yview_moveto(0)

    def on_show(self, **_):
        pass
