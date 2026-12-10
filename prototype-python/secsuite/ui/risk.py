"""Invite « risque » avant chaque activation / désactivation d'une protection.

Explique ce que l'utilisateur gagne ou perd, avec un niveau de risque, et un avertissement renforcé
sur un réseau public (app.netinfo, voir network/netprofile.py). « Ne plus afficher » n'est proposé
que pour les actions à risque faible ; jamais quand on réduit la protection sur un réseau public.
"""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk

from ..i18n import tr
from . import theme as T
from .widgets import Dialog, label, status_pill

LEVELS = {"low": ("Risque faible", "ok"), "medium": ("Risque modéré", "warn"), "high": ("Risque élevé", "danger")}

# (fonction, action) → (titre, niveau, explication, complément si réseau public)
RISKS = {
    ("privacy_cam", "on"): ("Bloquer la caméra", "low",
                            "L'accès à la caméra est coupé pour les applications qui respectent les permissions de "
                            "Windows. Réversible à tout moment. Vos appels vidéo ne verront plus votre caméra tant "
                            "que c'est bloqué.", ""),
    ("privacy_cam", "off"): ("Débloquer la caméra", "low",
                             "Les applications autorisées pourront de nouveau utiliser la caméra.", ""),
    ("privacy_mic", "on"): ("Bloquer le microphone", "low",
                            "L'accès au micro est coupé pour les applications qui respectent les permissions de "
                            "Windows. Réversible à tout moment.", ""),
    ("privacy_mic", "off"): ("Débloquer le microphone", "low",
                             "Les applications autorisées pourront de nouveau utiliser le microphone.", ""),
    ("realtime", "on"): ("Activer la protection temps réel", "low",
                         "Chaque nouveau programme sera analysé au moment où il démarre (réutilise le moteur "
                         "d'analyse). Sans le pilote noyau (Phase 4), l'exécution n'est pas bloquée au niveau "
                         "système : les menaces sont détectées et vous pouvez terminer le processus. Une légère "
                         "charge CPU est possible au lancement de nombreux programmes.", ""),
    ("realtime", "off"): ("Désactiver la protection temps réel", "low",
                          "Les nouveaux programmes ne seront plus analysés automatiquement à leur démarrage.", ""),
    ("default_deny", "on"): ("Activer le mode Zéro Confiance", "medium",
                             "Seuls les programmes de confiance seront autorisés : whitelist (chemin ou empreinte), "
                             "dossiers système Windows, et binaires signés (options). Tout autre nouveau programme "
                             "sera signalé comme refusé et vous pourrez le terminer à son démarrage. Sans le pilote "
                             "noyau (Phase 4), l'exécution n'est pas bloquée au niveau système. Si votre liste "
                             "d'autorisation est incomplète, des logiciels légitimes peuvent être signalés : "
                             "complétez-la d'abord. La protection temps réel doit être active pour l'appliquer.", ""),
    ("removable_autoscan", "on"): ("Surveiller les périphériques USB", "low",
                                   "À chaque insertion d'une clé USB ou d'une carte mémoire, son contenu sera "
                                   "analysé automatiquement à la recherche de menaces. L'analyse reste locale et "
                                   "ne modifie rien sur le périphérique.", ""),
    ("removable_autoscan", "off"): ("Ne plus surveiller les périphériques USB", "low",
                                    "Les clés USB et cartes mémoire insérées ne seront plus analysées "
                                    "automatiquement. Vous pourrez toujours les analyser manuellement.", ""),
    ("default_deny", "off"): ("Désactiver le mode Zéro Confiance", "low",
                              "Les programmes non autorisés ne seront plus signalés par la politique Zéro Confiance. "
                              "L'analyse antivirus en temps réel continue si elle est active.", ""),
    ("scan_schedule", "on"): ("Activer les analyses planifiées", "low",
                              "Des analyses antivirus se lanceront automatiquement selon la fréquence et l'heure "
                              "choisies. En mode « détection d'inactivité », l'analyse attend que le PC soit "
                              "totalement au repos. Les menaces trouvées lors d'une analyse planifiée sont mises en "
                              "quarantaine automatiquement ; si l'option est activée, l'ordinateur redémarre à la fin "
                              "(60 secondes pour l'annuler).", ""),
    ("dns_sink", "on"): ("Activer le blocage DNS", "low",
                         "Le DNS de vos cartes réseau sera dirigé vers un résolveur local (127.0.0.1) qui bloque les "
                         "domaines malveillants et les traceurs. La configuration DNS actuelle est sauvegardée et "
                         "restaurée à la désactivation. Tant que le blocage est actif, l'application doit rester lancée : "
                         "si elle est fermée, elle relance automatiquement le résolveur à son prochain démarrage.", ""),
    ("dns_sink", "off"): ("Désactiver le blocage DNS", "low",
                          "Les cartes réseau retrouvent leur DNS d'origine. Les domaines malveillants et les traceurs ne "
                          "seront plus bloqués au niveau DNS.", ""),
    ("sandbox_wsb", "on"): ("Analyser dans Windows Sandbox", "low",
                            "Le fichier sera exécuté dans une machine virtuelle jetable, sans vos fichiers ni vos mots de "
                            "passe, puis tout sera effacé. Si vous autorisez le réseau, le programme pourra contacter "
                            "Internet depuis la Sandbox (avec l'adresse IP de votre box).", ""),
    ("sandbox_ac", "on"): ("Exécuter sur ce PC en mode restreint", "medium",
                           "Le fichier sera réellement exécuté sur CE PC, dans un conteneur Windows sans réseau ni accès à "
                           "vos fichiers personnels, limité puis arrêté au bout du délai. Cette isolation ne résiste pas "
                           "à une faille du système : pour un fichier vraiment douteux, préférez Windows Sandbox.", ""),
    ("threat", "on"): ("Activer la surveillance des menaces", "low",
                       "La suite observe en continu les en-têtes des paquets entrants (jamais leur contenu) pour repérer les "
                       "attaques. Légère utilisation du processeur ; aucune donnée ne quitte le PC.", ""),
    ("threat", "off"): ("Désactiver la surveillance des menaces", "high",
                        "Les attaques réseau (DDoS, scans de ports, force brute, usurpation ARP) ne seront plus détectées ni "
                        "bloquées : vous ne serez pas averti si quelqu'un tente d'accéder à ce PC ou de le saturer.",
                        "Vous êtes sur un réseau public : c'est là que les attaques locales (usurpation ARP, scans) sont les "
                        "plus fréquentes."),
    ("threat_auto", "on"): ("Activer la riposte automatique", "medium",
                            "Les adresses qui attaquent seront bloquées automatiquement pendant 30 min et, en cas d'attaque "
                            "distribuée, le mode bouclier refusera toute connexion entrante pendant 10 min (partage, bureau "
                            "à distance, jeux en réseau local). Un faux positif peut bloquer un service légitime.", ""),
    ("threat_auto", "off"): ("Désactiver la riposte automatique", "medium",
                             "Les attaques seront seulement signalées : il faudra réagir vous-même, pendant que l'attaque "
                             "continue.", ""),
    ("shield", "on"): ("Activer le mode bouclier", "medium",
                       "Toutes les connexions entrantes seront refusées, même pour les applications autorisées (partage de "
                       "fichiers, bureau à distance, serveur de jeu, diffusion vers une TV). La navigation n'est pas affectée.", ""),
    ("shield", "off"): ("Désactiver le mode bouclier", "medium",
                        "Les connexions entrantes autorisées seront de nouveau acceptées. Si l'attaque continue, le PC y sera "
                        "de nouveau exposé.", "Réseau public : gardez le bouclier tant que vous n'avez pas besoin de connexions "
                                              "entrantes."),
    ("killswitch", "on"): ("Activer le kill switch", "low",
                           "Tout le trafic hors VPN/Tor sera bloqué : si le VPN se coupe, plus rien ne passe jusqu'à sa "
                           "reconnexion ou la désactivation du kill switch.", ""),
    ("killswitch", "off"): ("Désactiver le kill switch", "high",
                            "Si le VPN se coupe, vos applications sortiront directement avec votre adresse IP réelle, sans "
                            "aucun avertissement.",
                            "Réseau public : votre trafic non chiffré et vos requêtes DNS deviendraient visibles par "
                            "l'opérateur du Wi-Fi et par les autres personnes connectées."),
    ("ks_auto", "on"): ("Activer le kill switch automatique", "low",
                        "La suite vérifie le VPN toutes les 2 secondes et coupe Internet si le VPN tombe, si le trafic "
                        "sort hors du tunnel ou si le tunnel ne répond plus. Une coupure de moins de 4 secondes est "
                        "tolérée ; l'accès revient quand le VPN est rétabli. Pendant une coupure, plus rien ne passe "
                        "(téléchargements et appels interrompus).", ""),
    ("ks_auto", "off"): ("Désactiver le kill switch automatique", "medium",
                         "Si le VPN tombe, vos applications sortiront aussitôt avec votre adresse IP réelle, sans que rien "
                         "ne les arrête ni ne vous prévienne.",
                         "Réseau public : votre trafic deviendrait visible par l'opérateur du Wi-Fi et les autres "
                         "personnes connectées dès la moindre coupure du VPN."),
    ("vpn", "on"): ("Connecter le VPN", "low",
                    "Tout votre trafic passera par le fournisseur VPN : il voit les sites contactés (pas le contenu HTTPS). "
                    "Choisissez un fournisseur de confiance ; certains services (banque, streaming) refusent les IP de VPN.", ""),
    ("vpn", "off"): ("Déconnecter le VPN", "medium",
                     "Votre adresse IP réelle et votre localisation redeviennent visibles des sites ; votre fournisseur "
                     "d'accès (ou l'opérateur du Wi-Fi) voit de nouveau les sites que vous contactez.",
                     "Réseau public : n'importe qui sur ce Wi-Fi peut tenter d'intercepter votre trafic. Gardez le VPN actif."),
    ("tor", "on"): ("Démarrer Tor", "low",
                    "Le trafic des applications configurées passe par Tor : le relais de sortie voit ce qui n'est pas chiffré "
                    "(n'utilisez que des sites en HTTPS), la connexion est plus lente et certains sites bloquent Tor.", ""),
    ("tor", "off"): ("Arrêter Tor", "low",
                     "Les applications configurées pour Tor perdront la connexion ; mal configurées, elles pourraient sortir "
                     "sans protection.", ""),
    ("proxy", "on"): ("Démarrer le proxy", "low",
                      "Les applications réglées sur ce proxy passeront par la chaîne de serveurs ; chaque proxy amont voit vos "
                      "connexions (préférez Tor en dernier saut).", ""),
    ("proxy", "off"): ("Arrêter le proxy", "low", "Les applications réglées sur 127.0.0.1 perdront la connexion.", ""),
    ("capture", "on"): ("Démarrer la capture", "medium",
                        "Tout le trafic de ce PC est enregistré en mémoire, y compris le contenu non chiffré (sites HTTP, "
                        "DNS). Ne partagez pas les fichiers .pcapng exportés : ils peuvent contenir des informations privées.", ""),
    ("capture", "off"): ("Arrêter la capture", "low",
                         "L'analyse du trafic s'arrête ; la surveillance des menaces, elle, continue si elle est activée.", ""),
    ("trust", "on"): ("Marquer ce réseau comme réseau de confiance", "medium",
                      "Il sera traité comme votre réseau domestique : le VPN automatique ne s'y déclenchera plus et les "
                      "avertissements « réseau public » disparaîtront. Ne le faites que pour un réseau qui vous appartient "
                      "(la box de votre domicile), jamais pour un Wi-Fi d'hôtel, de gare ou de café.", ""),
    ("trust", "off"): ("Retirer ce réseau de la confiance", "low",
                       "Il sera de nouveau traité comme un réseau public : VPN automatique et avertissements renforcés.", ""),
    ("auto_vpn", "on"): ("Activer le VPN automatique", "low",
                         "Le VPN se connectera tout seul dès qu'un réseau public est détecté (invite UAC si l'application "
                         "n'est pas en administrateur).", ""),
    ("auto_vpn", "off"): ("Désactiver le VPN automatique", "medium",
                          "Sur un réseau public, il faudra penser à connecter le VPN vous-même.",
                          "Vous êtes actuellement sur un réseau public."),
    ("support_report", "on"): ("Générer un rapport de diagnostic", "low",
                               "Un rapport sur l'état de vos protections, votre version de Windows et les composants "
                               "installés sera créé pour préparer une demande d'assistance. Il NE contient aucun mot "
                               "de passe, fichier personnel, e-mail ni identifiant de votre machine (nom, numéro de "
                               "série). Vous le verrez entièrement avant de décider de l'envoyer : rien n'est transmis "
                               "automatiquement.", ""),
}


def risk_confirm(parent, app, feature: str, action: str) -> bool:
    title, level, text, public_extra = RISKS[(feature, action)]
    net = getattr(app, "netinfo", None)
    public = bool(net and net.kind == "public")
    if public and public_extra and level == "medium":
        level = "high"
    key = f"{feature}:{action}"
    state = getattr(app, "state", None)
    skipped = set(state.prefs.get("risk_skip", [])) if state else set()
    can_skip = level == "low"
    if can_skip and key in skipped:
        return True
    d = Dialog(parent, tr(title), width=560)
    row = tk.Frame(d.body, bg=T.SURFACE)
    row.pack(fill="x")
    lvl_text, lvl_state = LEVELS[level]
    tk.Label(row, text=T.icon("warning"), font=T.icon_font(22), fg=T.STATUS_COLORS[lvl_state],
             bg=T.SURFACE).pack(side="left", anchor="n", padx=(0, 14))
    col = tk.Frame(row, bg=T.SURFACE)
    col.pack(side="left", fill="x", expand=True)
    status_pill(col, tr(lvl_text), lvl_state).pack(anchor="w", pady=(0, 8))
    label(col, tr(text), 10, wraplength=470, justify="left", anchor="w").pack(fill="x")
    if public and public_extra:
        label(col, "⚠ " + tr(public_extra), 10, fg=T.WARN, wraplength=470, justify="left", anchor="w").pack(fill="x", pady=(8, 0))
    skip = tk.BooleanVar(value=False)
    if can_skip and state:
        ttk.Checkbutton(col, text=tr("Ne plus afficher ce message pour cette action"), variable=skip).pack(anchor="w", pady=(10, 0))

    def ok():
        d.result = True
        if skip.get() and state:
            state.set_pref("risk_skip", sorted(skipped | {key}))
        d.destroy()
    reduces = level != "low"
    ttk.Button(d.buttons, text=tr("Continuer"), style="Stop.TButton" if reduces else "Accent.TButton",
               command=ok).pack(side="right")
    ttk.Button(d.buttons, text=tr("Annuler"), style="Ghost.TButton", command=d.destroy).pack(side="right", padx=8)
    return bool(d.show_modal())
