// Pages : même liste et même ordre que la barre latérale Tkinter (secsuite/ui/app.py, NAV).
// `ported` = page disponible dans Tauri ; les autres restent dans l'interface Tkinter (voir MIGRATION.md).
export interface Page {
  key: string;
  label: string; // texte français = clé de traduction (déjà présente dans les catalogues)
  ported: boolean;
}

export const PAGES: Page[] = [
  { key: "home", label: "Accueil", ported: true },
  { key: "scan", label: "Analyse antivirus", ported: false },
  { key: "quarantine", label: "Quarantaine", ported: false },
  { key: "privacy", label: "Confidentialité", ported: false },
  { key: "vault", label: "Coffre-fort", ported: false },
  { key: "identity", label: "Identité", ported: false },
  { key: "web", label: "Sites web", ported: false },
  { key: "network", label: "Réseau & VPN", ported: false },
  { key: "traffic", label: "Analyse du trafic", ported: false },
  { key: "threat", label: "Menaces actives", ported: false },
  { key: "pc", label: "Mon PC", ported: false },
  { key: "uninstall", label: "Désinstallation", ported: false },
  { key: "guides", label: "Guides", ported: true },
  { key: "settings", label: "Paramètres", ported: false },
];
