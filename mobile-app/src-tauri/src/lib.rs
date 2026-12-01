// Point d'entrée de la bibliothèque Tauri (partagé bureau/mobile). Le calcul TOTP vit côté web (src/totp.ts) ;
// les commandes natives (stockage sécurisé, scanner de QR) seront ajoutées ici via des plugins.

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .run(tauri::generate_context!())
        .expect("erreur au lancement de l'application Tauri");
}
