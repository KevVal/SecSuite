// Empêche l'ouverture d'une console sur Windows en mode release.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    security_suite_2fa_lib::run()
}
