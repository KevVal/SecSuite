// Pas de console en version release
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    secsuite_desktop_lib::run()
}
