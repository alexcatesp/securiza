// Sin consola adicional en Windows en modo release. NO QUITAR.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    // Modo ayudante: la propia app relanzada con privilegios para aplicar cambios al firewall.
    // Debe comprobarse antes de crear ninguna ventana.
    let args: Vec<String> = std::env::args().collect();
    if let Some(code) = securiza_core::elevation::helper_main(&args) {
        std::process::exit(code);
    }
    securiza_lib::run()
}
