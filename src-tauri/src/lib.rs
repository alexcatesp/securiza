//! Comandos Tauri que expone la app a la interfaz web. Todo el trabajo pesado (escaneo,
//! PowerShell, UPnP, elevación) se hace en hilos de bloqueo para no congelar la ventana.

use std::sync::{Arc, Mutex};

use securiza_core::elevation::{self, PrivilegedOutcome, SafetyStatus};
use securiza_core::threatintel::{self, ThreatDb, ThreatStatus};
use securiza_core::{Action, BackupInfo, Protocol, Snapshot, SystemInfo, UpnpReport};
use tauri::{AppHandle, Manager, State};

#[derive(Default)]
struct AppState {
    /// Último informe UPnP: el escaneo del router tarda unos segundos, así que se reutiliza.
    upnp: Mutex<Option<UpnpReport>>,
    /// Listas de reputación cargadas; None = reputación desactivada.
    threats: Mutex<Option<Arc<ThreatDb>>>,
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(f).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn system_info() -> Result<SystemInfo, String> {
    blocking(securiza_core::system_info).await
}

#[tauri::command]
async fn snapshot(state: State<'_, AppState>) -> Result<Snapshot, String> {
    let upnp = state.upnp.lock().map_err(|e| e.to_string())?.clone();
    let threats = state.threats.lock().map_err(|e| e.to_string())?.clone();
    blocking(move || securiza_core::snapshot(upnp.as_ref(), threats.as_deref())).await
}

/// Activa la reputación de conexiones y carga las listas. Descarga si la caché tiene más de
/// 12 h (o siempre con `force`); si no hay red, se queda con la caché.
#[tauri::command]
async fn threat_update(app: AppHandle, state: State<'_, AppState>, force: bool) -> Result<ThreatStatus, String> {
    let dir = app.path().app_cache_dir().ok();
    let db = blocking(move || threatintel::load(dir.as_deref(), force, true)).await?;
    let status = db.status();
    *state.threats.lock().map_err(|e| e.to_string())? = Some(Arc::new(db));
    Ok(status)
}

#[tauri::command]
async fn threat_disable(state: State<'_, AppState>) -> Result<(), String> {
    *state.threats.lock().map_err(|e| e.to_string())? = None;
    Ok(())
}

#[tauri::command]
async fn scan_upnp(state: State<'_, AppState>) -> Result<UpnpReport, String> {
    let report = blocking(securiza_core::upnp::scan).await?;
    *state.upnp.lock().map_err(|e| e.to_string())? = Some(report.clone());
    Ok(report)
}

#[tauri::command]
async fn remove_upnp_mapping(
    state: State<'_, AppState>,
    protocol: Protocol,
    external_port: u16,
) -> Result<UpnpReport, String> {
    blocking(move || securiza_core::upnp::remove_mapping(protocol, external_port)).await??;
    scan_upnp(state).await
}

#[tauri::command]
async fn apply(actions: Vec<Action>, safety_seconds: Option<u32>) -> Result<PrivilegedOutcome, String> {
    if actions.is_empty() || actions.len() > 64 {
        return Err("Número de acciones inválido".into());
    }
    blocking(move || elevation::run_privileged(actions, safety_seconds)).await?
}

#[tauri::command]
async fn safety_signal(token: String, keep: bool) -> Result<(), String> {
    elevation::signal_safety(&token, keep)
}

#[tauri::command]
async fn safety_status(token: String) -> Result<SafetyStatus, String> {
    elevation::safety_status(&token)
}

#[tauri::command]
async fn list_backups() -> Result<Vec<BackupInfo>, String> {
    blocking(securiza_core::firewall::list_backups).await
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![
            system_info,
            snapshot,
            scan_upnp,
            threat_update,
            threat_disable,
            remove_upnp_mapping,
            apply,
            safety_signal,
            safety_status,
            list_backups
        ])
        .run(tauri::generate_context!())
        .expect("error al iniciar Securiza");
}
