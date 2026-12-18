//! Utilidades comunes de Linux y macOS: ejecución de comandos, directorio de datos de root
//! y registro de las reglas que crea Securiza (legible sin privilegios).

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::model::{BackupInfo, Protocol, RuleKind, SecurizaRule};

#[cfg(target_os = "linux")]
pub const DATA_DIR: &str = "/var/lib/securiza";
#[cfg(target_os = "macos")]
pub const DATA_DIR: &str = "/Library/Application Support/Securiza";

pub fn data_dir() -> PathBuf {
    PathBuf::from(DATA_DIR)
}

pub fn backups_dir() -> PathBuf {
    data_dir().join("backups")
}

/// Ejecuta un binario con ruta absoluta y devuelve stdout, o stderr como error.
pub fn run(exe: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(exe)
        .args(args)
        .env("LC_ALL", "C")
        .output()
        .map_err(|e| format!("{exe}: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(if err.is_empty() { format!("{exe} terminó con {}", out.status) } else { err })
    }
}

pub fn ensure_dirs() -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    for d in [data_dir(), backups_dir()] {
        std::fs::create_dir_all(&d).map_err(|e| e.to_string())?;
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn rules_file() -> PathBuf {
    data_dir().join("rules.json")
}

pub fn load_rules() -> Vec<SecurizaRule> {
    std::fs::read_to_string(rules_file())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save_rules(rules: &[SecurizaRule]) -> Result<(), String> {
    ensure_dirs()?;
    let json = serde_json::to_string_pretty(rules).map_err(|e| e.to_string())?;
    std::fs::write(rules_file(), json).map_err(|e| e.to_string())
}

pub fn add_port_rule(rules: &mut Vec<SecurizaRule>, protocol: Protocol, port: u16) {
    let id = super::port_rule_id(protocol, port);
    if !rules.iter().any(|r| r.id == id) {
        rules.push(SecurizaRule { id, kind: RuleKind::PortInbound, protocol: Some(protocol), port: Some(port), program: None, remote: None });
    }
}

pub fn remove_port_rule(rules: &mut Vec<SecurizaRule>, protocol: Protocol, port: u16) {
    let id = super::port_rule_id(protocol, port);
    rules.retain(|r| r.id != id);
}

pub fn marker(name: &str) -> PathBuf {
    data_dir().join(name)
}

pub fn list_backups() -> Vec<BackupInfo> {
    let Ok(entries) = std::fs::read_dir(backups_dir()) else { return Vec::new() };
    entries
        .flatten()
        .filter_map(|e| {
            let id = e.file_name().to_string_lossy().into_owned();
            if !super::valid_backup_id(&id) {
                return None;
            }
            let state: serde_json::Value = std::fs::read_to_string(e.path().join("state.json"))
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())?;
            Some(BackupInfo {
                created_at: state["createdAt"].as_str().unwrap_or(&id).to_string(),
                level: state["level"].as_str().map(String::from),
                restored: e.path().join("restored").exists(),
                id,
            })
        })
        .collect()
}

pub fn copy_if_exists(from: &Path, to: &Path) -> Result<(), String> {
    if from.exists() {
        std::fs::copy(from, to).map_err(|e| format!("{}: {e}", from.display()))?;
    }
    Ok(())
}
