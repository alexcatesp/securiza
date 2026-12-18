//! Control del firewall del sistema operativo. Cada plataforma tiene su adaptador:
//! - Windows: Firewall de Windows Defender (cmdlets NetSecurity de PowerShell + netsh).
//! - Linux: ufw (experimental).
//! - macOS: firewall de aplicaciones + ancla de pf (experimental).
//!
//! Las funciones `state`/`list_backups` funcionan sin privilegios. `execute` requiere
//! administrador y solo la llama el ayudante elevado (ver `elevation`).

use crate::model::{Action, ActionResult, BackupInfo, Capabilities, FirewallProfile, FirewallState};

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use self::windows as platform;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use self::linux as platform;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
use self::macos as platform;

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod unix_common;

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
mod platform {
    use super::*;
    pub fn state() -> FirewallState {
        FirewallState { backend: "unsupported".into(), mode: "open".into(), ..Default::default() }
    }
    pub fn execute(_a: &Action) -> ActionResult {
        ActionResult::err("Sistema operativo no soportado")
    }
    pub fn list_backups() -> Vec<BackupInfo> {
        Vec::new()
    }
    pub fn capabilities() -> Capabilities {
        Capabilities {
            block_port: false,
            block_program: false,
            block_remote: false,
            harden: false,
            isolate: false,
            restore: false,
            safety_window: false,
        }
    }
}

pub fn state() -> FirewallState {
    let mut s = platform::state();
    s.mode = infer_mode(&s.profiles).to_string();
    s
}

pub fn list_backups() -> Vec<BackupInfo> {
    let mut b = platform::list_backups();
    b.sort_by(|a, b| b.id.cmp(&a.id));
    b
}

pub fn capabilities() -> Capabilities {
    platform::capabilities()
}

/// Ejecuta acciones privilegiadas. Debe llamarse con permisos de administrador/root.
pub fn execute(actions: &[Action]) -> Vec<ActionResult> {
    actions
        .iter()
        .map(|a| match validate(a) {
            Ok(()) => platform::execute(a),
            Err(e) => ActionResult::err(e),
        })
        .collect()
}

/// Modo global a partir de los perfiles activos.
pub fn infer_mode(profiles: &[FirewallProfile]) -> &'static str {
    let active: Vec<&FirewallProfile> = {
        let a: Vec<_> = profiles.iter().filter(|p| p.active).collect();
        if a.is_empty() { profiles.iter().collect() } else { a }
    };
    if active.is_empty() {
        return "open";
    }
    if active.iter().all(|p| p.enabled && p.default_outbound == "block" && !p.allow_inbound_rules) {
        "isolate"
    } else if active.iter().all(|p| p.enabled && p.default_inbound == "block" && !p.allow_inbound_rules) {
        "shield"
    } else {
        "open"
    }
}

/// Identificador de copia de seguridad: marca de tiempo, solo [0-9A-Za-z_-].
pub fn valid_backup_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

pub fn new_backup_id() -> String {
    chrono::Local::now().format("%Y%m%d-%H%M%S").to_string()
}

/// Validación defensiva: el ayudante elevado nunca debe ejecutar entradas malformadas.
pub fn validate(action: &Action) -> Result<(), String> {
    match action {
        Action::BlockPort { port, .. } | Action::UnblockPort { port, .. } => {
            if *port == 0 {
                return Err("Puerto inválido".into());
            }
        }
        Action::BlockProgram { path } | Action::UnblockProgram { path } => {
            let p = std::path::Path::new(path);
            if !p.is_absolute() || path.len() > 1024 || path.contains(['\0', '\n', '\r']) {
                return Err("Ruta de programa inválida".into());
            }
            if matches!(action, Action::BlockProgram { .. }) && !p.is_file() {
                return Err("El programa no existe".into());
            }
        }
        Action::BlockRemote { address } | Action::UnblockRemote { address } => {
            // Solo IP públicas: bloquear la red local o el router podría dejar al equipo sin red.
            match address.parse::<std::net::IpAddr>() {
                Ok(ip) if crate::scanner::is_public(&ip) => {}
                _ => return Err("Dirección remota inválida".into()),
            }
        }
        Action::Restore { backup_id } => {
            if !valid_backup_id(backup_id) {
                return Err("Identificador de copia inválido".into());
            }
        }
        Action::Harden { .. } | Action::RemoveAllRules => {}
    }
    Ok(())
}

/// Nombre estable de regla para un puerto: "Securiza-Block-TCP-445".
pub fn port_rule_id(protocol: crate::model::Protocol, port: u16) -> String {
    format!("Securiza-Block-{}-{}", protocol.as_str(), port)
}

fn fnv64(s: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// Nombre estable de regla para un programa (hash FNV-1a de la ruta normalizada).
pub fn program_rule_id(path: &str) -> String {
    format!("Securiza-App-{:016x}", fnv64(&path.to_lowercase()))
}

/// Prefijo de las reglas de una IP remota; se crean `<prefijo>-Out` y `<prefijo>-In`.
/// La IP se normaliza (p. ej. "::ffff:1.2.3.4" y "1.2.3.4" dan el mismo identificador).
pub fn remote_rule_id(address: &str) -> String {
    let norm = match address.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V6(v6)) => v6.to_ipv4_mapped().map(|v4| v4.to_string()).unwrap_or(v6.to_string()),
        Ok(ip) => ip.to_string(),
        Err(_) => address.to_string(),
    };
    format!("Securiza-Ip-{:016x}", fnv64(&norm))
}

/// Interpreta "Securiza-Block-TCP-445" -> (Tcp, 445).
pub fn parse_port_rule_id(id: &str) -> Option<(crate::model::Protocol, u16)> {
    let rest = id.strip_prefix("Securiza-Block-")?;
    let (proto, port) = rest.split_once('-')?;
    let proto = match proto {
        "TCP" => crate::model::Protocol::Tcp,
        "UDP" => crate::model::Protocol::Udp,
        _ => return None,
    };
    Some((proto, port.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Protocol;

    fn prof(enabled: bool, inb: &str, out: &str, allow: bool, active: bool) -> FirewallProfile {
        FirewallProfile {
            name: "x".into(),
            enabled,
            default_inbound: inb.into(),
            default_outbound: out.into(),
            allow_inbound_rules: allow,
            active,
        }
    }

    #[test]
    fn mode_inference() {
        assert_eq!(infer_mode(&[prof(true, "block", "allow", true, true)]), "open");
        assert_eq!(infer_mode(&[prof(true, "block", "allow", false, true)]), "shield");
        assert_eq!(infer_mode(&[prof(true, "block", "block", false, true)]), "isolate");
        // Solo cuentan los perfiles activos.
        assert_eq!(
            infer_mode(&[prof(true, "block", "allow", false, true), prof(false, "allow", "allow", true, false)]),
            "shield"
        );
        assert_eq!(infer_mode(&[prof(false, "block", "allow", false, true)]), "open");
    }

    #[test]
    fn rule_ids_roundtrip() {
        let id = port_rule_id(Protocol::Udp, 1900);
        assert_eq!(id, "Securiza-Block-UDP-1900");
        assert_eq!(parse_port_rule_id(&id), Some((Protocol::Udp, 1900)));
        assert_eq!(parse_port_rule_id("Securiza-Block-XYZ-1"), None);
        assert_eq!(program_rule_id("C:\\A.exe"), program_rule_id("c:\\a.EXE"));
    }

    #[test]
    fn validation_rejects_bad_input() {
        assert!(validate(&Action::BlockPort { protocol: Protocol::Tcp, port: 0 }).is_err());
        assert!(validate(&Action::Restore { backup_id: "../../etc".into() }).is_err());
        assert!(validate(&Action::Restore { backup_id: "20261218-101500".into() }).is_ok());
        assert!(validate(&Action::BlockProgram { path: "relative.exe".into() }).is_err());
        assert!(validate(&Action::UnblockProgram { path: "C:\\x\ny".into() }).is_err());
        assert!(validate(&Action::BlockRemote { address: "8.8.8.8".into() }).is_ok());
        assert!(validate(&Action::BlockRemote { address: "192.168.1.1".into() }).is_err());
        assert!(validate(&Action::BlockRemote { address: "1.2.3.4; rm".into() }).is_err());
        assert_eq!(remote_rule_id("::ffff:1.2.3.4"), remote_rule_id("1.2.3.4"));
    }
}
