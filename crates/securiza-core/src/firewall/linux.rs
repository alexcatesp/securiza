//! Adaptador experimental para Linux basado en `ufw` (Uncomplicated Firewall).
//! Requiere tener ufw instalado (`sudo apt install ufw`).

use std::path::Path;

use super::unix_common::{self as uc, run};
use crate::known_ports::HARDEN_BLOCK;
use crate::model::{
    Action, ActionResult, BackupInfo, Capabilities, FirewallProfile, FirewallState, HardenLevel,
    Protocol, SecurizaRule,
};

const UFW_CANDIDATES: &[&str] = &["/usr/sbin/ufw", "/sbin/ufw", "/usr/bin/ufw"];
const UFW_FILES: &[&str] = &[
    "/etc/ufw/user.rules",
    "/etc/ufw/user6.rules",
    "/etc/ufw/ufw.conf",
    "/etc/default/ufw",
];

fn ufw() -> Option<&'static str> {
    UFW_CANDIDATES.iter().copied().find(|p| Path::new(p).exists())
}

fn conf_value(path: &str, key: &str) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    text.lines().find_map(|l| {
        let l = l.trim();
        let v = l.strip_prefix(key)?.strip_prefix('=')?;
        Some(v.trim_matches('"').to_string())
    })
}

fn policy(v: Option<String>, default: &str) -> String {
    match v.as_deref() {
        Some("DROP") | Some("REJECT") => "block".into(),
        Some("ACCEPT") => "allow".into(),
        _ => default.into(),
    }
}

pub fn state() -> FirewallState {
    if ufw().is_none() {
        return FirewallState {
            backend: "ufw".into(),
            available: false,
            note: Some("ufw no está instalado".into()),
            ..Default::default()
        };
    }
    let enabled = conf_value("/etc/ufw/ufw.conf", "ENABLED").as_deref() == Some("yes");
    let shield = uc::marker("shield").exists();
    FirewallState {
        backend: "ufw".into(),
        available: true,
        profiles: vec![FirewallProfile {
            name: "ufw".into(),
            enabled,
            default_inbound: policy(conf_value("/etc/default/ufw", "DEFAULT_INPUT_POLICY"), "block"),
            default_outbound: policy(conf_value("/etc/default/ufw", "DEFAULT_OUTPUT_POLICY"), "allow"),
            allow_inbound_rules: !shield,
            active: true,
        }],
        rules: uc::load_rules(),
        posture: Vec::new(),
        mode: String::new(),
        note: None,
    }
}

pub fn capabilities() -> Capabilities {
    let ok = ufw().is_some();
    Capabilities {
        block_port: ok,
        block_program: false,
        block_remote: false,
        harden: ok,
        isolate: ok,
        restore: ok,
        safety_window: false,
    }
}

pub fn list_backups() -> Vec<BackupInfo> {
    uc::list_backups()
}

fn proto(p: Protocol) -> &'static str {
    match p {
        Protocol::Tcp => "tcp",
        Protocol::Udp => "udp",
    }
}

fn deny_port(ufw: &str, p: Protocol, port: u16) -> Result<(), String> {
    let port_s = port.to_string();
    let spec = ["deny", "in", "proto", proto(p), "to", "any", "port", port_s.as_str(), "comment", "securiza"];
    let mut inserted = vec!["insert", "1"];
    inserted.extend_from_slice(&spec);
    // "insert 1" falla si aún no hay reglas: en ese caso se añade al final.
    run(ufw, &inserted).or_else(|_| run(ufw, &spec)).map(|_| ())
}

fn harden(ufw: &str, level: HardenLevel, id: &str) -> Result<(), String> {
    uc::ensure_dirs()?;
    let dir = uc::backups_dir().join(id);
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    for f in UFW_FILES {
        let name = Path::new(f).file_name().unwrap();
        uc::copy_if_exists(Path::new(f), &dir.join(name))?;
    }
    let rules_before = uc::load_rules();
    let state = serde_json::json!({
        "level": if level == HardenLevel::Isolate { "isolate" } else { "shield" },
        "createdAt": chrono::Local::now().to_rfc3339(),
        "rules": rules_before,
    });
    std::fs::write(dir.join("state.json"), state.to_string()).map_err(|e| e.to_string())?;

    run(ufw, &["default", "deny", "incoming"])?;
    if level == HardenLevel::Isolate {
        run(ufw, &["default", "deny", "outgoing"])?;
    }
    let mut rules = rules_before;
    for (p, port) in HARDEN_BLOCK {
        deny_port(ufw, *p, *port)?;
        uc::add_port_rule(&mut rules, *p, *port);
    }
    // Escudo: bloquea también lo que tenga regla de permitir (p. ej. SSH abierto).
    run(ufw, &["insert", "1", "deny", "in", "from", "any", "comment", "securiza-shield"])
        .or_else(|_| run(ufw, &["deny", "in", "from", "any", "comment", "securiza-shield"]))?;
    run(ufw, &["--force", "enable"])?;
    uc::save_rules(&rules)?;
    std::fs::write(uc::marker("shield"), id).map_err(|e| e.to_string())
}

fn restore(ufw: &str, id: &str) -> Result<(), String> {
    let dir = uc::backups_dir().join(id);
    let state: serde_json::Value = std::fs::read_to_string(dir.join("state.json"))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .ok_or("Copia de seguridad no encontrada")?;
    for f in UFW_FILES {
        let name = Path::new(f).file_name().unwrap();
        uc::copy_if_exists(&dir.join(name), Path::new(f))?;
    }
    let enabled = conf_value("/etc/ufw/ufw.conf", "ENABLED").as_deref() == Some("yes");
    run(ufw, &["--force", "disable"])?;
    if enabled {
        run(ufw, &["--force", "enable"])?;
    }
    let rules: Vec<SecurizaRule> = serde_json::from_value(state["rules"].clone()).unwrap_or_default();
    uc::save_rules(&rules)?;
    let _ = std::fs::remove_file(uc::marker("shield"));
    std::fs::write(dir.join("restored"), chrono::Local::now().to_rfc3339()).map_err(|e| e.to_string())
}

pub fn execute(action: &Action) -> ActionResult {
    let Some(ufw) = ufw() else { return ActionResult::err("ufw no está instalado") };
    let res: Result<(String, Option<String>), String> = match action {
        Action::BlockPort { protocol, port } => deny_port(ufw, *protocol, *port).and_then(|_| {
            let mut r = uc::load_rules();
            uc::add_port_rule(&mut r, *protocol, *port);
            uc::save_rules(&r)?;
            Ok((format!("{} {port} bloqueado", protocol.as_str()), None))
        }),
        Action::UnblockPort { protocol, port } => {
            let port_s = port.to_string();
            run(ufw, &["delete", "deny", "in", "proto", proto(*protocol), "to", "any", "port", &port_s])
                .and_then(|_| {
                    let mut r = uc::load_rules();
                    uc::remove_port_rule(&mut r, *protocol, *port);
                    uc::save_rules(&r)?;
                    Ok((format!("{} {port} desbloqueado", protocol.as_str()), None))
                })
        }
        Action::RemoveAllRules => {
            let rules = uc::load_rules();
            for r in &rules {
                if let (Some(p), Some(port)) = (r.protocol, r.port) {
                    let port_s = port.to_string();
                    let _ = run(ufw, &["delete", "deny", "in", "proto", proto(p), "to", "any", "port", &port_s]);
                }
            }
            uc::save_rules(&[]).map(|_| ("Reglas de Securiza eliminadas".into(), None))
        }
        Action::Harden { level } => {
            let id = super::new_backup_id();
            harden(ufw, *level, &id).map(|_| ("Protección aplicada".into(), Some(id)))
        }
        Action::Restore { backup_id } => {
            restore(ufw, backup_id).map(|_| ("Configuración restaurada".into(), None))
        }
        Action::BlockProgram { .. }
        | Action::UnblockProgram { .. }
        | Action::BlockRemote { .. }
        | Action::UnblockRemote { .. } => {
            Err("ufw no permite bloquear programas concretos".into())
        }
    };
    match res {
        Ok((msg, backup_id)) => ActionResult { ok: true, message: msg, backup_id },
        Err(e) => ActionResult::err(e),
    }
}
