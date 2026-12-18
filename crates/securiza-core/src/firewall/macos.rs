//! Adaptador experimental para macOS:
//! - Firewall de aplicaciones (socketfilterfw): activar, bloquear todo lo entrante, modo sigiloso.
//! - pf: un ancla propia dentro de `com.apple/*` (evaluada por el /etc/pf.conf de serie) para
//!   bloquear puertos concretos y, en modo aislamiento, todo el tráfico saliente.

use super::unix_common::{self as uc, run};
use crate::known_ports::HARDEN_BLOCK;
use crate::model::{
    Action, ActionResult, BackupInfo, Capabilities, FirewallProfile, FirewallState, HardenLevel,
    PostureCheck, Protocol, SecurizaRule,
};

const ALF: &str = "/usr/libexec/ApplicationFirewall/socketfilterfw";
const PFCTL: &str = "/sbin/pfctl";
const ANCHOR: &str = "com.apple/securiza";

fn alf_flag(arg: &str) -> Option<bool> {
    let out = run(ALF, &[arg]).ok()?.to_lowercase();
    Some(!(out.contains("disabled") || out.contains("off") || out.contains("state = 0")))
}

pub fn state() -> FirewallState {
    let global = alf_flag("--getglobalstate");
    let block_all = alf_flag("--getblockall").unwrap_or(false);
    let stealth = alf_flag("--getstealthmode");
    let isolate = uc::marker("isolate").exists();
    FirewallState {
        backend: "macos-alf".into(),
        available: global.is_some(),
        profiles: vec![FirewallProfile {
            name: "macOS".into(),
            enabled: global.unwrap_or(false),
            default_inbound: if block_all { "block".into() } else { "allow".into() },
            default_outbound: if isolate { "block".into() } else { "allow".into() },
            allow_inbound_rules: !block_all,
            active: true,
        }],
        rules: uc::load_rules(),
        posture: vec![PostureCheck { id: "stealth".into(), ok: stealth }],
        mode: String::new(),
        note: None,
    }
}

pub fn capabilities() -> Capabilities {
    Capabilities {
        block_port: true,
        block_program: false,
        block_remote: false,
        harden: true,
        isolate: true,
        restore: true,
        safety_window: false,
    }
}

pub fn list_backups() -> Vec<BackupInfo> {
    uc::list_backups()
}

/// Regenera y carga el ancla de pf a partir de las reglas registradas.
fn reload_pf(rules: &[SecurizaRule], isolate: bool) -> Result<(), String> {
    let mut conf = String::from("# Generado por Securiza\n");
    if isolate {
        conf.push_str("pass quick on lo0 all\nblock drop out quick all\nblock drop in quick all\n");
    }
    for r in rules {
        if let (Some(p), Some(port)) = (r.protocol, r.port) {
            let proto = if p == Protocol::Tcp { "tcp" } else { "udp" };
            conf.push_str(&format!("block drop in quick proto {proto} from any to any port {port}\n"));
        }
    }
    uc::ensure_dirs()?;
    let path = uc::data_dir().join("pf.conf");
    std::fs::write(&path, conf).map_err(|e| e.to_string())?;
    let path_s = path.display().to_string();
    run(PFCTL, &["-a", ANCHOR, "-f", &path_s])?;
    let _ = run(PFCTL, &["-E"]);
    Ok(())
}

fn set_alf(arg: &str, on: bool) -> Result<(), String> {
    run(ALF, &[arg, if on { "on" } else { "off" }]).map(|_| ())
}

fn harden(level: HardenLevel, id: &str) -> Result<(), String> {
    uc::ensure_dirs()?;
    let dir = uc::backups_dir().join(id);
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let rules_before = uc::load_rules();
    let state = serde_json::json!({
        "level": if level == HardenLevel::Isolate { "isolate" } else { "shield" },
        "createdAt": chrono::Local::now().to_rfc3339(),
        "global": alf_flag("--getglobalstate"),
        "blockAll": alf_flag("--getblockall"),
        "stealth": alf_flag("--getstealthmode"),
        "isolate": uc::marker("isolate").exists(),
        "rules": rules_before,
    });
    std::fs::write(dir.join("state.json"), state.to_string()).map_err(|e| e.to_string())?;

    set_alf("--setglobalstate", true)?;
    set_alf("--setblockall", true)?;
    set_alf("--setstealthmode", true)?;
    let mut rules = rules_before;
    for (p, port) in HARDEN_BLOCK {
        uc::add_port_rule(&mut rules, *p, *port);
    }
    let isolate = level == HardenLevel::Isolate;
    if isolate {
        std::fs::write(uc::marker("isolate"), id).map_err(|e| e.to_string())?;
    }
    uc::save_rules(&rules)?;
    reload_pf(&rules, isolate)
}

fn restore(id: &str) -> Result<(), String> {
    let dir = uc::backups_dir().join(id);
    let st: serde_json::Value = std::fs::read_to_string(dir.join("state.json"))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .ok_or("Copia de seguridad no encontrada")?;
    if let Some(v) = st["global"].as_bool() {
        set_alf("--setglobalstate", v)?;
    }
    if let Some(v) = st["blockAll"].as_bool() {
        set_alf("--setblockall", v)?;
    }
    if let Some(v) = st["stealth"].as_bool() {
        set_alf("--setstealthmode", v)?;
    }
    let isolate = st["isolate"].as_bool().unwrap_or(false);
    if !isolate {
        let _ = std::fs::remove_file(uc::marker("isolate"));
    }
    let rules: Vec<SecurizaRule> = serde_json::from_value(st["rules"].clone()).unwrap_or_default();
    uc::save_rules(&rules)?;
    reload_pf(&rules, isolate)?;
    std::fs::write(dir.join("restored"), chrono::Local::now().to_rfc3339()).map_err(|e| e.to_string())
}

pub fn execute(action: &Action) -> ActionResult {
    let isolate = uc::marker("isolate").exists();
    let res: Result<(String, Option<String>), String> = match action {
        Action::BlockPort { protocol, port } => {
            let mut r = uc::load_rules();
            uc::add_port_rule(&mut r, *protocol, *port);
            uc::save_rules(&r)
                .and_then(|_| reload_pf(&r, isolate))
                .map(|_| (format!("{} {port} bloqueado", protocol.as_str()), None))
        }
        Action::UnblockPort { protocol, port } => {
            let mut r = uc::load_rules();
            uc::remove_port_rule(&mut r, *protocol, *port);
            uc::save_rules(&r)
                .and_then(|_| reload_pf(&r, isolate))
                .map(|_| (format!("{} {port} desbloqueado", protocol.as_str()), None))
        }
        Action::RemoveAllRules => uc::save_rules(&[])
            .and_then(|_| reload_pf(&[], isolate))
            .map(|_| ("Reglas de Securiza eliminadas".into(), None)),
        Action::Harden { level } => {
            let id = super::new_backup_id();
            harden(*level, &id).map(|_| ("Protección aplicada".into(), Some(id)))
        }
        Action::Restore { backup_id } => restore(backup_id).map(|_| ("Configuración restaurada".into(), None)),
        Action::BlockProgram { .. }
        | Action::UnblockProgram { .. }
        | Action::BlockRemote { .. }
        | Action::UnblockRemote { .. } => {
            Err("Bloqueo por programa aún no disponible en macOS".into())
        }
    };
    match res {
        Ok((msg, backup_id)) => ActionResult { ok: true, message: msg, backup_id },
        Err(e) => ActionResult::err(e),
    }
}
