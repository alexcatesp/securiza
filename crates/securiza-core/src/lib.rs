//! # securiza-core
//!
//! Núcleo multiplataforma de Securiza:
//! - [`scanner`]: puertos en escucha y conexiones activas con su proceso.
//! - [`upnp`]: reenvíos de puertos abiertos en el router (exposición real a Internet).
//! - [`firewall`]: lectura y control del firewall del sistema (Windows, Linux/ufw, macOS).
//! - [`elevation`]: ayudante con privilegios y ventana de seguridad con reversión automática.
//! - [`assess`]: puntuación de seguridad y hallazgos.
//! - [`threatintel`]: reputación de las IP remotas con listas públicas (opcional).

pub mod assess;
pub mod elevation;
pub mod firewall;
pub mod known_ports;
pub mod model;
pub mod scanner;
pub mod threatintel;
pub mod upnp;

pub use model::*;

/// Instantánea completa para el panel de control.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    pub firewall: FirewallState,
    pub ports: Vec<ListeningPort>,
    pub connections: Vec<Connection>,
    pub assessment: Assessment,
    pub scanned_at: String,
    pub scan_error: Option<String>,
}

/// Escanea todo (sin privilegios). `upnp` es el último informe del router, si se tiene;
/// `threats`, las listas de reputación si el usuario las ha activado.
pub fn snapshot(upnp: Option<&UpnpReport>, threats: Option<&threatintel::ThreatDb>) -> Snapshot {
    let firewall = firewall::state();
    let (ports, mut connections, scan_error) = match scanner::scan(&firewall.rules, upnp) {
        Ok((p, c)) => (p, c, None),
        Err(e) => (Vec::new(), Vec::new(), Some(e)),
    };
    mark_connections(&mut connections, &firewall.rules, threats);
    let assessment = assess::assess(&firewall, &ports, &connections, upnp);
    Snapshot {
        firewall,
        ports,
        connections,
        assessment,
        scanned_at: chrono::Local::now().to_rfc3339(),
        scan_error,
    }
}

/// Marca las conexiones cuya IP remota aparece en las listas o ya está bloqueada.
pub fn mark_connections(
    connections: &mut [Connection],
    rules: &[SecurizaRule],
    threats: Option<&threatintel::ThreatDb>,
) {
    let blocked: std::collections::HashSet<String> = rules
        .iter()
        .filter(|r| r.kind == RuleKind::RemoteAddress)
        .filter_map(|r| r.remote.as_deref())
        .map(firewall::remote_rule_id)
        .collect();
    for c in connections.iter_mut() {
        c.remote_blocked = blocked.contains(&firewall::remote_rule_id(&c.remote_address));
        if let (Some(db), true) = (threats, c.remote_public) {
            if let Ok(ip) = c.remote_address.parse() {
                c.threat = db.lookup(&ip);
            }
        }
    }
}

pub fn system_info() -> SystemInfo {
    SystemInfo {
        os: std::env::consts::OS.to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        elevated: elevation::is_elevated(),
        capabilities: firewall::capabilities(),
    }
}
