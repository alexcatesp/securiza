//! Evaluación global: convierte el estado del firewall, los puertos y el router en una
//! puntuación de 0 a 100 y una lista de hallazgos ordenados por gravedad.

use serde_json::{json, Map, Value};

use crate::model::{Assessment, Exposure, Finding, FirewallState, ListeningPort, Risk, UpnpReport};

fn finding(code: &str, risk: Risk, penalty: u32, params: Value) -> Finding {
    let params = match params {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    Finding { code: code.into(), risk, params, penalty }
}

pub fn assess(fw: &FirewallState, ports: &[ListeningPort], upnp: Option<&UpnpReport>) -> Assessment {
    let mut f: Vec<Finding> = Vec::new();
    let protected_mode = fw.mode == "shield" || fw.mode == "isolate";

    if !fw.available {
        f.push(finding("firewallUnavailable", Risk::High, 20, json!({ "backend": fw.backend })));
    }
    for p in fw.profiles.iter().filter(|p| p.active || fw.profiles.iter().all(|x| !x.active)) {
        if !p.enabled {
            f.push(finding("firewallDisabled", Risk::Critical, 35, json!({ "profile": p.name })));
        } else if p.default_inbound == "allow" {
            f.push(finding("inboundAllowed", Risk::High, 20, json!({ "profile": p.name })));
        }
    }

    if let Some(u) = upnp.filter(|u| u.gateway_found) {
        f.push(finding("upnpEnabled", Risk::Low, 3, json!({ "gateway": u.gateway })));
        let mut pen = 0;
        for m in u.mappings.iter().filter(|m| m.to_this_host) {
            let p = if pen < 30 { 15 } else { 0 };
            pen += p;
            f.push(finding(
                "upnpMapping",
                Risk::High,
                p,
                json!({ "protocol": m.protocol, "externalPort": m.external_port,
                        "internalPort": m.internal_port, "description": m.description }),
            ));
        }
    }

    let mut port_pen = 0;
    for p in ports {
        let exposed = p.exposure != Exposure::Local && !p.blocked;
        if !exposed || p.ephemeral || p.risk < Risk::Medium {
            continue;
        }
        let base = match p.risk {
            Risk::Critical => 12,
            Risk::High => 8,
            _ => 3,
        };
        // Con el escudo activo el firewall ya bloquea todo lo entrante.
        let pen = if protected_mode || port_pen >= 40 { 0 } else { base.min(40 - port_pen) };
        port_pen += pen;
        f.push(finding(
            if protected_mode { "exposedPortMitigated" } else { "exposedPort" },
            if protected_mode { Risk::Info } else { p.risk },
            pen,
            json!({ "protocol": p.protocol, "port": p.port, "service": p.service,
                    "process": p.processes.first().map(|x| x.name.clone()),
                    "internet": p.exposure == Exposure::Internet }),
        ));
    }

    for c in &fw.posture {
        if c.ok == Some(false) {
            let (risk, pen) = match c.id.as_str() {
                "rdp" | "smb1" => (Risk::High, 10),
                "remoteAssistance" => (Risk::Medium, 5),
                _ => (Risk::Low, 3),
            };
            f.push(finding("posture", risk, pen, json!({ "check": c.id })));
        }
    }

    f.sort_by(|a, b| b.risk.cmp(&a.risk).then(b.penalty.cmp(&a.penalty)));
    let total: u32 = f.iter().map(|x| x.penalty).sum();
    let score = 100u32.saturating_sub(total);
    let grade = match score {
        90..=100 => "A",
        75..=89 => "B",
        60..=74 => "C",
        40..=59 => "D",
        _ => "F",
    };
    // Con el escudo activo el firewall descarta todo lo entrante: nada es accesible.
    let exposed: Vec<&ListeningPort> = ports
        .iter()
        .filter(|p| !protected_mode && p.exposure != Exposure::Local && !p.blocked)
        .collect();
    Assessment {
        score,
        grade: grade.into(),
        listening: ports.len(),
        exposed: exposed.len(),
        high_risk: exposed.iter().filter(|p| p.risk >= Risk::High).count(),
        blocked: ports.iter().filter(|p| p.blocked).count(),
        findings: f,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{FirewallProfile, ProcessInfo, Protocol};

    fn fw(enabled: bool, mode: &str) -> FirewallState {
        FirewallState {
            backend: "test".into(),
            available: true,
            profiles: vec![FirewallProfile {
                name: "Private".into(),
                enabled,
                default_inbound: "block".into(),
                default_outbound: "allow".into(),
                allow_inbound_rules: true,
                active: true,
            }],
            mode: mode.into(),
            ..Default::default()
        }
    }

    fn port(port: u16, risk: Risk, exposure: Exposure, blocked: bool) -> ListeningPort {
        ListeningPort {
            protocol: Protocol::Tcp,
            port,
            addresses: vec!["0.0.0.0".into()],
            processes: vec![ProcessInfo { pid: 4, name: "System".into(), path: None }],
            service: None,
            risk,
            exposure,
            blocked,
            ephemeral: false,
        }
    }

    #[test]
    fn clean_system_scores_a() {
        let a = assess(&fw(true, "open"), &[port(5000, Risk::Info, Exposure::Local, false)], None);
        assert_eq!(a.score, 100);
        assert_eq!(a.grade, "A");
    }

    #[test]
    fn disabled_firewall_and_smb_penalised() {
        let a = assess(&fw(false, "open"), &[port(445, Risk::Critical, Exposure::Network, false)], None);
        assert_eq!(a.score, 100 - 35 - 12);
        assert_eq!(a.findings[0].code, "firewallDisabled");
        assert_eq!(a.high_risk, 1);
    }

    #[test]
    fn blocked_ports_and_shield_do_not_penalise() {
        let a = assess(&fw(true, "open"), &[port(445, Risk::Critical, Exposure::Network, true)], None);
        assert_eq!(a.score, 100);
        assert_eq!(a.blocked, 1);
        let b = assess(&fw(true, "shield"), &[port(3389, Risk::Critical, Exposure::Network, false)], None);
        assert_eq!(b.score, 100);
        assert_eq!(b.findings[0].code, "exposedPortMitigated");
        assert_eq!(b.exposed, 0);
        assert_eq!(b.high_risk, 0);
    }

    #[test]
    fn port_penalty_is_capped() {
        let ports: Vec<_> = (1..=10).map(|i| port(i, Risk::Critical, Exposure::Network, false)).collect();
        let a = assess(&fw(true, "open"), &ports, None);
        assert_eq!(a.score, 60);
    }
}
