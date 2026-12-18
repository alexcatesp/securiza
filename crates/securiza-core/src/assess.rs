//! Evaluación global: convierte el estado del firewall, los puertos y el router en una
//! puntuación de 0 a 100 y una lista de hallazgos ordenados por gravedad.

use serde_json::{json, Map, Value};

use crate::malwarehash::{HashStatus, ProgramVerdict};
use crate::model::{Assessment, Connection, Exposure, Finding, FirewallState, ListeningPort, Risk, UpnpReport};

fn finding(code: &str, risk: Risk, penalty: u32, params: Value) -> Finding {
    let params = match params {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    Finding { code: code.into(), risk, params, penalty }
}

pub fn assess(
    fw: &FirewallState,
    ports: &[ListeningPort],
    connections: &[Connection],
    programs: &[ProgramVerdict],
    upnp: Option<&UpnpReport>,
) -> Assessment {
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

    // Conexiones con IP en listas de reputación: una por IP remota, máximo 50 puntos.
    let mut seen = std::collections::HashSet::new();
    let mut threat_pen = 0;
    for c in connections.iter().filter(|c| !c.threat.is_empty() && !c.remote_blocked) {
        if !seen.insert(c.remote_address.clone()) {
            continue;
        }
        let pen = if threat_pen >= 50 { 0 } else { 25.min(50 - threat_pen) };
        threat_pen += pen;
        f.push(finding(
            "threatConnection",
            Risk::Critical,
            pen,
            json!({ "address": c.remote_address, "port": c.remote_port,
                    "process": c.process.as_ref().map(|p| p.name.clone()),
                    "feeds": c.threat.join(", ") }),
        ));
    }

    // Ejecutables con actividad de red cuyo hash es malware catalogado: 30 cada uno, máximo 60.
    let mut mal_pen = 0;
    for v in programs.iter().filter(|v| v.status == HashStatus::Malicious) {
        let pen = if mal_pen >= 60 { 0 } else { 30.min(60 - mal_pen) };
        mal_pen += pen;
        f.push(finding(
            "malwareProgram",
            Risk::Critical,
            pen,
            json!({ "process": v.name, "path": v.path, "signature": v.signature, "sha256": v.sha256 }),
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
        let a = assess(&fw(true, "open"), &[port(5000, Risk::Info, Exposure::Local, false)], &[], &[], None);
        assert_eq!(a.score, 100);
        assert_eq!(a.grade, "A");
    }

    #[test]
    fn disabled_firewall_and_smb_penalised() {
        let a = assess(&fw(false, "open"), &[port(445, Risk::Critical, Exposure::Network, false)], &[], &[], None);
        assert_eq!(a.score, 100 - 35 - 12);
        assert_eq!(a.findings[0].code, "firewallDisabled");
        assert_eq!(a.high_risk, 1);
    }

    #[test]
    fn blocked_ports_and_shield_do_not_penalise() {
        let a = assess(&fw(true, "open"), &[port(445, Risk::Critical, Exposure::Network, true)], &[], &[], None);
        assert_eq!(a.score, 100);
        assert_eq!(a.blocked, 1);
        let b = assess(&fw(true, "shield"), &[port(3389, Risk::Critical, Exposure::Network, false)], &[], &[], None);
        assert_eq!(b.score, 100);
        assert_eq!(b.findings[0].code, "exposedPortMitigated");
        assert_eq!(b.exposed, 0);
        assert_eq!(b.high_risk, 0);
    }

    fn conn(addr: &str, threat: &[&str], blocked: bool) -> Connection {
        Connection {
            protocol: Protocol::Tcp,
            local_address: "192.168.1.10".into(),
            local_port: 50000,
            remote_address: addr.into(),
            remote_port: 443,
            state: "ESTABLISHED".into(),
            process: None,
            remote_public: true,
            inbound: false,
            threat: threat.iter().map(|s| s.to_string()).collect(),
            remote_blocked: blocked,
        }
    }

    #[test]
    fn threat_connections_penalised_once_per_ip_and_capped() {
        let conns = vec![
            conn("1.1.1.1", &["feodo"], false),
            conn("1.1.1.1", &["feodo"], false), // misma IP: un solo hallazgo
            conn("2.2.2.2", &["firehol1"], false),
            conn("3.3.3.3", &["firehol1"], false),
            conn("4.4.4.4", &["firehol1"], true), // ya bloqueada: no cuenta
            conn("5.5.5.5", &[], false),
        ];
        let a = assess(&fw(true, "open"), &[], &conns, &[], None);
        let hits: Vec<_> = a.findings.iter().filter(|f| f.code == "threatConnection").collect();
        assert_eq!(hits.len(), 3);
        assert_eq!(a.score, 50);
        assert_eq!(hits[0].risk, Risk::Critical);
    }

    #[test]
    fn malicious_programs_are_critical_and_capped() {
        let v = |name: &str, status: HashStatus| ProgramVerdict {
            path: format!("C:\\{name}"),
            name: name.into(),
            sha256: Some("00".into()),
            status,
            signature: Some("AgentTesla".into()),
            checked_at: None,
            error: None,
        };
        let progs = vec![
            v("a.exe", HashStatus::Malicious),
            v("b.exe", HashStatus::Malicious),
            v("c.exe", HashStatus::Malicious),
            v("d.exe", HashStatus::Clean),
            v("e.exe", HashStatus::Error),
        ];
        let a = assess(&fw(true, "open"), &[], &[], &progs, None);
        assert_eq!(a.findings.iter().filter(|f| f.code == "malwareProgram").count(), 3);
        assert_eq!(a.score, 40);
    }

    #[test]
    fn port_penalty_is_capped() {
        let ports: Vec<_> = (1..=10).map(|i| port(i, Risk::Critical, Exposure::Network, false)).collect();
        let a = assess(&fw(true, "open"), &ports, &[], &[], None);
        assert_eq!(a.score, 60);
    }
}
