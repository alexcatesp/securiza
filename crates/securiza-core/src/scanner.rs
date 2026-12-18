//! Escaneo de puertos en escucha y conexiones activas, con el proceso responsable de cada uno.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;

use crate::known_ports;
use crate::model::{
    Connection, Exposure, ListeningPort, ProcessInfo, Protocol, Risk, RuleKind, SecurizaRule,
    UpnpReport,
};

/// Socket en bruto, independiente del sistema operativo.
#[derive(Debug, Clone)]
pub struct RawSocket {
    pub protocol: Protocol,
    pub local_addr: IpAddr,
    pub local_port: u16,
    pub remote_addr: Option<IpAddr>,
    pub remote_port: u16,
    /// "LISTEN", "ESTABLISHED"... (vacío en UDP).
    pub state: String,
    pub pids: Vec<u32>,
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub fn raw_sockets() -> Result<Vec<RawSocket>, String> {
    use netstat2::{
        get_sockets_info, AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo, TcpState,
    };
    let af = AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6;
    let proto = ProtocolFlags::TCP | ProtocolFlags::UDP;
    let sockets = get_sockets_info(af, proto).map_err(|e| e.to_string())?;
    Ok(sockets
        .into_iter()
        .map(|s| match s.protocol_socket_info {
            ProtocolSocketInfo::Tcp(t) => RawSocket {
                protocol: Protocol::Tcp,
                local_addr: t.local_addr,
                local_port: t.local_port,
                remote_addr: Some(t.remote_addr),
                remote_port: t.remote_port,
                state: if t.state == TcpState::Listen {
                    "LISTEN".to_string()
                } else {
                    t.state.to_string()
                },
                pids: s.associated_pids,
            },
            ProtocolSocketInfo::Udp(u) => RawSocket {
                protocol: Protocol::Udp,
                local_addr: u.local_addr,
                local_port: u.local_port,
                remote_addr: None,
                remote_port: 0,
                state: String::new(),
                pids: s.associated_pids,
            },
        })
        .collect())
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
pub fn raw_sockets() -> Result<Vec<RawSocket>, String> {
    Err("Sistema operativo no soportado".into())
}

/// Resuelve PID -> nombre y ruta del ejecutable.
pub struct ProcessResolver {
    cache: HashMap<u32, ProcessInfo>,
}

impl ProcessResolver {
    pub fn new(pids: impl IntoIterator<Item = u32>) -> Self {
        use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
        let wanted: Vec<Pid> = pids.into_iter().collect::<BTreeSet<_>>().into_iter().map(Pid::from_u32).collect();
        let mut cache = HashMap::new();
        if let Ok(mut sys) = System::new() {
            sys.refresh_processes_specifics(
                ProcessesToUpdate::Some(&wanted),
                true,
                ProcessRefreshKind::nothing().with_exe(UpdateKind::OnlyIfNotSet),
            );
            for pid in &wanted {
                if let Some(p) = sys.process(*pid) {
                    cache.insert(
                        pid.as_u32(),
                        ProcessInfo {
                            pid: pid.as_u32(),
                            name: p.name().to_string_lossy().into_owned(),
                            path: p.exe().map(|e| e.display().to_string()),
                        },
                    );
                }
            }
        }
        Self { cache }
    }

    pub fn get(&self, pid: u32) -> ProcessInfo {
        self.cache.get(&pid).cloned().unwrap_or_else(|| ProcessInfo {
            pid,
            name: match pid {
                0 => "System Idle".into(),
                4 => "System".into(),
                _ => format!("PID {pid}"),
            },
            path: None,
        })
    }
}

pub fn is_loopback(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|m| m.is_loopback()),
    }
}

/// ¿Es una IP enrutable en Internet (no privada, no local, no reservada)?
pub fn is_public(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || (o[0] == 100 && (o[1] & 0xC0) == 64) // CGNAT 100.64.0.0/10
                || o[0] == 0
                || o[0] >= 240)
        }
        IpAddr::V6(v6) => {
            if let Some(m) = v6.to_ipv4_mapped() {
                return is_public(&IpAddr::V4(m));
            }
            let s = v6.segments();
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // ULA fc00::/7
                || (s[0] & 0xffc0) == 0xfe80) // link-local fe80::/10
        }
    }
}

fn port_rule_exists(rules: &[SecurizaRule], protocol: Protocol, port: u16) -> bool {
    rules.iter().any(|r| {
        r.kind == RuleKind::PortInbound && r.protocol == Some(protocol) && r.port == Some(port)
    })
}

/// Agrupa los sockets en escucha por protocolo+puerto y evalúa su riesgo.
pub fn listening_ports(
    sockets: &[RawSocket],
    resolver: &ProcessResolver,
    rules: &[SecurizaRule],
    upnp: Option<&UpnpReport>,
) -> Vec<ListeningPort> {
    let mut groups: BTreeMap<(Protocol, u16), (BTreeSet<String>, BTreeSet<u32>, bool)> =
        BTreeMap::new();
    for s in sockets {
        let listening = match s.protocol {
            Protocol::Tcp => s.state == "LISTEN",
            Protocol::Udp => true,
        };
        if !listening || s.local_port == 0 {
            continue;
        }
        let entry = groups
            .entry((s.protocol, s.local_port))
            .or_insert_with(|| (BTreeSet::new(), BTreeSet::new(), true));
        entry.0.insert(s.local_addr.to_string());
        entry.1.extend(s.pids.iter().copied());
        if !is_loopback(&s.local_addr) {
            entry.2 = false; // no es solo-local
        }
    }

    groups
        .into_iter()
        .map(|((protocol, port), (addrs, pids, loopback_only))| {
            let known = known_ports::lookup(protocol, port);
            let ephemeral = known_ports::is_ephemeral(port);
            let internet = upnp.is_some_and(|u| {
                u.mappings
                    .iter()
                    .any(|m| m.to_this_host && m.protocol == protocol && m.internal_port == port)
            });
            let exposure = if internet {
                Exposure::Internet
            } else if loopback_only {
                Exposure::Local
            } else {
                Exposure::Network
            };
            let base = match (known, protocol, ephemeral) {
                (Some(k), _, _) => k.risk,
                (None, Protocol::Tcp, false) => Risk::Medium,
                (None, Protocol::Tcp, true) => Risk::Low,
                (None, Protocol::Udp, false) => Risk::Low,
                (None, Protocol::Udp, true) => Risk::Info,
            };
            let risk = match exposure {
                Exposure::Local => Risk::Info,
                // Un reenvío de Internet eleva siempre el riesgo al menos a alto.
                Exposure::Internet => base.max(Risk::High),
                Exposure::Network => base,
            };
            ListeningPort {
                protocol,
                port,
                addresses: addrs.into_iter().collect(),
                processes: pids.into_iter().map(|p| resolver.get(p)).collect(),
                service: known.map(|k| k.key.to_string()),
                risk,
                exposure,
                blocked: port_rule_exists(rules, protocol, port),
                ephemeral,
            }
        })
        .collect()
}

/// Conexiones TCP activas con equipos remotos (se excluyen las de bucle local).
pub fn connections(sockets: &[RawSocket], resolver: &ProcessResolver) -> Vec<Connection> {
    let listening: BTreeSet<u16> = sockets
        .iter()
        .filter(|s| s.protocol == Protocol::Tcp && s.state == "LISTEN")
        .map(|s| s.local_port)
        .collect();
    let mut out: Vec<Connection> = sockets
        .iter()
        .filter(|s| s.protocol == Protocol::Tcp && s.state != "LISTEN")
        .filter_map(|s| {
            let remote = s.remote_addr?;
            if remote.is_unspecified() || is_loopback(&remote) || s.remote_port == 0 {
                return None;
            }
            Some(Connection {
                protocol: s.protocol,
                local_address: s.local_addr.to_string(),
                local_port: s.local_port,
                remote_address: remote.to_string(),
                remote_port: s.remote_port,
                state: s.state.clone(),
                process: s.pids.first().filter(|p| **p != 0).map(|p| resolver.get(*p)),
                remote_public: is_public(&remote),
                inbound: listening.contains(&s.local_port),
                threat: Vec::new(),
                remote_blocked: false,
            })
        })
        .collect();
    out.sort_by(|a, b| {
        b.inbound
            .cmp(&a.inbound)
            .then(b.remote_public.cmp(&a.remote_public))
            .then(a.remote_address.cmp(&b.remote_address))
    });
    out
}

/// Atajo: escanea y devuelve puertos en escucha y conexiones.
pub fn scan(
    rules: &[SecurizaRule],
    upnp: Option<&UpnpReport>,
) -> Result<(Vec<ListeningPort>, Vec<Connection>), String> {
    let sockets = raw_sockets()?;
    let resolver = ProcessResolver::new(sockets.iter().flat_map(|s| s.pids.iter().copied()));
    Ok((
        listening_ports(&sockets, &resolver, rules, upnp),
        connections(&sockets, &resolver),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn sock(protocol: Protocol, addr: &str, port: u16, state: &str) -> RawSocket {
        RawSocket {
            protocol,
            local_addr: addr.parse().unwrap(),
            local_port: port,
            remote_addr: None,
            remote_port: 0,
            state: state.into(),
            pids: vec![4],
        }
    }

    #[test]
    fn public_ip_detection() {
        assert!(is_public(&IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(!is_public(&IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))));
        assert!(!is_public(&IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
        assert!(!is_public(&IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(!is_public(&"fe80::1".parse().unwrap()));
        assert!(!is_public(&"fd00::1".parse().unwrap()));
        assert!(is_public(&"2a00:1450:4003::1".parse().unwrap()));
        assert!(!is_public(&IpAddr::V6(Ipv6Addr::LOCALHOST)));
    }

    #[test]
    fn loopback_listener_is_info() {
        let s = vec![sock(Protocol::Tcp, "127.0.0.1", 3306, "LISTEN")];
        let r = ProcessResolver { cache: HashMap::new() };
        let l = listening_ports(&s, &r, &[], None);
        assert_eq!(l.len(), 1);
        assert_eq!(l[0].exposure, Exposure::Local);
        assert_eq!(l[0].risk, Risk::Info);
    }

    #[test]
    fn smb_on_all_interfaces_is_critical_and_grouped() {
        let s = vec![
            sock(Protocol::Tcp, "0.0.0.0", 445, "LISTEN"),
            sock(Protocol::Tcp, "::", 445, "LISTEN"),
            sock(Protocol::Tcp, "0.0.0.0", 50000, "ESTABLISHED"),
        ];
        let r = ProcessResolver { cache: HashMap::new() };
        let l = listening_ports(&s, &r, &[], None);
        assert_eq!(l.len(), 1);
        assert_eq!(l[0].addresses.len(), 2);
        assert_eq!(l[0].risk, Risk::Critical);
        assert_eq!(l[0].exposure, Exposure::Network);
        assert_eq!(l[0].service.as_deref(), Some("smb"));
        assert_eq!(l[0].processes[0].name, "System");
    }

    #[test]
    fn blocked_rule_is_detected() {
        let s = vec![sock(Protocol::Tcp, "0.0.0.0", 3389, "LISTEN")];
        let r = ProcessResolver { cache: HashMap::new() };
        let rules = vec![SecurizaRule {
            id: "Securiza-Block-TCP-3389".into(),
            kind: RuleKind::PortInbound,
            protocol: Some(Protocol::Tcp),
            port: Some(3389),
            program: None,
            remote: None,
        }];
        assert!(listening_ports(&s, &r, &rules, None)[0].blocked);
    }

    #[test]
    fn upnp_mapping_makes_internet_exposure() {
        let s = vec![sock(Protocol::Tcp, "0.0.0.0", 8080, "LISTEN")];
        let r = ProcessResolver { cache: HashMap::new() };
        let upnp = UpnpReport {
            gateway_found: true,
            mappings: vec![crate::model::UpnpMapping {
                protocol: Protocol::Tcp,
                external_port: 80,
                internal_client: "192.168.1.5".into(),
                internal_port: 8080,
                description: "test".into(),
                enabled: true,
                lease_duration: 0,
                to_this_host: true,
            }],
            ..Default::default()
        };
        let l = listening_ports(&s, &r, &[], Some(&upnp));
        assert_eq!(l[0].exposure, Exposure::Internet);
        assert_eq!(l[0].risk, Risk::High);
    }

    #[test]
    fn real_scan_runs() {
        // Abre un puerto local y comprueba que el escáner lo ve.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (ports, _) = scan(&[], None).expect("scan");
        let found = ports.iter().find(|p| p.protocol == Protocol::Tcp && p.port == port);
        let found = found.expect("puerto de prueba no encontrado");
        assert_eq!(found.exposure, Exposure::Local);
        assert!(found.processes.iter().any(|p| p.pid == std::process::id()));
    }
}
