//! Detección de reenvíos de puertos creados en el router mediante UPnP IGD.
//! Un reenvío hacia este PC significa que ese puerto es alcanzable directamente desde Internet.
//! No requiere privilegios de administrador.

use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::Duration;

use igd_next::{search_gateway, GetGenericPortMappingEntryError, PortMappingProtocol, SearchOptions};

use crate::model::{Protocol, UpnpMapping, UpnpReport};

const MAX_ENTRIES: u32 = 512;

/// IP local que se usa para llegar a `target` (sin enviar ningún paquete).
fn local_ip_towards(target: SocketAddr) -> Option<IpAddr> {
    let bind = if target.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let sock = UdpSocket::bind(bind).ok()?;
    sock.connect(target).ok()?;
    sock.local_addr().ok().map(|a| a.ip())
}

fn to_proto(p: PortMappingProtocol) -> Protocol {
    match p {
        PortMappingProtocol::TCP => Protocol::Tcp,
        PortMappingProtocol::UDP => Protocol::Udp,
    }
}

fn options() -> SearchOptions {
    let mut opts = SearchOptions::default();
    opts.timeout = Some(Duration::from_secs(3));
    opts
}

pub fn scan() -> UpnpReport {
    let gateway = match search_gateway(options()) {
        Ok(g) => g,
        Err(e) => {
            return UpnpReport {
                gateway_found: false,
                error: Some(e.to_string()),
                ..Default::default()
            }
        }
    };
    let local_ip = local_ip_towards(gateway.addr);
    let external_ip = gateway.get_external_ip().ok().map(|ip| ip.to_string());
    let mut mappings = Vec::new();
    let mut error = None;
    for index in 0..MAX_ENTRIES {
        match gateway.get_generic_port_mapping_entry(index) {
            Ok(e) => {
                let to_this_host = local_ip
                    .map(|ip| ip.to_string() == e.internal_client.trim())
                    .unwrap_or(false);
                mappings.push(UpnpMapping {
                    protocol: to_proto(e.protocol),
                    external_port: e.external_port,
                    internal_client: e.internal_client,
                    internal_port: e.internal_port,
                    description: e.port_mapping_description,
                    enabled: e.enabled,
                    lease_duration: e.lease_duration,
                    to_this_host,
                });
            }
            Err(GetGenericPortMappingEntryError::SpecifiedArrayIndexInvalid) => break,
            Err(e) => {
                // Algunos routers devuelven un error genérico al final de la lista.
                if index == 0 {
                    error = Some(e.to_string());
                }
                break;
            }
        }
    }
    UpnpReport {
        gateway_found: true,
        gateway: Some(gateway.addr.to_string()),
        external_ip,
        local_ip: local_ip.map(|ip| ip.to_string()),
        mappings,
        error,
    }
}

/// Elimina un reenvío del router. Solo se permite borrar reenvíos que apuntan a este PC.
pub fn remove_mapping(protocol: Protocol, external_port: u16) -> Result<(), String> {
    let report = scan();
    if !report.gateway_found {
        return Err(report.error.unwrap_or_else(|| "No se encontró el router".into()));
    }
    let ours = report
        .mappings
        .iter()
        .any(|m| m.protocol == protocol && m.external_port == external_port && m.to_this_host);
    if !ours {
        return Err("El reenvío no existe o no apunta a este equipo".into());
    }
    let gateway = search_gateway(options()).map_err(|e| e.to_string())?;
    let p = match protocol {
        Protocol::Tcp => PortMappingProtocol::TCP,
        Protocol::Udp => PortMappingProtocol::UDP,
    };
    gateway.remove_port(p, external_port).map_err(|e| e.to_string())
}
