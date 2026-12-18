//! Catálogo de servicios conocidos y su riesgo cuando quedan expuestos a la red.
//! Las descripciones legibles viven en la interfaz (i18n), indexadas por `key`.

use crate::model::{Protocol, Risk};

pub struct KnownService {
    pub port: u16,
    pub protocol: Protocol,
    pub key: &'static str,
    pub risk: Risk,
}

const fn svc(port: u16, protocol: Protocol, key: &'static str, risk: Risk) -> KnownService {
    KnownService { port, protocol, key, risk }
}

use Protocol::{Tcp, Udp};
use Risk::{Critical, High, Info, Low, Medium};

/// Puertos que se bloquean siempre al aplicar "Securizar todo".
pub const HARDEN_BLOCK: &[(Protocol, u16)] = &[
    (Tcp, 21),   // FTP
    (Tcp, 23),   // Telnet
    (Tcp, 135),  // MS-RPC
    (Udp, 137),  // NetBIOS
    (Udp, 138),  // NetBIOS
    (Tcp, 139),  // NetBIOS
    (Tcp, 445),  // SMB
    (Udp, 1900), // SSDP / UPnP
    (Tcp, 3389), // RDP
    (Udp, 3389), // RDP
    (Tcp, 5900), // VNC
    (Tcp, 5985), // WinRM
    (Tcp, 5986), // WinRM HTTPS
    (Udp, 5355), // LLMNR
];

pub const SERVICES: &[KnownService] = &[
    svc(20, Tcp, "ftp-data", High),
    svc(21, Tcp, "ftp", High),
    svc(22, Tcp, "ssh", Medium),
    svc(23, Tcp, "telnet", Critical),
    svc(25, Tcp, "smtp", Medium),
    svc(53, Tcp, "dns", Medium),
    svc(53, Udp, "dns", Medium),
    svc(67, Udp, "dhcp", Low),
    svc(68, Udp, "dhcp", Info),
    svc(69, Udp, "tftp", High),
    svc(80, Tcp, "http", Medium),
    svc(110, Tcp, "pop3", Medium),
    svc(111, Tcp, "rpcbind", High),
    svc(111, Udp, "rpcbind", High),
    svc(123, Udp, "ntp", Low),
    svc(135, Tcp, "msrpc", High),
    svc(137, Udp, "netbios", High),
    svc(138, Udp, "netbios", High),
    svc(139, Tcp, "netbios", High),
    svc(143, Tcp, "imap", Medium),
    svc(161, Udp, "snmp", High),
    svc(389, Tcp, "ldap", High),
    svc(443, Tcp, "https", Low),
    svc(445, Tcp, "smb", Critical),
    svc(500, Udp, "ipsec", Low),
    svc(548, Tcp, "afp", High),
    svc(554, Tcp, "rtsp", Medium),
    svc(631, Tcp, "ipp", Medium),
    svc(1433, Tcp, "mssql", High),
    svc(1521, Tcp, "oracle", High),
    svc(1900, Udp, "ssdp", Medium),
    svc(2049, Tcp, "nfs", High),
    svc(2375, Tcp, "docker", Critical),
    svc(3283, Tcp, "ard", High),
    svc(3306, Tcp, "mysql", High),
    svc(3389, Tcp, "rdp", Critical),
    svc(3389, Udp, "rdp", Critical),
    svc(3702, Udp, "wsd", Low),
    svc(4500, Udp, "ipsec", Low),
    svc(5000, Tcp, "upnp-http", Medium),
    svc(5040, Tcp, "cdp", Low),
    svc(5353, Udp, "mdns", Low),
    svc(5355, Udp, "llmnr", Medium),
    svc(5357, Tcp, "wsdapi", Medium),
    svc(5432, Tcp, "postgres", High),
    svc(5900, Tcp, "vnc", Critical),
    svc(5985, Tcp, "winrm", High),
    svc(5986, Tcp, "winrm", High),
    svc(6379, Tcp, "redis", Critical),
    svc(7680, Tcp, "delivery-optimization", Low),
    svc(8080, Tcp, "http-alt", Medium),
    svc(8443, Tcp, "https-alt", Low),
    svc(9200, Tcp, "elasticsearch", High),
    svc(11211, Tcp, "memcached", High),
    svc(11211, Udp, "memcached", High),
    svc(27017, Tcp, "mongodb", Critical),
];

pub fn lookup(protocol: Protocol, port: u16) -> Option<&'static KnownService> {
    SERVICES.iter().find(|s| s.protocol == protocol && s.port == port)
}

/// Rango dinámico de puertos (IANA 49152-65535). Windows asigna aquí RPC dinámico y sockets temporales.
pub fn is_ephemeral(port: u16) -> bool {
    port >= 49152
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smb_is_critical() {
        let s = lookup(Protocol::Tcp, 445).unwrap();
        assert_eq!(s.key, "smb");
        assert_eq!(s.risk, Risk::Critical);
    }

    #[test]
    fn protocol_matters() {
        assert!(lookup(Protocol::Udp, 445).is_none());
        assert!(lookup(Protocol::Udp, 1900).is_some());
    }

    #[test]
    fn harden_list_is_known() {
        for (p, port) in HARDEN_BLOCK {
            assert!(lookup(*p, *port).is_some(), "{p:?} {port} sin catalogar");
        }
    }
}
