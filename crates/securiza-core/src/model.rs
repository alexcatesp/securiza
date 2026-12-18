//! Tipos de datos compartidos entre el núcleo, la app Tauri y la interfaz web.
//! Todos se serializan en camelCase para que la interfaz TypeScript los use tal cual.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "UPPERCASE")]
pub enum Protocol {
    Tcp,
    Udp,
}

impl Protocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Protocol::Tcp => "TCP",
            Protocol::Udp => "UDP",
        }
    }
}

/// Nivel de riesgo de un servicio expuesto.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Risk {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

/// Hasta dónde llega un puerto en escucha.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Exposure {
    /// Solo escucha en 127.0.0.1 / ::1: inalcanzable desde fuera.
    Local,
    /// Escucha en todas las interfaces o en una IP de la red: alcanzable desde la red local
    /// si el firewall lo permite.
    Network,
    /// El router reenvía un puerto externo hacia este puerto (UPnP): alcanzable desde Internet.
    Internet,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub path: Option<String>,
}

/// Un puerto en escucha (TCP LISTEN o socket UDP enlazado), agrupado por protocolo+puerto.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListeningPort {
    pub protocol: Protocol,
    pub port: u16,
    /// Direcciones locales en las que escucha (p. ej. "0.0.0.0", "::", "127.0.0.1").
    pub addresses: Vec<String>,
    pub processes: Vec<ProcessInfo>,
    /// Clave del servicio conocido (p. ej. "smb", "rdp") o None si es desconocido.
    pub service: Option<String>,
    pub risk: Risk,
    pub exposure: Exposure,
    /// Existe una regla de bloqueo de Securiza para este puerto.
    pub blocked: bool,
    /// Puerto dinámico/efímero (normalmente asignado por el sistema).
    pub ephemeral: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Connection {
    pub protocol: Protocol,
    pub local_address: String,
    pub local_port: u16,
    pub remote_address: String,
    pub remote_port: u16,
    pub state: String,
    pub process: Option<ProcessInfo>,
    /// La IP remota es pública (Internet) y no de la red local.
    pub remote_public: bool,
    /// La conexión la inició un equipo remoto hacia un puerto en escucha de este PC.
    pub inbound: bool,
    /// Listas de reputación (ver `threatintel`) que incluyen la IP remota. Vacío = limpia
    /// o reputación desactivada.
    #[serde(default)]
    pub threat: Vec<String>,
    /// Existe una regla de Securiza que bloquea esta IP remota.
    #[serde(default)]
    pub remote_blocked: bool,
}

/// Perfil del firewall (Windows: Dominio/Privado/Público; Linux: ufw; macOS: firewall de aplicaciones).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct FirewallProfile {
    pub name: String,
    pub enabled: bool,
    /// "block", "allow" o "unknown".
    pub default_inbound: String,
    pub default_outbound: String,
    /// Si es false, se bloquea todo lo entrante incluso lo que tenga regla de permitir.
    pub allow_inbound_rules: bool,
    /// Perfil de la red a la que el equipo está conectado ahora mismo.
    pub active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurizaRule {
    pub id: String,
    pub kind: RuleKind,
    pub protocol: Option<Protocol>,
    pub port: Option<u16>,
    pub program: Option<String>,
    /// IP remota bloqueada (reglas `RemoteAddress`).
    #[serde(default)]
    pub remote: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RuleKind {
    /// Bloqueo de un puerto entrante.
    PortInbound,
    /// Bloqueo de todo el tráfico saliente de un programa.
    ProgramOutbound,
    /// Bloqueo de todo el tráfico (entrante y saliente) con una IP remota.
    RemoteAddress,
}

/// Comprobación de configuración del sistema (RDP activo, SMBv1, etc.).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PostureCheck {
    /// Clave estable, traducida en la interfaz (p. ej. "rdp", "smb1").
    pub id: String,
    /// true = configuración segura; false = riesgo; None = no se pudo comprobar.
    pub ok: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct FirewallState {
    /// "windows-firewall", "ufw", "macos-alf" o "unsupported".
    pub backend: String,
    pub available: bool,
    pub profiles: Vec<FirewallProfile>,
    pub rules: Vec<SecurizaRule>,
    pub posture: Vec<PostureCheck>,
    /// Modo actual inferido: "open", "shield" o "isolate".
    pub mode: String,
    /// Mensaje de diagnóstico si algo no se pudo leer.
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpnpMapping {
    pub protocol: Protocol,
    pub external_port: u16,
    pub internal_client: String,
    pub internal_port: u16,
    pub description: String,
    pub enabled: bool,
    pub lease_duration: u32,
    /// El reenvío apunta a este PC.
    pub to_this_host: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct UpnpReport {
    /// Se encontró un router que responde a UPnP IGD.
    pub gateway_found: bool,
    pub gateway: Option<String>,
    pub external_ip: Option<String>,
    pub local_ip: Option<String>,
    pub mappings: Vec<UpnpMapping>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum HardenLevel {
    /// Bloquea todo lo entrante y desactiva servicios de acceso remoto. Internet sigue funcionando.
    Shield,
    /// Además bloquea todo lo saliente: desconexión total (interruptor de emergencia).
    Isolate,
}

/// Acción privilegiada que ejecuta el ayudante elevado.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Action {
    #[serde(rename_all = "camelCase")]
    BlockPort { protocol: Protocol, port: u16 },
    #[serde(rename_all = "camelCase")]
    UnblockPort { protocol: Protocol, port: u16 },
    #[serde(rename_all = "camelCase")]
    BlockProgram { path: String },
    #[serde(rename_all = "camelCase")]
    UnblockProgram { path: String },
    #[serde(rename_all = "camelCase")]
    BlockRemote { address: String },
    #[serde(rename_all = "camelCase")]
    UnblockRemote { address: String },
    #[serde(rename_all = "camelCase")]
    Harden { level: HardenLevel },
    #[serde(rename_all = "camelCase")]
    Restore { backup_id: String },
    RemoveAllRules,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActionResult {
    pub ok: bool,
    pub message: String,
    pub backup_id: Option<String>,
}

impl ActionResult {
    pub fn ok(message: impl Into<String>) -> Self {
        Self { ok: true, message: message.into(), backup_id: None }
    }
    pub fn err(message: impl Into<String>) -> Self {
        Self { ok: false, message: message.into(), backup_id: None }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupInfo {
    pub id: String,
    pub created_at: String,
    pub level: Option<String>,
    pub restored: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Capabilities {
    pub block_port: bool,
    pub block_program: bool,
    /// Bloquear una IP remota concreta (p. ej. un servidor de botnet).
    pub block_remote: bool,
    pub harden: bool,
    pub isolate: bool,
    pub restore: bool,
    /// Ventana de seguridad con reversión automática tras "Securizar todo".
    pub safety_window: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemInfo {
    pub os: String,
    pub version: String,
    pub elevated: bool,
    pub capabilities: Capabilities,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    /// Clave estable para traducir (p. ej. "firewallDisabled", "exposedPort").
    pub code: String,
    pub risk: Risk,
    /// Parámetros para la plantilla del texto (puerto, servicio, perfil...).
    pub params: serde_json::Map<String, serde_json::Value>,
    /// Puntos que resta a la puntuación.
    pub penalty: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Assessment {
    /// 0-100, más alto = más seguro.
    pub score: u32,
    /// "A".."F".
    pub grade: String,
    pub findings: Vec<Finding>,
    pub listening: usize,
    pub exposed: usize,
    pub high_risk: usize,
    pub blocked: usize,
}
