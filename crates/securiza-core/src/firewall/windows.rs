//! Adaptador para el Firewall de Windows Defender.
//!
//! Se usa PowerShell (módulo NetSecurity) porque su salida no depende del idioma del sistema,
//! a diferencia de `netsh`. Los scripts se pasan con `-EncodedCommand` y el ejecutable se
//! resuelve desde el directorio de sistema real (GetSystemDirectoryW), no desde variables de
//! entorno que un proceso sin privilegios podría manipular.

use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;

use base64::Engine;
use serde::Deserialize;

use super::{port_rule_id, program_rule_id, parse_port_rule_id, remote_rule_id};
use crate::known_ports::HARDEN_BLOCK;
use crate::model::{
    Action, ActionResult, BackupInfo, Capabilities, FirewallProfile, FirewallState, HardenLevel,
    PostureCheck, Protocol, RuleKind, SecurizaRule,
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const GROUP: &str = "Securiza";

pub fn system_dir() -> PathBuf {
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
    let mut buf = [0u16; 260];
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if len == 0 || len > buf.len() {
        return PathBuf::from(r"C:\Windows\System32");
    }
    PathBuf::from(String::from_utf16_lossy(&buf[..len]))
}

/// C:\ProgramData obtenido de la API de carpetas conocidas.
fn program_data() -> PathBuf {
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramData, SHGetKnownFolderPath};
    unsafe {
        let mut p: *mut u16 = std::ptr::null_mut();
        let hr = SHGetKnownFolderPath(&FOLDERID_ProgramData, 0, std::ptr::null_mut(), &mut p);
        if hr == 0 && !p.is_null() {
            let mut len = 0;
            while *p.add(len) != 0 {
                len += 1;
            }
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(p, len));
            CoTaskMemFree(p as *const _);
            return PathBuf::from(s);
        }
    }
    PathBuf::from(r"C:\ProgramData")
}

pub fn data_dir() -> PathBuf {
    program_data().join("Securiza")
}

fn backups_dir() -> PathBuf {
    data_dir().join("backups")
}

/// Entrecomillado literal de PowerShell.
fn q(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

pub fn powershell(script: &str) -> Result<String, String> {
    let full = format!(
        "$ErrorActionPreference='Stop'\n$ProgressPreference='SilentlyContinue'\n\
         [Console]::OutputEncoding=[System.Text.Encoding]::UTF8\n\
         try {{\n{script}\n}} catch {{ [Console]::Error.WriteLine($_.Exception.Message); exit 1 }}"
    );
    let utf16: Vec<u8> = full.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    let encoded = base64::engine::general_purpose::STANDARD.encode(utf16);
    let exe = system_dir().join(r"WindowsPowerShell\v1.0\powershell.exe");
    let out = Command::new(exe)
        .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand"])
        .arg(encoded)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("No se pudo ejecutar PowerShell: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    if out.status.success() {
        Ok(stdout)
    } else {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(if err.is_empty() { stdout.trim().to_string() } else { err })
    }
}

// ---------------------------------------------------------------------------------------------
// Lectura de estado (sin privilegios)
// ---------------------------------------------------------------------------------------------

const STATE_SCRIPT: &str = r#"
function RegVal($path, $name) { try { (Get-ItemProperty -Path $path -Name $name -ErrorAction Stop).$name } catch { $null } }
$profiles = @(Get-NetFirewallProfile | ForEach-Object {
  [pscustomobject]@{ name = "$($_.Name)"; enabled = "$($_.Enabled)"; inbound = "$($_.DefaultInboundAction)";
                     outbound = "$($_.DefaultOutboundAction)"; allowInbound = "$($_.AllowInboundRules)" } })
$rules = @(Get-NetFirewallRule -Group 'Securiza' -ErrorAction SilentlyContinue | ForEach-Object {
  $prog = $null; $remote = $null
  if ($_.Name -like 'Securiza-App-*') { $prog = ($_ | Get-NetFirewallApplicationFilter).Program }
  if ($_.Name -like 'Securiza-Ip-*-Out') { $remote = "$(@(($_ | Get-NetFirewallAddressFilter).RemoteAddress)[0])" }
  [pscustomobject]@{ name = $_.Name; program = $prog; remote = $remote } })
$active = @(Get-NetConnectionProfile -ErrorAction SilentlyContinue | ForEach-Object { "$($_.NetworkCategory)" })
$smb1 = $null
try { $smb1 = [bool](Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol } catch {}
[pscustomobject]@{
  profiles = $profiles; rules = $rules; active = $active; smb1 = $smb1
  rdpDeny = (RegVal 'HKLM:\System\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections')
  raAllow = (RegVal 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowToGetHelp')
  llmnr = (RegVal 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast')
} | ConvertTo-Json -Depth 4 -Compress
"#;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PsProfile {
    name: String,
    enabled: String,
    inbound: String,
    outbound: String,
    allow_inbound: String,
}

#[derive(Deserialize)]
struct PsRule {
    name: String,
    program: Option<String>,
    #[serde(default)]
    remote: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PsState {
    #[serde(default)]
    profiles: Vec<PsProfile>,
    #[serde(default)]
    rules: Vec<PsRule>,
    #[serde(default)]
    active: Vec<String>,
    smb1: Option<bool>,
    rdp_deny: Option<i64>,
    ra_allow: Option<i64>,
    llmnr: Option<i64>,
}

/// "NotConfigured" equivale al valor por defecto de Windows.
fn action_value(v: &str, default: &str) -> String {
    match v {
        "Block" => "block".into(),
        "Allow" => "allow".into(),
        _ => default.into(),
    }
}

fn gpo_bool(v: &str, default: bool) -> bool {
    match v {
        "True" => true,
        "False" => false,
        _ => default,
    }
}

fn parse_state(json: &str) -> Result<FirewallState, String> {
    let ps: PsState = serde_json::from_str(json.trim()).map_err(|e| format!("JSON: {e}"))?;
    let active: Vec<&str> = ps
        .active
        .iter()
        .map(|c| match c.as_str() {
            "DomainAuthenticated" => "Domain",
            other => other,
        })
        .collect();
    let profiles = ps
        .profiles
        .iter()
        .map(|p| FirewallProfile {
            name: p.name.clone(),
            enabled: gpo_bool(&p.enabled, true),
            default_inbound: action_value(&p.inbound, "block"),
            default_outbound: action_value(&p.outbound, "allow"),
            allow_inbound_rules: gpo_bool(&p.allow_inbound, true),
            active: active.contains(&p.name.as_str()),
        })
        .collect();
    let mut rules: Vec<SecurizaRule> = Vec::new();
    for r in &ps.rules {
        if let Some((protocol, port)) = parse_port_rule_id(&r.name) {
            rules.push(SecurizaRule {
                id: r.name.clone(),
                kind: RuleKind::PortInbound,
                protocol: Some(protocol),
                port: Some(port),
                program: None,
                remote: None,
            });
        } else if r.name.starts_with("Securiza-App-") {
            rules.push(SecurizaRule {
                id: r.name.clone(),
                kind: RuleKind::ProgramOutbound,
                protocol: None,
                port: None,
                program: r.program.clone(),
                remote: None,
            });
        } else if r.name.starts_with("Securiza-Ip-") && r.name.ends_with("-Out") {
            rules.push(SecurizaRule {
                id: r.name.clone(),
                kind: RuleKind::RemoteAddress,
                protocol: None,
                port: None,
                program: None,
                remote: r.remote.clone(),
            });
        }
    }
    let posture = vec![
        PostureCheck { id: "rdp".into(), ok: ps.rdp_deny.map(|v| v == 1) },
        PostureCheck { id: "remoteAssistance".into(), ok: Some(ps.ra_allow != Some(1)) },
        PostureCheck { id: "smb1".into(), ok: ps.smb1.map(|v| !v) },
        PostureCheck { id: "llmnr".into(), ok: Some(ps.llmnr == Some(0)) },
    ];
    Ok(FirewallState {
        backend: "windows-firewall".into(),
        available: true,
        profiles,
        rules,
        posture,
        mode: String::new(),
        note: None,
    })
}

pub fn state() -> FirewallState {
    match powershell(STATE_SCRIPT).and_then(|o| parse_state(&o)) {
        Ok(s) => s,
        Err(e) => FirewallState {
            backend: "windows-firewall".into(),
            available: false,
            note: Some(e),
            ..Default::default()
        },
    }
}

pub fn capabilities() -> Capabilities {
    Capabilities {
        block_port: true,
        block_program: true,
        block_remote: true,
        harden: true,
        isolate: true,
        restore: true,
        safety_window: true,
    }
}

pub fn list_backups() -> Vec<BackupInfo> {
    let Ok(entries) = std::fs::read_dir(backups_dir()) else { return Vec::new() };
    entries
        .flatten()
        .filter(|e| e.path().join("firewall.wfw").is_file())
        .filter_map(|e| {
            let id = e.file_name().to_string_lossy().into_owned();
            if !super::valid_backup_id(&id) {
                return None;
            }
            let state: serde_json::Value = std::fs::read_to_string(e.path().join("state.json"))
                .ok()
                .and_then(|s| serde_json::from_str(s.trim_start_matches('\u{feff}')).ok())
                .unwrap_or_default();
            Some(BackupInfo {
                created_at: state["createdAt"].as_str().unwrap_or(&id).to_string(),
                level: state["level"].as_str().map(String::from),
                restored: e.path().join("restored").exists(),
                id,
            })
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Acciones (requieren administrador)
// ---------------------------------------------------------------------------------------------

fn ps_block_port(protocol: Protocol, port: u16) -> String {
    let id = port_rule_id(protocol, port);
    let p = protocol.as_str();
    format!(
        "Remove-NetFirewallRule -Name {id} -ErrorAction SilentlyContinue\n\
         New-NetFirewallRule -Name {id} -DisplayName {dn} -Group {GROUP} -Description 'Creada por Securiza' \
         -Direction Inbound -Action Block -Protocol {p} -LocalPort {port} -Profile Any | Out-Null\n",
        id = q(&id),
        dn = q(&format!("Securiza: {p} {port} entrante bloqueado")),
        GROUP = q(GROUP),
    )
}

/// Asegura C:\ProgramData\Securiza con permisos: Administradores y SYSTEM control total,
/// Usuarios solo lectura. Así un proceso sin privilegios no puede alterar las copias que
/// después restaura el ayudante elevado.
fn ps_ensure_data_dir() -> String {
    let dir = data_dir().display().to_string();
    format!(
        "$data = {d}\n\
         New-Item -ItemType Directory -Force -Path $data | Out-Null\n\
         & (Join-Path ([Environment]::SystemDirectory) 'icacls.exe') $data /inheritance:r /grant:r \
         '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null\n",
        d = q(&dir)
    )
}

const REG_PATHS: &str = r#"
$ts = 'HKLM:\System\CurrentControlSet\Control\Terminal Server'
$ra = 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance'
$dns = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'
function RegVal($path, $name) { try { (Get-ItemProperty -Path $path -Name $name -ErrorAction Stop).$name } catch { $null } }
$netsh = Join-Path ([Environment]::SystemDirectory) 'netsh.exe'
"#;

fn harden_script(level: HardenLevel, backup_id: &str) -> String {
    let dir = backups_dir().join(backup_id).display().to_string();
    let level_name = match level {
        HardenLevel::Shield => "shield",
        HardenLevel::Isolate => "isolate",
    };
    let mut s = String::new();
    s.push_str(&ps_ensure_data_dir());
    s.push_str(REG_PATHS);
    s.push_str(&format!(
        r#"
$dir = {dir}
New-Item -ItemType Directory -Force -Path $dir | Out-Null
& $netsh advfirewall export (Join-Path $dir 'firewall.wfw') | Out-Null
if ($LASTEXITCODE -ne 0) {{ throw 'No se pudo exportar la configuración del firewall' }}
$smb1 = $null
try {{ $smb1 = [bool](Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol }} catch {{}}
[pscustomobject]@{{
  level = {level}; createdAt = (Get-Date).ToString('o'); smb1 = $smb1
  rdpDeny = (RegVal $ts 'fDenyTSConnections'); raAllow = (RegVal $ra 'fAllowToGetHelp'); llmnr = (RegVal $dns 'EnableMulticast')
}} | ConvertTo-Json | Set-Content -Encoding UTF8 -Path (Join-Path $dir 'state.json')

# 1. Firewall activo en todos los perfiles, todo lo entrante bloqueado (incluidas las excepciones).
Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -DefaultInboundAction Block -AllowInboundRules False
"#,
        dir = q(&dir),
        level = q(level_name),
    ));
    if level == HardenLevel::Isolate {
        s.push_str("Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultOutboundAction Block\n");
    }
    s.push_str("# 2. Bloqueo explícito de los servicios más atacados.\n");
    for (p, port) in HARDEN_BLOCK {
        s.push_str(&ps_block_port(*p, *port));
    }
    s.push_str(
        r#"
# 3. Desactivar acceso remoto y protocolos inseguros.
Set-ItemProperty -Path $ts -Name fDenyTSConnections -Value 1 -Type DWord
if (Test-Path $ra) { Set-ItemProperty -Path $ra -Name fAllowToGetHelp -Value 0 -Type DWord }
if (-not (Test-Path $dns)) { New-Item -Path $dns -Force | Out-Null }
Set-ItemProperty -Path $dns -Name EnableMulticast -Value 0 -Type DWord
try { Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -Confirm:$false -ErrorAction Stop } catch {}
"#,
    );
    s
}

fn restore_script(backup_id: &str) -> String {
    let dir = backups_dir().join(backup_id).display().to_string();
    let mut s = String::from(REG_PATHS);
    s.push_str(&format!(
        r#"
$dir = {dir}
$wfw = Join-Path $dir 'firewall.wfw'
if (-not (Test-Path $wfw)) {{ throw 'Copia de seguridad no encontrada' }}
& $netsh advfirewall import $wfw | Out-Null
if ($LASTEXITCODE -ne 0) {{ throw 'No se pudo importar la configuración del firewall' }}
$st = Get-Content -Raw -Path (Join-Path $dir 'state.json') | ConvertFrom-Json
if ($null -ne $st.rdpDeny) {{ Set-ItemProperty -Path $ts -Name fDenyTSConnections -Value ([int]$st.rdpDeny) -Type DWord }}
if ($null -ne $st.raAllow -and (Test-Path $ra)) {{ Set-ItemProperty -Path $ra -Name fAllowToGetHelp -Value ([int]$st.raAllow) -Type DWord }}
if ($null -eq $st.llmnr) {{ Remove-ItemProperty -Path $dns -Name EnableMulticast -ErrorAction SilentlyContinue }}
else {{ Set-ItemProperty -Path $dns -Name EnableMulticast -Value ([int]$st.llmnr) -Type DWord }}
if ($null -ne $st.smb1) {{ try {{ Set-SmbServerConfiguration -EnableSMB1Protocol ([bool]$st.smb1) -Force -Confirm:$false -ErrorAction Stop }} catch {{}} }}
Set-Content -Path (Join-Path $dir 'restored') -Value (Get-Date).ToString('o')
"#,
        dir = q(&dir)
    ));
    s
}

/// Bloquea todo el tráfico con una IP remota, en ambos sentidos.
fn ps_block_remote(address: &str) -> String {
    let id = remote_rule_id(address);
    let mut s = String::new();
    for (dir, suffix, label) in [("Outbound", "Out", "saliente"), ("Inbound", "In", "entrante")] {
        let rid = format!("{id}-{suffix}");
        s.push_str(&format!(
            "Remove-NetFirewallRule -Name {rid} -ErrorAction SilentlyContinue\n\
             New-NetFirewallRule -Name {rid} -DisplayName {dn} -Group {g} -Description 'Creada por Securiza (reputación)' \
             -Direction {dir} -Action Block -RemoteAddress {a} -Profile Any | Out-Null\n",
            rid = q(&rid),
            dn = q(&format!("Securiza: {address} {label} bloqueado")),
            g = q(GROUP),
            a = q(address),
        ));
    }
    s
}

fn ps_unblock_remote(address: &str) -> String {
    let id = remote_rule_id(address);
    format!(
        "Remove-NetFirewallRule -Name {} -ErrorAction SilentlyContinue\n\
         Remove-NetFirewallRule -Name {} -ErrorAction SilentlyContinue\n",
        q(&format!("{id}-Out")),
        q(&format!("{id}-In")),
    )
}

fn run(script: String, ok_msg: String) -> ActionResult {
    match powershell(&script) {
        Ok(_) => ActionResult::ok(ok_msg),
        Err(e) => ActionResult::err(e),
    }
}

pub fn execute(action: &Action) -> ActionResult {
    match action {
        Action::BlockPort { protocol, port } => run(
            ps_block_port(*protocol, *port),
            format!("{} {} bloqueado", protocol.as_str(), port),
        ),
        Action::UnblockPort { protocol, port } => run(
            format!(
                "Remove-NetFirewallRule -Name {} -ErrorAction SilentlyContinue",
                q(&port_rule_id(*protocol, *port))
            ),
            format!("{} {} desbloqueado", protocol.as_str(), port),
        ),
        Action::BlockProgram { path } => {
            let id = program_rule_id(path);
            let name = std::path::Path::new(path)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| path.clone());
            run(
                format!(
                    "Remove-NetFirewallRule -Name {id} -ErrorAction SilentlyContinue\n\
                     New-NetFirewallRule -Name {id} -DisplayName {dn} -Group {g} -Description 'Creada por Securiza' \
                     -Direction Outbound -Action Block -Program {p} -Profile Any | Out-Null",
                    id = q(&id),
                    dn = q(&format!("Securiza: {name} saliente bloqueado")),
                    g = q(GROUP),
                    p = q(path),
                ),
                format!("{name} bloqueado"),
            )
        }
        Action::UnblockProgram { path } => run(
            format!(
                "Remove-NetFirewallRule -Name {} -ErrorAction SilentlyContinue",
                q(&program_rule_id(path))
            ),
            "Programa desbloqueado".into(),
        ),
        Action::BlockRemote { address } => {
            run(ps_block_remote(address), format!("{address} bloqueada"))
        }
        Action::UnblockRemote { address } => {
            run(ps_unblock_remote(address), format!("{address} desbloqueada"))
        }
        Action::RemoveAllRules => run(
            format!("Remove-NetFirewallRule -Group {} -ErrorAction SilentlyContinue", q(GROUP)),
            "Reglas de Securiza eliminadas".into(),
        ),
        Action::Harden { level } => {
            let id = super::new_backup_id();
            let mut r = run(harden_script(*level, &id), "Protección aplicada".into());
            r.backup_id = Some(id);
            r
        }
        Action::Restore { backup_id } => {
            run(restore_script(backup_id), "Configuración restaurada".into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_state_json() {
        let json = r#"{"profiles":[{"name":"Domain","enabled":"True","inbound":"NotConfigured","outbound":"NotConfigured","allowInbound":"NotConfigured"},
            {"name":"Private","enabled":"True","inbound":"Block","outbound":"Block","allowInbound":"False"}],
            "rules":[{"name":"Securiza-Block-TCP-445","program":null},{"name":"Securiza-App-00ff","program":"C:\\x.exe"}],
            "active":["Private"],"smb1":false,"rdpDeny":1,"raAllow":1,"llmnr":null}"#;
        let s = parse_state(json).unwrap();
        assert_eq!(s.profiles.len(), 2);
        assert_eq!(s.profiles[0].default_inbound, "block");
        assert!(s.profiles[0].allow_inbound_rules);
        assert!(!s.profiles[0].active);
        assert!(s.profiles[1].active);
        assert_eq!(super::super::infer_mode(&s.profiles), "isolate");
        assert_eq!(s.rules.len(), 2);
        assert_eq!(s.rules[1].kind, RuleKind::ProgramOutbound);
        let ra = s.posture.iter().find(|p| p.id == "remoteAssistance").unwrap();
        assert_eq!(ra.ok, Some(false));
    }

    #[test]
    fn quoting_escapes_single_quotes() {
        assert_eq!(q("C:\\O'Brien\\a.exe"), "'C:\\O''Brien\\a.exe'");
    }

    #[test]
    fn harden_script_contains_backup_and_rules() {
        let s = harden_script(HardenLevel::Isolate, "20261218-000000");
        assert!(s.contains("advfirewall export"));
        assert!(s.contains("DefaultOutboundAction Block"));
        assert!(s.contains("Securiza-Block-TCP-3389"));
    }

    /// Comprueba con el parser real de PowerShell (sin ejecutar nada) que los scripts
    /// privilegiados no tienen errores de sintaxis.
    #[test]
    fn generated_scripts_parse() {
        let scripts = [
            ("harden-shield", harden_script(HardenLevel::Shield, "20261218-000000")),
            ("harden-isolate", harden_script(HardenLevel::Isolate, "20261218-000000")),
            ("restore", restore_script("20261218-000000")),
            ("block", ps_block_port(Protocol::Udp, 1900)),
            ("block-remote", ps_block_remote("203.0.113.7")),
            ("unblock-remote", ps_unblock_remote("203.0.113.7")),
            ("state", STATE_SCRIPT.to_string()),
        ];
        for (name, script) in scripts {
            let b64 = base64::engine::general_purpose::STANDARD.encode(script.as_bytes());
            let checker = format!(
                "$s = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{b64}'))\n\
                 $errs = $null; [void][System.Management.Automation.Language.Parser]::ParseInput($s, [ref]$null, [ref]$errs)\n\
                 if ($errs.Count) {{ $errs | ForEach-Object {{ $_.Message + ' @ ' + $_.Extent.StartLineNumber }}; exit 1 }}"
            );
            let r = powershell(&checker);
            assert!(r.is_ok(), "{name}: {:?}", r);
        }
    }

    #[test]
    fn real_state_reads() {
        // Lectura real del firewall (no requiere administrador).
        let s = state();
        assert!(s.available, "{:?}", s.note);
        assert_eq!(s.profiles.len(), 3);
    }
}
