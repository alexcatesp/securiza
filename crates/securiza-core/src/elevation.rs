//! Separación de privilegios.
//!
//! La interfaz se ejecuta como usuario normal. Cuando hay que tocar el firewall, la app se
//! relanza a sí misma en "modo ayudante" con permisos de administrador (UAC en Windows,
//! pkexec en Linux, osascript en macOS). El ayudante recibe las acciones codificadas en los
//! argumentos (no en un fichero que otro proceso pudiera alterar), las valida, las ejecuta y
//! devuelve el resultado.
//!
//! Ventana de seguridad (Windows): tras "Securizar todo", el ayudante elevado sigue vivo
//! durante N segundos. Si el usuario no confirma que todo funciona, restaura la copia de
//! seguridad automáticamente, sin pedir permisos otra vez.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};

use crate::firewall;
use crate::model::{Action, ActionResult};

pub const HELPER_FLAG: &str = "--securiza-helper";
const FILE_PREFIX: &str = "securiza-";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HelperRequest {
    pub actions: Vec<Action>,
    /// Fichero donde el ayudante escribe el resultado (solo Windows).
    pub result_path: Option<PathBuf>,
    /// Ventana de seguridad: segundos y prefijo de los ficheros de señal.
    pub safety: Option<SafetyWindow>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SafetyWindow {
    pub seconds: u32,
    /// Ruta base: se usan `<base>.confirm`, `<base>.revert` y `<base>.final.json`.
    pub signal_base: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrivilegedOutcome {
    pub results: Vec<ActionResult>,
    /// Token de la ventana de seguridad activa, si la hay.
    pub safety_token: Option<String>,
}

/// Estado de una ventana de seguridad, consultado por la interfaz.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SafetyStatus {
    /// "pending", "confirmed" o "reverted".
    pub state: String,
    pub result: Option<ActionResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SafetyFinal {
    state: String,
    result: Option<ActionResult>,
}

pub fn encode_request(req: &HelperRequest) -> String {
    URL_SAFE_NO_PAD.encode(serde_json::to_vec(req).expect("serializable"))
}

pub fn decode_request(s: &str) -> Result<HelperRequest, String> {
    let bytes = URL_SAFE_NO_PAD.decode(s).map_err(|e| e.to_string())?;
    serde_json::from_slice(&bytes).map_err(|e| e.to_string())
}

/// Solo se aceptan rutas absolutas cuyo nombre empieza por "securiza-": el ayudante elevado
/// no debe poder usarse para escribir ficheros arbitrarios.
fn safe_path(p: &Path) -> bool {
    p.is_absolute()
        && p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with(FILE_PREFIX) && !n.contains(".."))
}

fn signal(base: &Path, ext: &str) -> PathBuf {
    let mut s = base.as_os_str().to_owned();
    s.push(ext);
    PathBuf::from(s)
}

fn random_token() -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let mut h = RandomState::new().build_hasher();
    h.write_u128(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos());
    h.write_u32(std::process::id());
    format!("{:016x}", h.finish())
}

// ---------------------------------------------------------------------------------------------
// Lado del ayudante (proceso elevado)
// ---------------------------------------------------------------------------------------------

/// Llamar al principio de `main`. Si la app se lanzó en modo ayudante, ejecuta las acciones y
/// devuelve el código de salida; si no, devuelve None y la app arranca con normalidad.
pub fn helper_main(args: &[String]) -> Option<i32> {
    if args.get(1).map(String::as_str) != Some(HELPER_FLAG) {
        return None;
    }
    let req = match args.get(2).map(|a| decode_request(a)) {
        Some(Ok(r)) => r,
        _ => return Some(2),
    };
    let results = if is_elevated() {
        firewall::execute(&req.actions)
    } else {
        vec![ActionResult::err("El ayudante no tiene permisos de administrador")]
    };
    let json = serde_json::to_string(&results).unwrap_or_else(|_| "[]".into());
    match &req.result_path {
        Some(p) if safe_path(p) => {
            if std::fs::write(p, &json).is_err() {
                return Some(3);
            }
        }
        Some(_) => return Some(4),
        None => println!("{json}"),
    }
    if let Some(w) = &req.safety {
        let backup = results.iter().find_map(|r| if r.ok { r.backup_id.clone() } else { None });
        if let (Some(backup_id), true) = (backup, safe_path(&w.signal_base)) {
            run_safety_window(w, &backup_id);
        }
    }
    Some(if results.iter().all(|r| r.ok) { 0 } else { 1 })
}

fn run_safety_window(w: &SafetyWindow, backup_id: &str) {
    let confirm = signal(&w.signal_base, ".confirm");
    let revert = signal(&w.signal_base, ".revert");
    let deadline = Instant::now() + Duration::from_secs(w.seconds.clamp(10, 600) as u64);
    let confirmed = loop {
        if confirm.exists() {
            break true;
        }
        if revert.exists() || Instant::now() >= deadline {
            break false;
        }
        std::thread::sleep(Duration::from_millis(300));
    };
    let fin = if confirmed {
        SafetyFinal { state: "confirmed".into(), result: None }
    } else {
        let r = firewall::execute(&[Action::Restore { backup_id: backup_id.to_string() }]);
        SafetyFinal { state: "reverted".into(), result: r.into_iter().next() }
    };
    let _ = std::fs::write(
        signal(&w.signal_base, ".final.json"),
        serde_json::to_string(&fin).unwrap_or_default(),
    );
    let _ = std::fs::remove_file(confirm);
    let _ = std::fs::remove_file(revert);
}

// ---------------------------------------------------------------------------------------------
// Lado de la interfaz (proceso sin privilegios)
// ---------------------------------------------------------------------------------------------

fn signal_base(token: &str) -> PathBuf {
    std::env::temp_dir().join(format!("{FILE_PREFIX}safety-{token}"))
}

fn valid_token(t: &str) -> bool {
    !t.is_empty() && t.len() <= 32 && t.chars().all(|c| c.is_ascii_hexdigit())
}

/// Confirma (keep = true) o revierte (keep = false) la ventana de seguridad.
pub fn signal_safety(token: &str, keep: bool) -> Result<(), String> {
    if !valid_token(token) {
        return Err("Token inválido".into());
    }
    let p = signal(&signal_base(token), if keep { ".confirm" } else { ".revert" });
    std::fs::write(p, b"1").map_err(|e| e.to_string())
}

pub fn safety_status(token: &str) -> Result<SafetyStatus, String> {
    if !valid_token(token) {
        return Err("Token inválido".into());
    }
    let p = signal(&signal_base(token), ".final.json");
    match std::fs::read_to_string(&p) {
        Ok(s) => {
            let f: SafetyFinal = serde_json::from_str(&s).map_err(|e| e.to_string())?;
            let _ = std::fs::remove_file(&p);
            Ok(SafetyStatus { state: f.state, result: f.result })
        }
        Err(_) => Ok(SafetyStatus { state: "pending".into(), result: None }),
    }
}

/// Ejecuta acciones privilegiadas, pidiendo elevación si hace falta.
/// `safety_seconds` activa la ventana de seguridad (solo si la plataforma la soporta).
pub fn run_privileged(actions: Vec<Action>, safety_seconds: Option<u32>) -> Result<PrivilegedOutcome, String> {
    let safety_supported = firewall::capabilities().safety_window;
    let token = safety_seconds.filter(|_| safety_supported).map(|_| random_token());
    let safety = token.as_ref().map(|t| SafetyWindow {
        seconds: safety_seconds.unwrap_or(60),
        signal_base: signal_base(t),
    });

    if is_elevated() {
        let results = firewall::execute(&actions);
        if let Some(w) = safety {
            if let Some(backup_id) = results.iter().find_map(|r| r.backup_id.clone()) {
                std::thread::spawn(move || run_safety_window(&w, &backup_id));
            }
        }
        return Ok(PrivilegedOutcome { results, safety_token: token });
    }

    let results = platform::launch_helper(actions, safety)?;
    let has_backup = results.iter().any(|r| r.ok && r.backup_id.is_some());
    Ok(PrivilegedOutcome { results, safety_token: token.filter(|_| has_backup) })
}

pub fn is_elevated() -> bool {
    platform::is_elevated()
}

pub const CANCELLED: &str = "elevation-cancelled";

#[cfg(windows)]
mod platform {
    use super::*;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, WAIT_TIMEOUT};
    use windows_sys::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetExitCodeProcess, OpenProcessToken, WaitForSingleObject,
    };
    use windows_sys::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    const ERROR_CANCELLED: u32 = 1223;

    fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    pub fn is_elevated() -> bool {
        unsafe {
            let mut token: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut ret = 0u32;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                &mut elev as *mut _ as *mut _,
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret,
            );
            CloseHandle(token);
            ok != 0 && elev.TokenIsElevated != 0
        }
    }

    pub fn launch_helper(actions: Vec<Action>, safety: Option<SafetyWindow>) -> Result<Vec<ActionResult>, String> {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let result_path = std::env::temp_dir().join(format!("{FILE_PREFIX}result-{}.json", random_token()));
        let req = HelperRequest { actions, result_path: Some(result_path.clone()), safety };
        let params = format!("{HELPER_FLAG} {}", encode_request(&req));

        let verb = wide(std::ffi::OsStr::new("runas"));
        let file = wide(exe.as_os_str());
        let params_w = wide(std::ffi::OsStr::new(&params));
        let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
        info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = params_w.as_ptr();
        info.nShow = SW_HIDE;

        unsafe {
            if ShellExecuteExW(&mut info) == 0 {
                let err = GetLastError();
                return Err(if err == ERROR_CANCELLED {
                    CANCELLED.to_string()
                } else {
                    format!("No se pudo elevar privilegios (error {err})")
                });
            }
            let process = info.hProcess;
            // Esperamos al fichero de resultado (el ayudante puede seguir vivo en la ventana
            // de seguridad) o a que el proceso termine.
            let outcome = loop {
                if let Ok(s) = std::fs::read_to_string(&result_path) {
                    if let Ok(r) = serde_json::from_str::<Vec<ActionResult>>(&s) {
                        break Ok(r);
                    }
                }
                if process.is_null() {
                    break Err("El ayudante no devolvió resultado".to_string());
                }
                if WaitForSingleObject(process, 200) != WAIT_TIMEOUT {
                    // Terminó: última lectura del resultado.
                    let mut code = 0u32;
                    GetExitCodeProcess(process, &mut code);
                    break std::fs::read_to_string(&result_path)
                        .ok()
                        .and_then(|s| serde_json::from_str(&s).ok())
                        .ok_or_else(|| format!("El ayudante terminó sin resultado (código {code})"));
                }
            };
            if !process.is_null() {
                CloseHandle(process);
            }
            let _ = std::fs::remove_file(&result_path);
            outcome
        }
    }
}

#[cfg(unix)]
mod platform {
    use super::*;
    use std::process::Command;

    pub fn is_elevated() -> bool {
        // SAFETY: geteuid no tiene precondiciones.
        unsafe { geteuid() == 0 }
    }

    extern "C" {
        fn geteuid() -> u32;
    }

    fn helper_exe() -> Result<String, String> {
        // En AppImage el ejecutable real vive en un montaje FUSE inaccesible para root.
        if let Ok(appimage) = std::env::var("APPIMAGE") {
            return Ok(appimage);
        }
        std::env::current_exe().map(|p| p.display().to_string()).map_err(|e| e.to_string())
    }

    pub fn launch_helper(actions: Vec<Action>, _safety: Option<SafetyWindow>) -> Result<Vec<ActionResult>, String> {
        let exe = helper_exe()?;
        let req = HelperRequest { actions, result_path: None, safety: None };
        let arg = encode_request(&req);
        #[cfg(target_os = "macos")]
        let out = {
            let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
            let script = format!(
                "do shell script quoted form of \"{}\" & \" {HELPER_FLAG} {arg}\" with administrator privileges",
                esc(&exe)
            );
            Command::new("/usr/bin/osascript").args(["-e", &script]).output()
        };
        #[cfg(not(target_os = "macos"))]
        let out = Command::new("pkexec").arg(&exe).arg(HELPER_FLAG).arg(&arg).output();

        let out = out.map_err(|e| e.to_string())?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        if let Some(line) = stdout.lines().rev().find(|l| l.trim_start().starts_with('[')) {
            if let Ok(r) = serde_json::from_str(line.trim()) {
                return Ok(r);
            }
        }
        let stderr = String::from_utf8_lossy(&out.stderr);
        // pkexec devuelve 126 si el usuario cancela; osascript informa "User canceled" (-128).
        if out.status.code() == Some(126) || stderr.contains("-128") || stderr.to_lowercase().contains("cancel") {
            return Err(CANCELLED.to_string());
        }
        Err(format!("El ayudante falló: {}", stderr.trim()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{HardenLevel, Protocol};

    #[test]
    fn request_roundtrip() {
        let req = HelperRequest {
            actions: vec![
                Action::BlockPort { protocol: Protocol::Tcp, port: 445 },
                Action::Harden { level: HardenLevel::Shield },
            ],
            result_path: Some(std::env::temp_dir().join("securiza-result-1.json")),
            safety: None,
        };
        let enc = encode_request(&req);
        assert!(enc.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
        let dec = decode_request(&enc).unwrap();
        assert_eq!(dec.actions.len(), 2);
    }

    #[test]
    fn helper_rejects_unsafe_result_path() {
        assert!(!safe_path(Path::new("relative/securiza-x.json")));
        assert!(!safe_path(&std::env::temp_dir().join("evil.dll")));
        assert!(safe_path(&std::env::temp_dir().join("securiza-result-abc.json")));
    }

    #[test]
    fn not_helper_mode() {
        assert_eq!(helper_main(&["app".into()]), None);
    }

    #[test]
    fn token_validation() {
        assert!(valid_token("00ff12ab"));
        assert!(!valid_token("../x"));
        assert!(signal_safety("..\\evil", true).is_err());
    }

    #[test]
    fn safety_status_pending_when_no_file() {
        let s = safety_status("deadbeef00000000").unwrap();
        assert_eq!(s.state, "pending");
    }
}
