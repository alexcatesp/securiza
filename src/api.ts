// Capa de acceso al backend. Dentro de Tauri llama a los comandos Rust; en un navegador
// normal (desarrollo, pruebas con Playwright) usa un backend simulado con datos de ejemplo.

import type {
  Action,
  BackupInfo,
  MalwareStatus,
  PrivilegedOutcome,
  ProgramVerdict,
  Protocol,
  SafetyStatus,
  Snapshot,
  SystemInfo,
  ThreatStatus,
  UpnpReport,
} from "./types";

export const isTauri = typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

type Args = Record<string, unknown>;

async function call<T>(cmd: string, args?: Args): Promise<T> {
  if (isTauri) {
    const { invoke } = await import("@tauri-apps/api/core");
    return invoke<T>(cmd, args);
  }
  const { mockInvoke } = await import("./mock");
  return mockInvoke<T>(cmd, args);
}

export const api = {
  systemInfo: () => call<SystemInfo>("system_info"),
  snapshot: () => call<Snapshot>("snapshot"),
  scanUpnp: () => call<UpnpReport>("scan_upnp"),
  removeUpnpMapping: (protocol: Protocol, externalPort: number) =>
    call<UpnpReport>("remove_upnp_mapping", { protocol, externalPort }),
  apply: (actions: Action[], safetySeconds?: number) =>
    call<PrivilegedOutcome>("apply", { actions, safetySeconds: safetySeconds ?? null }),
  safetySignal: (token: string, keep: boolean) => call<void>("safety_signal", { token, keep }),
  safetyStatus: (token: string) => call<SafetyStatus>("safety_status", { token }),
  listBackups: () => call<BackupInfo[]>("list_backups"),
  threatUpdate: (force: boolean) => call<ThreatStatus>("threat_update", { force }),
  threatDisable: () => call<void>("threat_disable"),
  malwareStatus: () => call<MalwareStatus>("malware_status"),
  malwareSetKey: (key: string | null) => call<void>("malware_set_key", { key }),
  malwareScan: (force: boolean) => call<ProgramVerdict[]>("malware_scan", { force }),
};

/** Error que devuelve el backend cuando el usuario cancela el diálogo de permisos. */
export const ELEVATION_CANCELLED = "elevation-cancelled";
