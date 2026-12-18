// Espejo de los tipos de `securiza-core` (crates/securiza-core/src/model.rs).

export type Protocol = "TCP" | "UDP";
export type Risk = "info" | "low" | "medium" | "high" | "critical";
export type Exposure = "local" | "network" | "internet";

export interface ProcessInfo {
  pid: number;
  name: string;
  path: string | null;
}

export interface ListeningPort {
  protocol: Protocol;
  port: number;
  addresses: string[];
  processes: ProcessInfo[];
  service: string | null;
  risk: Risk;
  exposure: Exposure;
  blocked: boolean;
  ephemeral: boolean;
}

export interface Connection {
  protocol: Protocol;
  localAddress: string;
  localPort: number;
  remoteAddress: string;
  remotePort: number;
  state: string;
  process: ProcessInfo | null;
  remotePublic: boolean;
  inbound: boolean;
  /** Listas de reputación que incluyen la IP remota (vacío = limpia o desactivado). */
  threat: string[];
  remoteBlocked: boolean;
}

export interface FirewallProfile {
  name: string;
  enabled: boolean;
  defaultInbound: string;
  defaultOutbound: string;
  allowInboundRules: boolean;
  active: boolean;
}

export interface SecurizaRule {
  id: string;
  kind: "portInbound" | "programOutbound" | "remoteAddress";
  protocol: Protocol | null;
  port: number | null;
  program: string | null;
  remote: string | null;
}

export interface PostureCheck {
  id: string;
  ok: boolean | null;
}

export type Mode = "open" | "shield" | "isolate";

export interface FirewallState {
  backend: string;
  available: boolean;
  profiles: FirewallProfile[];
  rules: SecurizaRule[];
  posture: PostureCheck[];
  mode: Mode;
  note: string | null;
}

export interface Finding {
  code: string;
  risk: Risk;
  params: Record<string, unknown>;
  penalty: number;
}

export interface Assessment {
  score: number;
  grade: string;
  findings: Finding[];
  listening: number;
  exposed: number;
  highRisk: number;
  blocked: number;
}

export interface Snapshot {
  firewall: FirewallState;
  ports: ListeningPort[];
  connections: Connection[];
  assessment: Assessment;
  scannedAt: string;
  scanError: string | null;
  /** Resultados de MalwareBazaar de los programas activos (vacío si no hay clave). */
  programs: ProgramVerdict[];
}

export interface UpnpMapping {
  protocol: Protocol;
  externalPort: number;
  internalClient: string;
  internalPort: number;
  description: string;
  enabled: boolean;
  leaseDuration: number;
  toThisHost: boolean;
}

export interface UpnpReport {
  gatewayFound: boolean;
  gateway: string | null;
  externalIp: string | null;
  localIp: string | null;
  mappings: UpnpMapping[];
  error: string | null;
}

export type HardenLevel = "shield" | "isolate";

export type Action =
  | { type: "blockPort"; protocol: Protocol; port: number }
  | { type: "unblockPort"; protocol: Protocol; port: number }
  | { type: "blockProgram"; path: string }
  | { type: "unblockProgram"; path: string }
  | { type: "blockRemote"; address: string }
  | { type: "unblockRemote"; address: string }
  | { type: "harden"; level: HardenLevel }
  | { type: "restore"; backupId: string }
  | { type: "removeAllRules" };

export interface ActionResult {
  ok: boolean;
  message: string;
  backupId: string | null;
}

export interface PrivilegedOutcome {
  results: ActionResult[];
  safetyToken: string | null;
}

export interface SafetyStatus {
  state: "pending" | "confirmed" | "reverted";
  result: ActionResult | null;
}

export interface BackupInfo {
  id: string;
  createdAt: string;
  level: string | null;
  restored: boolean;
}

export interface Capabilities {
  blockPort: boolean;
  blockProgram: boolean;
  blockRemote: boolean;
  harden: boolean;
  isolate: boolean;
  restore: boolean;
  safetyWindow: boolean;
}

export interface SystemInfo {
  os: string;
  version: string;
  elevated: boolean;
  capabilities: Capabilities;
}

export interface FeedStatus {
  id: string;
  name: string;
  url: string;
  entries: number;
  updatedAt: string | null;
  error: string | null;
}

export interface ThreatStatus {
  feeds: FeedStatus[];
}

export type HashStatus = "clean" | "malicious" | "error";

export interface ProgramVerdict {
  path: string;
  name: string;
  sha256: string | null;
  status: HashStatus;
  signature: string | null;
  checkedAt: string | null;
  error: string | null;
}

export interface MalwareStatus {
  configured: boolean;
  programs: ProgramVerdict[];
}
