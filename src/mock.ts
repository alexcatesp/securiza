// Backend simulado para el modo demostración (navegador sin Tauri) y las pruebas E2E.
// Reproduce un PC con Windows típico: SMB, NetBIOS y RPC expuestos a la red local.

import type {
  Action,
  ActionResult,
  Assessment,
  BackupInfo,
  Connection,
  Finding,
  FirewallState,
  ListeningPort,
  Mode,
  PrivilegedOutcome,
  ProgramVerdict,
  Protocol,
  Risk,
  SafetyStatus,
  Snapshot,
  SystemInfo,
  ThreatStatus,
  UpnpReport,
} from "./types";

const sys = (pid: number, name: string, path: string | null = null) => ({ pid, name, path });

const basePorts: Omit<ListeningPort, "blocked">[] = [
  { protocol: "TCP", port: 445, addresses: ["0.0.0.0", "::"], processes: [sys(4, "System")], service: "smb", risk: "critical", exposure: "network", ephemeral: false },
  { protocol: "TCP", port: 3389, addresses: ["0.0.0.0"], processes: [sys(1204, "svchost.exe", "C:\\Windows\\System32\\svchost.exe")], service: "rdp", risk: "critical", exposure: "network", ephemeral: false },
  { protocol: "TCP", port: 135, addresses: ["0.0.0.0", "::"], processes: [sys(1080, "svchost.exe", "C:\\Windows\\System32\\svchost.exe")], service: "msrpc", risk: "high", exposure: "network", ephemeral: false },
  { protocol: "TCP", port: 139, addresses: ["192.168.1.34"], processes: [sys(4, "System")], service: "netbios", risk: "high", exposure: "network", ephemeral: false },
  { protocol: "UDP", port: 137, addresses: ["192.168.1.34"], processes: [sys(4, "System")], service: "netbios", risk: "high", exposure: "network", ephemeral: false },
  { protocol: "TCP", port: 22, addresses: ["0.0.0.0", "::"], processes: [sys(5120, "sshd.exe", "C:\\Windows\\System32\\OpenSSH\\sshd.exe")], service: "ssh", risk: "medium", exposure: "network", ephemeral: false },
  { protocol: "TCP", port: 8080, addresses: ["0.0.0.0"], processes: [sys(7344, "node.exe", "C:\\Program Files\\nodejs\\node.exe")], service: "http-alt", risk: "high", exposure: "internet", ephemeral: false },
  { protocol: "TCP", port: 5357, addresses: ["::"], processes: [sys(4, "System")], service: "wsdapi", risk: "medium", exposure: "network", ephemeral: false },
  { protocol: "UDP", port: 1900, addresses: ["0.0.0.0", "::"], processes: [sys(2210, "svchost.exe", "C:\\Windows\\System32\\svchost.exe")], service: "ssdp", risk: "medium", exposure: "network", ephemeral: false },
  { protocol: "UDP", port: 5353, addresses: ["0.0.0.0"], processes: [sys(6120, "chrome.exe", "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe")], service: "mdns", risk: "low", exposure: "network", ephemeral: false },
  { protocol: "UDP", port: 5355, addresses: ["0.0.0.0", "::"], processes: [sys(2210, "svchost.exe", "C:\\Windows\\System32\\svchost.exe")], service: "llmnr", risk: "medium", exposure: "network", ephemeral: false },
  { protocol: "TCP", port: 3306, addresses: ["127.0.0.1"], processes: [sys(3990, "mysqld.exe", "C:\\Program Files\\MySQL\\bin\\mysqld.exe")], service: "mysql", risk: "info", exposure: "local", ephemeral: false },
  { protocol: "TCP", port: 5040, addresses: ["0.0.0.0"], processes: [sys(6012, "svchost.exe", "C:\\Windows\\System32\\svchost.exe")], service: "cdp", risk: "low", exposure: "network", ephemeral: false },
  { protocol: "TCP", port: 49664, addresses: ["0.0.0.0", "::"], processes: [sys(812, "lsass.exe", "C:\\Windows\\System32\\lsass.exe")], service: null, risk: "low", exposure: "network", ephemeral: true },
  { protocol: "TCP", port: 49665, addresses: ["0.0.0.0", "::"], processes: [sys(700, "wininit.exe", "C:\\Windows\\System32\\wininit.exe")], service: null, risk: "low", exposure: "network", ephemeral: true },
  { protocol: "TCP", port: 27015, addresses: ["0.0.0.0"], processes: [sys(8812, "GameServer.exe", "C:\\Games\\Server\\GameServer.exe")], service: null, risk: "medium", exposure: "network", ephemeral: false },
];

const baseConnections: Connection[] = [
  { protocol: "TCP", localAddress: "192.168.1.34", localPort: 8080, remoteAddress: "185.220.101.47", remotePort: 51544, state: "ESTABLISHED", process: sys(7344, "node.exe", "C:\\Program Files\\nodejs\\node.exe"), remotePublic: true, inbound: true, threat: [], remoteBlocked: false },
  { protocol: "TCP", localAddress: "192.168.1.34", localPort: 61022, remoteAddress: "142.250.184.4", remotePort: 443, state: "ESTABLISHED", process: sys(6120, "chrome.exe", "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"), remotePublic: true, inbound: false, threat: [], remoteBlocked: false },
  { protocol: "TCP", localAddress: "192.168.1.34", localPort: 61040, remoteAddress: "140.82.121.4", remotePort: 443, state: "ESTABLISHED", process: sys(9020, "Code.exe", "C:\\Users\\demo\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe"), remotePublic: true, inbound: false, threat: [], remoteBlocked: false },
  { protocol: "TCP", localAddress: "192.168.1.34", localPort: 61101, remoteAddress: "198.51.100.77", remotePort: 4444, state: "ESTABLISHED", process: sys(10444, "updater32.exe", "C:\\Users\\demo\\AppData\\Roaming\\updater32.exe"), remotePublic: true, inbound: false, threat: [], remoteBlocked: false },
  { protocol: "TCP", localAddress: "192.168.1.34", localPort: 61200, remoteAddress: "192.168.1.20", remotePort: 445, state: "ESTABLISHED", process: sys(4, "System"), remotePublic: false, inbound: false, threat: [], remoteBlocked: false },
  { protocol: "TCP", localAddress: "192.168.1.34", localPort: 61230, remoteAddress: "13.107.42.14", remotePort: 443, state: "TIME_WAIT", process: null, remotePublic: true, inbound: false, threat: [], remoteBlocked: false },
];

let mode: Mode = "open";
const blocked = new Set<string>(["UDP-1900"]);
const blockedPrograms = new Set<string>();
const blockedRemotes = new Set<string>();
let threatEnabled = false;
/** IP de la demostración que aparecen en las listas (direcciones de documentación, RFC 5737). */
const threatList: Record<string, string[]> = { "198.51.100.77": ["feodo", "firehol1"] };

// MalwareBazaar simulado. La clave se recuerda en localStorage como haría el fichero real.
const MB_KEY = "securiza.demoAbuseKey";
let programVerdicts: ProgramVerdict[] = [];
/** Hashes de la demostración marcados como malware. */
const malwareSamples: Record<string, string> = { "updater32.exe": "AgentTesla" };

function malwareScan(): ProgramVerdict[] {
  const paths = new Map<string, string>();
  for (const p of basePorts) for (const pr of p.processes) if (pr.path) paths.set(pr.path.toLowerCase(), pr.path);
  for (const c of baseConnections) if (c.process?.path) paths.set(c.process.path.toLowerCase(), c.process.path);
  const checkedAt = new Date().toISOString();
  programVerdicts = [...paths.values()].map((path) => {
    const name = path.split(/[\\/]/).pop() ?? path;
    const family = malwareSamples[name.toLowerCase()];
    return { path, name, sha256: (family ? "e3b0c442" : "9f86d081").padEnd(64, "0"), status: family ? "malicious" : "clean", signature: family ?? null, checkedAt, error: null };
  });
  return programVerdicts;
}

function threatStatus(): ThreatStatus {
  const updatedAt = new Date().toISOString();
  return {
    feeds: [
      { id: "feodo", name: "abuse.ch Feodo Tracker", url: "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", entries: 5, updatedAt, error: null },
      { id: "firehol1", name: "FireHOL level 1", url: "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset", entries: 3918, updatedAt, error: null },
    ],
  };
}

function connections(): Connection[] {
  return baseConnections.map((c) => ({
    ...c,
    threat: threatEnabled && c.remotePublic ? (threatList[c.remoteAddress] ?? []) : [],
    remoteBlocked: blockedRemotes.has(c.remoteAddress),
  }));
}
const backups: BackupInfo[] = [];
let upnpMappings: UpnpReport["mappings"] = [
  { protocol: "TCP", externalPort: 8080, internalClient: "192.168.1.34", internalPort: 8080, description: "node-dev-tunnel", enabled: true, leaseDuration: 0, toThisHost: true },
  { protocol: "UDP", externalPort: 3074, internalClient: "192.168.1.50", internalPort: 3074, description: "Xbox", enabled: true, leaseDuration: 3600, toThisHost: false },
];
const posture = { rdp: false, remoteAssistance: false, smb1: true, llmnr: false };
let safety: { token: string; deadline: number; backupId: string; decided?: "confirmed" | "reverted" } | null = null;

const key = (p: Protocol, port: number) => `${p}-${port}`;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function firewall(): FirewallState {
  const shield = mode !== "open";
  return {
    backend: "windows-firewall",
    available: true,
    mode,
    note: null,
    profiles: ["Domain", "Private", "Public"].map((name) => ({
      name,
      enabled: true,
      defaultInbound: "block",
      defaultOutbound: mode === "isolate" ? "block" : "allow",
      allowInboundRules: !shield,
      active: name === "Private",
    })),
    rules: [
      ...[...blocked].map((k) => {
        const [protocol, port] = k.split("-");
        return { id: `Securiza-Block-${k}`, kind: "portInbound" as const, protocol: protocol as Protocol, port: Number(port), program: null, remote: null };
      }),
      ...[...blockedPrograms].map((program) => ({ id: `Securiza-App-${program.length}`, kind: "programOutbound" as const, protocol: null, port: null, program, remote: null })),
      ...[...blockedRemotes].map((remote) => ({ id: `Securiza-Ip-${remote}-Out`, kind: "remoteAddress" as const, protocol: null, port: null, program: null, remote })),
    ],
    posture: Object.entries(posture).map(([id, ok]) => ({ id, ok })),
  };
}

function ports(): ListeningPort[] {
  return basePorts.map((p) => {
    const internet = p.exposure === "internet" && !upnpMappings.some((m) => m.toThisHost && m.internalPort === p.port) ? "network" : p.exposure;
    return { ...p, exposure: internet, blocked: blocked.has(key(p.protocol, p.port)) };
  });
}

const order: Risk[] = ["info", "low", "medium", "high", "critical"];

function assessment(fw: FirewallState, ps: ListeningPort[], conns: Connection[]): Assessment {
  const findings: Finding[] = [];
  let malPen = 0;
  for (const v of programVerdicts.filter((v) => v.status === "malicious")) {
    const pen = malPen >= 60 ? 0 : Math.min(30, 60 - malPen);
    malPen += pen;
    findings.push({ code: "malwareProgram", risk: "critical", penalty: pen, params: { process: v.name, path: v.path, signature: v.signature, sha256: v.sha256 } });
  }
  let threatPen = 0;
  const seen = new Set<string>();
  for (const c of conns.filter((c) => c.threat.length && !c.remoteBlocked)) {
    if (seen.has(c.remoteAddress)) continue;
    seen.add(c.remoteAddress);
    const pen = threatPen >= 50 ? 0 : Math.min(25, 50 - threatPen);
    threatPen += pen;
    findings.push({ code: "threatConnection", risk: "critical", penalty: pen, params: { address: c.remoteAddress, port: c.remotePort, process: c.process?.name ?? null, feeds: c.threat.join(", ") } });
  }
  const prot = fw.mode !== "open";
  let portPen = 0;
  for (const p of ps) {
    if (p.exposure === "local" || p.blocked || p.ephemeral || order.indexOf(p.risk) < 2) continue;
    const base = p.risk === "critical" ? 12 : p.risk === "high" ? 8 : 3;
    const pen = prot || portPen >= 40 ? 0 : Math.min(base, 40 - portPen);
    portPen += pen;
    findings.push({
      code: prot ? "exposedPortMitigated" : "exposedPort",
      risk: prot ? "info" : p.risk,
      penalty: pen,
      params: { protocol: p.protocol, port: p.port, service: p.service, process: p.processes[0]?.name, internet: p.exposure === "internet" },
    });
  }
  let upPen = 0;
  for (const m of upnpMappings.filter((m) => m.toThisHost)) {
    const pen = upPen < 30 ? 15 : 0;
    upPen += pen;
    findings.push({ code: "upnpMapping", risk: "high", penalty: pen, params: { protocol: m.protocol, externalPort: m.externalPort, internalPort: m.internalPort, description: m.description } });
  }
  findings.push({ code: "upnpEnabled", risk: "low", penalty: 3, params: { gateway: "192.168.1.1:1900" } });
  for (const c of fw.posture) {
    if (c.ok === false) {
      const [risk, penalty]: [Risk, number] = c.id === "rdp" || c.id === "smb1" ? ["high", 10] : c.id === "remoteAssistance" ? ["medium", 5] : ["low", 3];
      findings.push({ code: "posture", risk, penalty, params: { check: c.id } });
    }
  }
  findings.sort((a, b) => order.indexOf(b.risk) - order.indexOf(a.risk) || b.penalty - a.penalty);
  const score = Math.max(0, 100 - findings.reduce((s, f) => s + f.penalty, 0));
  const grade = score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";
  const exposed = ps.filter((p) => !prot && p.exposure !== "local" && !p.blocked);
  return {
    score,
    grade,
    findings,
    listening: ps.length,
    exposed: exposed.length,
    highRisk: exposed.filter((p) => order.indexOf(p.risk) >= 3).length,
    blocked: ps.filter((p) => p.blocked).length,
  };
}

function snapshot(): Snapshot {
  const fw = firewall();
  const ps = ports();
  const conns = connections();
  return { firewall: fw, ports: ps, connections: conns, assessment: assessment(fw, ps, conns), scannedAt: new Date().toISOString(), scanError: null, programs: programVerdicts };
}

function restore(id: string): ActionResult {
  const b = backups.find((x) => x.id === id);
  if (!b) return { ok: false, message: "Copia de seguridad no encontrada", backupId: null };
  b.restored = true;
  mode = "open";
  Object.assign(posture, { rdp: false, remoteAssistance: false, smb1: true, llmnr: false });
  return { ok: true, message: "Configuración restaurada", backupId: null };
}

function exec(a: Action): ActionResult {
  switch (a.type) {
    case "blockPort":
      blocked.add(key(a.protocol, a.port));
      return { ok: true, message: `${a.protocol} ${a.port} bloqueado`, backupId: null };
    case "unblockPort":
      blocked.delete(key(a.protocol, a.port));
      return { ok: true, message: `${a.protocol} ${a.port} desbloqueado`, backupId: null };
    case "blockProgram":
      blockedPrograms.add(a.path);
      return { ok: true, message: "Programa bloqueado", backupId: null };
    case "unblockProgram":
      blockedPrograms.delete(a.path);
      return { ok: true, message: "Programa desbloqueado", backupId: null };
    case "blockRemote":
      blockedRemotes.add(a.address);
      return { ok: true, message: `${a.address} bloqueada`, backupId: null };
    case "unblockRemote":
      blockedRemotes.delete(a.address);
      return { ok: true, message: `${a.address} desbloqueada`, backupId: null };
    case "removeAllRules":
      blocked.clear();
      blockedPrograms.clear();
      blockedRemotes.clear();
      return { ok: true, message: "Reglas eliminadas", backupId: null };
    case "harden": {
      const now = new Date();
      const pad = (n: number) => String(n).padStart(2, "0");
      const id = `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}-${pad(now.getHours())}${pad(now.getMinutes())}${pad(now.getSeconds())}`;
      backups.unshift({ id, createdAt: now.toISOString(), level: a.level, restored: false });
      mode = a.level;
      for (const k of ["TCP-445", "TCP-3389", "TCP-135", "TCP-139", "UDP-137", "UDP-1900", "UDP-5355"]) blocked.add(k);
      Object.assign(posture, { rdp: true, remoteAssistance: true, smb1: true, llmnr: true });
      return { ok: true, message: "Protección aplicada", backupId: id };
    }
    case "restore":
      return restore(a.backupId);
  }
}

export async function mockInvoke<T>(cmd: string, args: Record<string, unknown> = {}): Promise<T> {
  await sleep(cmd === "scan_upnp" ? 900 : 250);
  const r = (v: unknown) => v as T;
  switch (cmd) {
    case "system_info":
      return r({ os: "windows", version: "0.1.0-demo", elevated: false, capabilities: { blockPort: true, blockProgram: true, blockRemote: true, harden: true, isolate: true, restore: true, safetyWindow: true } } satisfies SystemInfo);
    case "snapshot":
      return r(snapshot());
    case "scan_upnp":
      return r({ gatewayFound: true, gateway: "192.168.1.1:1900", externalIp: "203.0.113.24", localIp: "192.168.1.34", mappings: upnpMappings, error: null } satisfies UpnpReport);
    case "remove_upnp_mapping":
      upnpMappings = upnpMappings.filter((m) => !(m.protocol === args.protocol && m.externalPort === args.externalPort && m.toThisHost));
      return mockInvoke<T>("scan_upnp");
    case "apply": {
      const actions = args.actions as Action[];
      const results = actions.map(exec);
      let token: string | null = null;
      const backupId = results.find((x) => x.backupId)?.backupId;
      if (args.safetySeconds && backupId) {
        token = Math.random().toString(16).slice(2, 18).padEnd(16, "0");
        safety = { token, deadline: Date.now() + Number(args.safetySeconds) * 1000, backupId };
      }
      return r({ results, safetyToken: token } satisfies PrivilegedOutcome);
    }
    case "safety_signal":
      if (safety && safety.token === args.token) {
        safety.decided = args.keep ? "confirmed" : "reverted";
        if (!args.keep) restore(safety.backupId);
      }
      return r(undefined);
    case "safety_status": {
      if (!safety || safety.token !== args.token) return r({ state: "pending", result: null } satisfies SafetyStatus);
      if (!safety.decided && Date.now() > safety.deadline) {
        safety.decided = "reverted";
        restore(safety.backupId);
      }
      if (safety.decided) {
        const st: SafetyStatus = { state: safety.decided, result: safety.decided === "reverted" ? { ok: true, message: "Configuración restaurada", backupId: null } : null };
        safety = null;
        return r(st);
      }
      return r({ state: "pending", result: null } satisfies SafetyStatus);
    }
    case "list_backups":
      return r([...backups]);
    case "threat_update":
      threatEnabled = true;
      return r(threatStatus());
    case "malware_status":
      return r({ configured: !!localStorage.getItem(MB_KEY), programs: programVerdicts });
    case "malware_set_key": {
      const key = args.key as string | null;
      if (key === null) {
        localStorage.removeItem(MB_KEY);
        programVerdicts = [];
        return r(undefined);
      }
      if (!/^[A-Za-z0-9]{16,128}$/.test(key) || key.startsWith("bad")) throw new Error("unknown_auth_key");
      localStorage.setItem(MB_KEY, key);
      return r(undefined);
    }
    case "malware_scan":
      if (!localStorage.getItem(MB_KEY)) throw new Error("No hay Auth-Key de abuse.ch");
      return r(malwareScan());
    case "threat_disable":
      threatEnabled = false;
      return r(undefined);
    default:
      throw new Error(`Comando desconocido: ${cmd}`);
  }
}
