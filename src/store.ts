// Estado global de la app y acciones que hablan con el backend.

import { api, ELEVATION_CANCELLED } from "./api";
import { t } from "./i18n";
import type { Action, BackupInfo, HardenLevel, Snapshot, SystemInfo, ThreatStatus, UpnpReport } from "./types";
import { button, h, icon, modal, toast } from "./ui";

const THREAT_KEY = "securiza.threatIntel";
/** Cada cuánto se recargan las listas; el backend solo descarga si la caché tiene más de 12 h. */
const THREAT_INTERVAL = 60 * 60 * 1000;
let threatTimer: number | undefined;
/** Cada cuánto se comprueban de nuevo los programas (la caché evita repetir consultas). */
const MALWARE_INTERVAL = 10 * 60 * 1000;
let malwareTimer: number | undefined;

export type View = "dashboard" | "ports" | "connections" | "router" | "backups" | "help";

export const store = {
  view: "dashboard" as View,
  info: null as SystemInfo | null,
  snap: null as Snapshot | null,
  upnp: null as UpnpReport | null,
  upnpScanning: false,
  backups: [] as BackupInfo[],
  scanning: false,
  busy: false,
  error: null as string | null,
  /** Reputación de conexiones: activada por el usuario (se recuerda entre sesiones). */
  threatEnabled: localStorage.getItem(THREAT_KEY) === "1",
  threat: null as ThreatStatus | null,
  threatLoading: false,
  /** MalwareBazaar: hay Auth-Key guardada. */
  malwareConfigured: false,
  malwareScanning: false,
  malwareLastScan: null as string | null,
};

type Listener = () => void;
const listeners = new Set<Listener>();

export function subscribe(fn: Listener): () => void {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

export function emit() {
  for (const fn of listeners) fn();
}

let refreshAgain = false;

export async function refresh(opts: { silent?: boolean } = {}) {
  if (store.scanning) {
    // Hay un escaneo en curso que quizá empezó antes del cambio: se repite al terminar.
    refreshAgain = true;
    return;
  }
  store.scanning = true;
  if (!opts.silent) emit();
  try {
    const [snap, backups] = await Promise.all([api.snapshot(), api.listBackups()]);
    store.snap = snap;
    store.backups = backups;
    store.error = snap.scanError;
  } catch (e) {
    store.error = String(e);
  } finally {
    store.scanning = false;
    emit();
  }
  if (refreshAgain) {
    refreshAgain = false;
    await refresh({ silent: true });
  }
}

export async function scanRouter() {
  store.upnpScanning = true;
  emit();
  try {
    store.upnp = await api.scanUpnp();
  } catch (e) {
    toast(String(e), "error");
  } finally {
    store.upnpScanning = false;
  }
  await refresh({ silent: true });
}

export async function removeMapping(protocol: "TCP" | "UDP", externalPort: number) {
  try {
    store.upnp = await api.removeUpnpMapping(protocol, externalPort);
    toast(t("router.removed"), "ok");
  } catch (e) {
    toast(t("toast.failed", { msg: String(e) }), "error");
  }
  await refresh({ silent: true });
}

/** Ejecuta acciones privilegiadas mostrando el resultado. Devuelve true si todas fueron bien. */
export async function run(actions: Action[], okMessage = t("toast.applied"), safetySeconds?: number): Promise<boolean> {
  if (store.busy) return false;
  store.busy = true;
  emit();
  try {
    const out = await api.apply(actions, safetySeconds);
    const failed = out.results.filter((r) => !r.ok);
    if (failed.length) {
      toast(t("toast.failed", { msg: failed.map((f) => f.message).join("; ") }), "error");
    } else {
      toast(okMessage, "ok");
    }
    if (out.safetyToken) safetyWindow(out.safetyToken, safetySeconds ?? 60);
    return failed.length === 0;
  } catch (e) {
    const msg = String(e);
    toast(msg.includes(ELEVATION_CANCELLED) ? t("toast.cancelled") : t("toast.failed", { msg }), msg.includes(ELEVATION_CANCELLED) ? "info" : "error");
    return false;
  } finally {
    store.busy = false;
    await refresh({ silent: true });
  }
}

export function harden(level: HardenLevel) {
  const safety = level === "shield" && store.info?.capabilities.safetyWindow ? 60 : undefined;
  return run([{ type: "harden", level }], t(level === "shield" ? "toast.shieldApplied" : "toast.isolated"), safety);
}

/** Última copia de seguridad sin restaurar, si la hay. */
export function latestBackup(): BackupInfo | null {
  return store.backups.find((b) => !b.restored) ?? null;
}

/** Ventana de seguridad: cuenta atrás con confirmación o reversión automática. */
function safetyWindow(token: string, seconds: number) {
  const deadline = Date.now() + seconds * 1000;
  const counter = h("strong", { class: "countdown", "data-testid": "safety-countdown" }, String(seconds));
  const bar = h("div", { class: "countdown-bar" });
  let finished = false;
  let close: () => void = () => {};

  const finish = (state: string) => {
    if (finished) return;
    finished = true;
    clearInterval(timer);
    close();
    toast(t(state === "confirmed" ? "safety.confirmed" : "safety.reverted"), state === "confirmed" ? "ok" : "info");
    void refresh({ silent: true });
  };

  const decide = async (keep: boolean) => {
    keepBtn.disabled = true;
    revertBtn.disabled = true;
    await api.safetySignal(token, keep);
  };

  const keepBtn = button(t("safety.keep"), { kind: "primary", icon: "check", onClick: () => void decide(true), testid: "safety-keep" });
  const revertBtn = button(t("safety.revert"), { kind: "ghost", icon: "undo", onClick: () => void decide(false), testid: "safety-revert" });

  const content = h(
    "div",
    { "data-testid": "safety-modal" },
    h("div", { class: "modal-hero" }, icon("shield", "icon icon-xl")),
    h("h2", { class: "modal-title" }, t("safety.title")),
    h("p", { class: "modal-body" }, t("safety.body")),
    h("p", { class: "modal-countdown" }, ...t("safety.countdown", { s: "\u0000" }).split("\u0000").flatMap((part, i) => (i === 0 ? [part] : [counter, part]))),
    bar,
    h("div", { class: "modal-actions" }, revertBtn, keepBtn),
  );
  close = modal(content, { dismissable: false });

  const timer = setInterval(async () => {
    const left = Math.max(0, Math.ceil((deadline - Date.now()) / 1000));
    counter.textContent = String(left);
    bar.style.setProperty("--p", String(left / seconds));
    try {
      const st = await api.safetyStatus(token);
      if (st.state !== "pending") finish(st.state);
    } catch {
      /* se reintenta en el siguiente ciclo */
    }
    // Margen para que el ayudante termine de restaurar.
    if (Date.now() > deadline + 30_000) finish("reverted");
  }, 1000);
}

/** Carga (y si hace falta descarga) las listas de reputación y vuelve a escanear. */
export async function updateThreats(force = false) {
  if (store.threatLoading) return;
  store.threatLoading = true;
  emit();
  try {
    store.threat = await api.threatUpdate(force);
    const failed = store.threat.feeds.filter((f) => f.error);
    if (force && !failed.length) toast(t("threat.updated"), "ok");
    if (failed.length && failed.length === store.threat.feeds.length && store.threat.feeds.every((f) => !f.entries)) {
      toast(t("threat.failed", { msg: failed[0].error ?? "" }), "error");
    }
  } catch (e) {
    toast(t("threat.failed", { msg: String(e) }), "error");
  } finally {
    store.threatLoading = false;
  }
  await refresh({ silent: true });
}

export async function setThreatEnabled(on: boolean) {
  store.threatEnabled = on;
  localStorage.setItem(THREAT_KEY, on ? "1" : "0");
  if (threatTimer !== undefined) clearInterval(threatTimer);
  threatTimer = undefined;
  if (on) {
    threatTimer = window.setInterval(() => void updateThreats(), THREAT_INTERVAL);
    await updateThreats();
  } else {
    store.threat = null;
    await api.threatDisable();
    await refresh({ silent: true });
  }
}

/** Al arrancar: reactiva la reputación si el usuario la dejó activada. */
export async function initThreats() {
  if (store.threatEnabled) await setThreatEnabled(true);
}

function malwareError(msg: string): string {
  return /unknown_auth_key|unauthorized/i.test(msg) ? t("mb.badKey") : msg;
}

/** Comprueba en MalwareBazaar los programas con actividad de red y vuelve a escanear. */
export async function scanMalware(force = false) {
  if (store.malwareScanning || !store.malwareConfigured) return;
  store.malwareScanning = true;
  emit();
  try {
    const res = await api.malwareScan(force);
    store.malwareLastScan = new Date().toISOString();
    const bad = res.filter((r) => r.status === "malicious").length;
    if (force) toast(bad ? t("mb.foundToast", { n: bad }) : t("mb.cleanToast", { n: res.length }), bad ? "error" : "ok");
  } catch (e) {
    toast(t("mb.failed", { msg: malwareError(String(e)) }), "error");
  } finally {
    store.malwareScanning = false;
  }
  await refresh({ silent: true });
}

function startMalwareTimer() {
  if (malwareTimer !== undefined) clearInterval(malwareTimer);
  malwareTimer = store.malwareConfigured ? window.setInterval(() => void scanMalware(), MALWARE_INTERVAL) : undefined;
}

/** Guarda (y valida) la Auth-Key, o la borra con null. Devuelve true si fue bien. */
export async function setMalwareKey(key: string | null): Promise<boolean> {
  try {
    await api.malwareSetKey(key);
  } catch (e) {
    toast(t("mb.failed", { msg: malwareError(String(e)) }), "error");
    return false;
  }
  store.malwareConfigured = key !== null;
  store.malwareLastScan = null;
  startMalwareTimer();
  if (key !== null) {
    toast(t("mb.keySaved"), "ok");
    await scanMalware();
  } else {
    await refresh({ silent: true });
  }
  return true;
}

/** Al arrancar: si hay clave guardada, comprueba los programas. */
export async function initMalware() {
  try {
    store.malwareConfigured = (await api.malwareStatus()).configured;
  } catch {
    store.malwareConfigured = false;
  }
  startMalwareTimer();
  if (store.malwareConfigured) await scanMalware();
}
