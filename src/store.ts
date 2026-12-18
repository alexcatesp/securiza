// Estado global de la app y acciones que hablan con el backend.

import { api, ELEVATION_CANCELLED } from "./api";
import { t } from "./i18n";
import type { Action, BackupInfo, HardenLevel, Snapshot, SystemInfo, UpnpReport } from "./types";
import { button, h, icon, modal, toast } from "./ui";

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

export async function refresh(opts: { silent?: boolean } = {}) {
  if (store.scanning) return;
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
