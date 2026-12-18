// Utilidades de interfaz. Todo el texto variable (nombres de procesos, descripciones que
// llegan del router...) se inserta con textContent: nunca como HTML.

import { t } from "./i18n";
import type { Risk } from "./types";

type Child = Node | string | number | null | undefined | false;
type Attrs = Record<string, string | number | boolean | EventListener | undefined | null>;

export function h<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs: Attrs | null = null,
  ...children: (Child | Child[])[]
): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === undefined || v === null || v === false) continue;
      if (k.startsWith("on") && typeof v === "function") {
        el.addEventListener(k.slice(2).toLowerCase(), v as EventListener);
      } else if (k === "class") {
        el.className = String(v);
      } else if (v === true) {
        el.setAttribute(k, "");
      } else {
        el.setAttribute(k, String(v));
      }
    }
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

/** Iconos SVG estáticos (contenido fijo, no proviene de datos externos). */
const ICONS: Record<string, string> = {
  shield: '<path d="M12 3 4 6v6c0 4.6 3.3 8.3 8 9 4.7-.7 8-4.4 8-9V6l-8-3Z"/><path d="m9 12 2 2 4-4"/>',
  dashboard: '<rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/>',
  ports: '<circle cx="12" cy="12" r="3"/><path d="M12 2v4M12 18v4M2 12h4M18 12h4M4.9 4.9l2.8 2.8M16.3 16.3l2.8 2.8M4.9 19.1l2.8-2.8M16.3 7.7l2.8-2.8"/>',
  connections: '<path d="M7 7h10M7 7l3-3M7 7l3 3M17 17H7m10 0-3-3m3 3-3 3"/>',
  router: '<rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 17h.01M11 17h.01M8 9a5.6 5.6 0 0 1 8 0M5 6a9.9 9.9 0 0 1 14 0"/>',
  backups: '<path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5M12 7v5l3 2"/>',
  help: '<circle cx="12" cy="12" r="9"/><path d="M9.5 9a2.5 2.5 0 1 1 3.5 2.3c-.6.3-1 .9-1 1.6v.6M12 17h.01"/>',
  refresh: '<path d="M20 11a8 8 0 0 0-14.3-4.9L4 8M4 4v4h4M4 13a8 8 0 0 0 14.3 4.9L20 16M20 20v-4h-4"/>',
  lock: '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
  unlock: '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 7.8-1.2"/>',
  power: '<path d="M12 3v9M6.3 6.3a8 8 0 1 0 11.4 0"/>',
  undo: '<path d="M9 14 4 9l5-5"/><path d="M4 9h11a5 5 0 0 1 0 10h-3"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>',
  lan: '<rect x="9" y="3" width="6" height="5" rx="1"/><rect x="3" y="16" width="6" height="5" rx="1"/><rect x="15" y="16" width="6" height="5" rx="1"/><path d="M12 8v4M6 16v-2h12v2"/>',
  pc: '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/>',
  check: '<path d="m5 12 5 5 9-10"/>',
  alert: '<path d="M12 3 2 20h20L12 3Z"/><path d="M12 10v4M12 17h.01"/>',
  arrowIn: '<path d="M14 5h5v14h-5M10 8l4 4-4 4M14 12H3"/>',
  arrowOut: '<path d="M10 5H5v14h5M14 8l4 4-4 4M18 12H7"/>',
  trash: '<path d="M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3"/>',
  ban: '<circle cx="12" cy="12" r="9"/><path d="m5.6 5.6 12.8 12.8"/>',
};

export function icon(name: string, cls = "icon"): SVGSVGElement {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("class", cls);
  svg.setAttribute("aria-hidden", "true");
  svg.innerHTML = ICONS[name] ?? "";
  return svg;
}

export function riskChip(risk: Risk): HTMLElement {
  return h("span", { class: `chip risk-${risk}` }, t(`risk.${risk}`));
}

export function button(
  label: string,
  opts: { kind?: "primary" | "danger" | "ghost" | "subtle"; icon?: string; onClick?: () => void; disabled?: boolean; title?: string; testid?: string } = {},
): HTMLButtonElement {
  const b = h(
    "button",
    {
      class: `btn ${opts.kind ? `btn-${opts.kind}` : ""}`,
      type: "button",
      disabled: opts.disabled,
      title: opts.title,
      "data-testid": opts.testid,
    },
    opts.icon ? icon(opts.icon) : null,
    h("span", null, label),
  );
  if (opts.onClick) b.addEventListener("click", opts.onClick);
  return b;
}

let toastHost: HTMLElement | null = null;

export function toast(message: string, kind: "ok" | "error" | "info" = "info") {
  if (!toastHost) {
    toastHost = h("div", { class: "toasts", role: "status", "aria-live": "polite" });
    document.body.append(toastHost);
  }
  const el = h("div", { class: `toast toast-${kind}` }, icon(kind === "ok" ? "check" : kind === "error" ? "alert" : "help"), h("span", null, message));
  toastHost.append(el);
  setTimeout(() => el.classList.add("leaving"), 4200);
  setTimeout(() => el.remove(), 4700);
}

/** Modal genérico. Devuelve una función para cerrarlo. */
export function modal(content: HTMLElement, opts: { danger?: boolean; dismissable?: boolean } = {}): () => void {
  const backdrop = h("div", { class: "modal-backdrop" });
  const box = h("div", { class: `modal ${opts.danger ? "modal-danger" : ""}`, role: "dialog", "aria-modal": "true" }, content);
  backdrop.append(box);
  const close = () => {
    backdrop.classList.add("leaving");
    setTimeout(() => backdrop.remove(), 160);
    document.removeEventListener("keydown", onKey);
  };
  const onKey = (e: KeyboardEvent) => {
    if (e.key === "Escape" && opts.dismissable !== false) close();
  };
  document.addEventListener("keydown", onKey);
  if (opts.dismissable !== false) {
    backdrop.addEventListener("click", (e) => {
      if (e.target === backdrop) close();
    });
  }
  document.body.append(backdrop);
  (box.querySelector("button") as HTMLButtonElement | null)?.focus();
  return close;
}

export function confirmDialog(title: string, body: string, confirmLabel: string, danger = false): Promise<boolean> {
  return new Promise((resolve) => {
    let close: () => void = () => {};
    const done = (v: boolean) => {
      close();
      resolve(v);
    };
    const content = h(
      "div",
      null,
      h("h2", { class: "modal-title" }, danger ? icon("alert") : null, title),
      h("p", { class: "modal-body" }, body),
      h(
        "div",
        { class: "modal-actions" },
        button(t("common.cancel"), { kind: "ghost", onClick: () => done(false), testid: "confirm-cancel" }),
        button(confirmLabel, { kind: danger ? "danger" : "primary", onClick: () => done(true), testid: "confirm-ok" }),
      ),
    );
    close = modal(content, { danger });
  });
}

export function formatTime(iso: string, withDate = false): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return withDate
    ? d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" })
    : d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

export function fmtAddr(addr: string, port: number): string {
  return addr.includes(":") ? `[${addr}]:${port}` : `${addr}:${port}`;
}
