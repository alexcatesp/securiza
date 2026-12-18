import "./styles.css";
import { api, isTauri } from "./api";
import { lang, setLang, t } from "./i18n";
import { emit, initMalware, initThreats, refresh, store, subscribe, type View } from "./store";
import { button, formatTime, h, icon } from "./ui";
import { backupsView, helpView } from "./views/backups";
import { connectionsView, stopConnectionsTimer } from "./views/connections";
import { dashboardView } from "./views/dashboard";
import { portsView } from "./views/ports";
import { routerView } from "./views/router";

const NAV: { id: View; icon: string }[] = [
  { id: "dashboard", icon: "dashboard" },
  { id: "ports", icon: "ports" },
  { id: "connections", icon: "connections" },
  { id: "router", icon: "router" },
  { id: "backups", icon: "backups" },
  { id: "help", icon: "help" },
];

const root = document.getElementById("app")!;

function sidebar(): HTMLElement {
  const exposed = store.snap?.assessment.highRisk ?? 0;
  const threats =
    new Set((store.snap?.connections ?? []).filter((c) => c.threat?.length && !c.remoteBlocked).map((c) => c.remoteAddress)).size +
    (store.snap?.programs ?? []).filter((p) => p.status === "malicious").length;
  return h(
    "aside",
    { class: "sidebar" },
    h("div", { class: "brand" }, icon("shield", "icon brand-icon"), h("div", null, h("strong", null, "Securiza"), h("span", null, t("app.tagline")))),
    h(
      "nav",
      null,
      ...NAV.map((n) =>
        h(
          "button",
          {
            class: `nav-item ${store.view === n.id ? "active" : ""}`,
            type: "button",
            "data-testid": `nav-${n.id}`,
            onclick: () => go(n.id),
          },
          icon(n.icon),
          h("span", null, t(`nav.${n.id}`)),
          n.id === "ports" && exposed ? h("span", { class: "badge" }, String(exposed)) : null,
          n.id === "connections" && threats ? h("span", { class: "badge", "data-testid": "threat-badge" }, String(threats)) : null,
        ),
      ),
    ),
    h(
      "div",
      { class: "sidebar-foot" },
      h(
        "button",
        {
          class: "lang",
          type: "button",
          "data-testid": "lang-toggle",
          onclick: () => {
            setLang(lang() === "es" ? "en" : "es");
            render();
          },
        },
        t("lang.toggle"),
      ),
      h("span", { class: "muted small" }, `v${store.info?.version ?? ""}`),
    ),
  );
}

function header(): HTMLElement {
  const info = store.info;
  return h(
    "header",
    { class: "topbar" },
    !isTauri ? h("span", { class: "demo-pill", "data-testid": "demo" }, t("header.demo")) : null,
    info
      ? h(
          "span",
          { class: `priv ${info.elevated ? "priv-admin" : ""}`, title: info.elevated ? "" : t("header.standardHint") },
          icon(info.elevated ? "unlock" : "lock"),
          info.elevated ? t("header.elevated") : t("header.standard"),
        )
      : null,
    h("span", { class: "spacer" }),
    store.snap ? h("span", { class: "muted small" }, t("header.lastScan", { time: formatTime(store.snap.scannedAt) })) : null,
    button(store.scanning ? t("header.scanning") : t("header.rescan"), {
      kind: "ghost",
      icon: "refresh",
      disabled: store.scanning,
      testid: "rescan",
      onClick: () => void refresh(),
    }),
  );
}

function currentView(): HTMLElement {
  switch (store.view) {
    case "dashboard":
      return dashboardView();
    case "ports":
      return portsView();
    case "connections":
      return connectionsView();
    case "router":
      return routerView();
    case "backups":
      return backupsView();
    case "help":
      return helpView();
  }
}

function go(view: View) {
  if (view !== "connections") stopConnectionsTimer();
  store.view = view;
  render(true);
}

let mainEl: HTMLElement | null = null;

function render(resetScroll = false) {
  const scroll = resetScroll ? 0 : (mainEl?.scrollTop ?? 0);
  const main = h(
    "main",
    { class: `content ${store.busy ? "is-busy" : ""}` },
    store.error ? h("div", { class: "banner banner-error" }, icon("alert"), t("error.scan", { msg: store.error })) : null,
    currentView(),
  );
  root.replaceChildren(h("div", { class: "shell" }, sidebar(), h("div", { class: "main-col" }, header(), main)));
  mainEl = main;
  main.scrollTop = scroll;
}

async function boot() {
  document.documentElement.lang = lang();
  subscribe(() => render());
  render();
  try {
    store.info = await api.systemInfo();
  } catch (e) {
    store.error = String(e);
  }
  emit();
  await refresh();
  await Promise.all([initThreats(), initMalware()]);
}

void boot();
