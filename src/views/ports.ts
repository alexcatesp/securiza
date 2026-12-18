import { serviceDesc, serviceName, t } from "../i18n";
import { run, store } from "../store";
import type { Action, ListeningPort, Risk } from "../types";
import { button, h, icon, riskChip } from "../ui";

const order: Risk[] = ["info", "low", "medium", "high", "critical"];
type Filter = "exposed" | "risky" | "all";

const ui = { filter: "exposed" as Filter, query: "", ephemeral: false };

function matches(p: ListeningPort): boolean {
  if (!ui.ephemeral && p.ephemeral) return false;
  if (ui.filter === "exposed" && p.exposure === "local") return false;
  if (ui.filter === "risky" && order.indexOf(p.risk) < 2) return false;
  const q = ui.query.trim().toLowerCase();
  if (!q) return true;
  const hay = [String(p.port), p.protocol, p.service ?? "", serviceName(p.service) ?? "", ...p.processes.map((x) => x.name)].join(" ").toLowerCase();
  return hay.includes(q);
}

function sortPorts(a: ListeningPort, b: ListeningPort): number {
  return order.indexOf(b.risk) - order.indexOf(a.risk) || Number(a.blocked) - Number(b.blocked) || a.port - b.port;
}

const exposureIcon = { local: "pc", network: "lan", internet: "globe" } as const;

function row(p: ListeningPort): HTMLElement {
  const canBlock = store.info?.capabilities.blockPort ?? false;
  const names = [...new Set(p.processes.map((x) => x.name))];
  const path = p.processes.find((x) => x.path)?.path ?? "";
  const action: Action = p.blocked ? { type: "unblockPort", protocol: p.protocol, port: p.port } : { type: "blockPort", protocol: p.protocol, port: p.port };
  return h(
    "tr",
    { class: `${p.blocked ? "is-blocked" : ""} risk-row-${p.risk}`, "data-testid": `port-${p.protocol}-${p.port}` },
    h("td", null, riskChip(p.risk)),
    h("td", { class: "mono" }, h("span", { class: "proto" }, p.protocol), " ", h("strong", null, String(p.port))),
    h(
      "td",
      null,
      h("div", { class: "cell-main" }, serviceName(p.service) ?? (p.ephemeral ? t("ports.dynamic") : t("ports.unknownService"))),
      serviceDesc(p.service) ? h("div", { class: "cell-sub" }, serviceDesc(p.service)) : null,
    ),
    h("td", { title: path }, h("div", { class: "cell-main" }, names.join(", ") || "—"), h("div", { class: "cell-sub mono" }, `PID ${p.processes.map((x) => x.pid).join(", ")}`)),
    h(
      "td",
      { title: t("ports.listenOn", { addr: p.addresses.join(", ") }) },
      h("span", { class: `reach reach-${p.exposure}` }, icon(exposureIcon[p.exposure]), t(`exposure.${p.exposure}`)),
      h("div", { class: "cell-sub mono" }, p.addresses.join("  ")),
    ),
    h(
      "td",
      { class: "cell-action" },
      p.exposure === "local" && !p.blocked
        ? h("span", { class: "muted small" }, "—")
        : button(p.blocked ? t("common.unblock") : t("common.block"), {
            kind: p.blocked ? "ghost" : "subtle",
            icon: p.blocked ? "unlock" : "lock",
            disabled: store.busy || !canBlock,
            testid: `toggle-${p.protocol}-${p.port}`,
            onClick: () => void run([action]),
          }),
    ),
  );
}

export function portsView(): HTMLElement {
  const snap = store.snap;
  if (!snap) return h("div", { class: "loading" }, h("div", { class: "spinner" }));

  const tableHost = h("div", { class: "table-wrap" });
  const countEl = h("span", { class: "muted small" });

  const renderTable = () => {
    const rows = snap.ports.filter(matches).sort(sortPorts);
    countEl.textContent = t("ports.count", { shown: rows.length, total: snap.ports.length });
    tableHost.replaceChildren(
      rows.length
        ? h(
            "table",
            { class: "table", "data-testid": "ports-table" },
            h(
              "thead",
              null,
              h(
                "tr",
                null,
                ...["risk", "port", "service", "process", "reach", "action"].map((c) => h("th", null, t(`ports.col.${c}`))),
              ),
            ),
            h("tbody", null, ...rows.map(row)),
          )
        : h("p", { class: "empty" }, t("common.none")),
    );
  };

  const risky = snap.ports.filter((p) => !p.blocked && p.exposure !== "local" && !p.ephemeral && order.indexOf(p.risk) >= 3);
  const seg = (f: Filter) =>
    h(
      "button",
      {
        class: `seg ${ui.filter === f ? "on" : ""}`,
        type: "button",
        "data-testid": `filter-${f}`,
        onclick: (e: Event) => {
          ui.filter = f;
          (e.currentTarget as HTMLElement).parentElement?.querySelectorAll(".seg").forEach((s) => s.classList.remove("on"));
          (e.currentTarget as HTMLElement).classList.add("on");
          renderTable();
        },
      },
      t(`ports.filter.${f}`),
    );

  const search = h("input", { class: "search", type: "search", placeholder: t("common.search"), value: ui.query, "data-testid": "ports-search" });
  search.addEventListener("input", () => {
    ui.query = search.value;
    renderTable();
  });
  const eph = h("input", { type: "checkbox", checked: ui.ephemeral });
  eph.addEventListener("change", () => {
    ui.ephemeral = eph.checked;
    renderTable();
  });

  renderTable();
  return h(
    "div",
    { class: "view" },
    h("header", { class: "view-head" }, h("h1", null, t("ports.title")), h("p", { class: "muted" }, t("ports.subtitle"))),
    snap.firewall.mode !== "open" ? h("div", { class: "banner banner-ok", "data-testid": "ports-shield" }, icon("shield"), t("ports.shieldOn")) : null,
    h(
      "div",
      { class: "toolbar" },
      h("div", { class: "segmented" }, seg("exposed"), seg("risky"), seg("all")),
      search,
      h("label", { class: "check" }, eph, t("ports.ephemeral")),
      h("span", { class: "spacer" }),
      countEl,
      risky.length && store.info?.capabilities.blockPort
        ? button(t("ports.blockRisky", { n: risky.length }), {
            kind: "danger",
            icon: "lock",
            disabled: store.busy,
            testid: "block-risky",
            onClick: () => void run(risky.map((p) => ({ type: "blockPort" as const, protocol: p.protocol, port: p.port }))),
          })
        : null,
    ),
    h("section", { class: "card flush" }, tableHost),
  );
}
