import { t } from "../i18n";
import { refresh, run, store } from "../store";
import type { Connection } from "../types";
import { button, confirmDialog, fmtAddr, h, icon } from "../ui";

const ui = { auto: true };
let timer: number | undefined;

/** Detiene la actualización automática al salir de la vista. */
export function stopConnectionsTimer() {
  if (timer !== undefined) clearInterval(timer);
  timer = undefined;
}

function blockedPrograms(): Set<string> {
  return new Set(
    (store.snap?.firewall.rules ?? [])
      .filter((r) => r.kind === "programOutbound" && r.program)
      .map((r) => r.program!.toLowerCase()),
  );
}

async function toggleApp(path: string, name: string, blocked: boolean) {
  if (blocked) {
    await run([{ type: "unblockProgram", path }]);
    return;
  }
  if (await confirmDialog(t("conn.blockAppConfirm", { name }), t("conn.blockAppBody"), t("conn.blockApp"), true)) {
    await run([{ type: "blockProgram", path }]);
  }
}

function row(c: Connection, blocked: Set<string>): HTMLElement {
  const path = c.process?.path ?? null;
  const isBlocked = !!path && blocked.has(path.toLowerCase());
  const canBlock = !!path && (store.info?.capabilities.blockProgram ?? false);
  return h(
    "tr",
    { class: c.inbound && c.remotePublic ? "risk-row-high" : "" },
    h("td", null, h("span", { class: `dir ${c.inbound ? "dir-in" : "dir-out"}` }, icon(c.inbound ? "arrowIn" : "arrowOut"), t(c.inbound ? "conn.in" : "conn.out"))),
    h(
      "td",
      { title: path ?? "" },
      h("div", { class: "cell-main" }, c.process?.name ?? "—"),
      h("div", { class: "cell-sub mono" }, c.process ? `PID ${c.process.pid}` : ""),
    ),
    h(
      "td",
      { class: "mono" },
      h("div", { class: "cell-main" }, fmtAddr(c.remoteAddress, c.remotePort)),
      h("div", { class: "cell-sub" }, h("span", { class: `reach reach-${c.remotePublic ? "internet" : "network"}` }, icon(c.remotePublic ? "globe" : "lan"), t(c.remotePublic ? "conn.public" : "conn.private")), " ← ", `:${c.localPort}`),
    ),
    h("td", { class: "mono small" }, c.state),
    h(
      "td",
      { class: "cell-action" },
      canBlock
        ? button(t(isBlocked ? "conn.unblockApp" : "conn.blockApp"), {
            kind: isBlocked ? "ghost" : "subtle",
            icon: isBlocked ? "unlock" : "ban",
            disabled: store.busy,
            onClick: () => void toggleApp(path!, c.process!.name, isBlocked),
          })
        : null,
    ),
  );
}

export function connectionsView(): HTMLElement {
  const snap = store.snap;
  if (!snap) return h("div", { class: "loading" }, h("div", { class: "spinner" }));
  const conns = snap.connections;
  const blocked = blockedPrograms();

  stopConnectionsTimer();
  if (ui.auto) timer = window.setInterval(() => void refresh({ silent: true }), 5000);

  const auto = h("input", { type: "checkbox", checked: ui.auto, "data-testid": "conn-auto" });
  auto.addEventListener("change", () => {
    ui.auto = auto.checked;
    stopConnectionsTimer();
    if (ui.auto) timer = window.setInterval(() => void refresh({ silent: true }), 5000);
  });

  // Resumen por programa
  const byProc = new Map<string, { n: number; pub: number }>();
  for (const c of conns) {
    const k = c.process?.name ?? "—";
    const v = byProc.get(k) ?? { n: 0, pub: 0 };
    v.n++;
    if (c.remotePublic) v.pub++;
    byProc.set(k, v);
  }
  const top = [...byProc.entries()].sort((a, b) => b[1].n - a[1].n).slice(0, 8);
  const max = top[0]?.[1].n ?? 1;

  const blockedRules = snap.firewall.rules.filter((r) => r.kind === "programOutbound");

  return h(
    "div",
    { class: "view" },
    h("header", { class: "view-head" }, h("h1", null, t("conn.title")), h("p", { class: "muted" }, t("conn.subtitle"))),
    h(
      "div",
      { class: "toolbar" },
      h("span", { class: "muted", "data-testid": "conn-summary" }, t("conn.summary", { n: conns.length, pub: conns.filter((c) => c.remotePublic).length, inb: conns.filter((c) => c.inbound).length })),
      h("span", { class: "spacer" }),
      h("label", { class: "check" }, auto, t("conn.auto")),
    ),
    h(
      "div",
      { class: "two-col wide-left" },
      h(
        "section",
        { class: "card flush" },
        h(
          "div",
          { class: "table-wrap" },
          conns.length
            ? h(
                "table",
                { class: "table", "data-testid": "conn-table" },
                h("thead", null, h("tr", null, ...["dir", "process", "remote", "state", "action"].map((c) => h("th", null, t(`conn.col.${c}`))))),
                h("tbody", null, ...conns.map((c) => row(c, blocked))),
              )
            : h("p", { class: "empty" }, t("common.none")),
        ),
      ),
      h(
        "div",
        { class: "stack" },
        h(
          "section",
          { class: "card" },
          h("h3", { class: "card-title" }, icon("connections"), t("conn.byProcess")),
          h(
            "ul",
            { class: "bars" },
            ...top.map(([name, v]) =>
              h(
                "li",
                null,
                h("span", { class: "bar-label" }, name),
                h("span", { class: "bar" }, h("span", { class: "bar-fill", style: `width:${(v.n / max) * 100}%` })),
                h("span", { class: "bar-num mono" }, String(v.n)),
              ),
            ),
          ),
        ),
        blockedRules.length
          ? h(
              "section",
              { class: "card" },
              h("h3", { class: "card-title" }, icon("ban"), t("conn.blockedApps")),
              h(
                "ul",
                { class: "plain" },
                ...blockedRules.map((r) =>
                  h(
                    "li",
                    { class: "rule-item" },
                    h("span", { class: "mono small", title: r.program ?? "" }, (r.program ?? "").split(/[\\/]/).pop() ?? ""),
                    button(t("conn.unblockApp"), { kind: "ghost", icon: "unlock", disabled: store.busy, onClick: () => void run([{ type: "unblockProgram", path: r.program! }]) }),
                  ),
                ),
              ),
            )
          : null,
      ),
    ),
  );
}
