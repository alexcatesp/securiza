import { t } from "../i18n";
import { refresh, run, scanMalware, setMalwareKey, setThreatEnabled, store, updateThreats } from "../store";
import type { Connection, ProgramVerdict } from "../types";
import { button, confirmDialog, fmtAddr, formatTime, h, icon, modal } from "../ui";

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

async function toggleRemote(address: string, blocked: boolean) {
  if (blocked) {
    await run([{ type: "unblockRemote", address }], t("threat.unblocked", { address }));
    return;
  }
  if (await confirmDialog(t("threat.blockConfirm", { address }), t("threat.blockBody"), t("threat.block"), true)) {
    await run([{ type: "blockRemote", address }], t("threat.blocked", { address }));
  }
}

export function feedName(id: string): string {
  return t(`threat.feed.${id}`);
}

/** Tarjeta de reputación: activar/desactivar, estado de las listas y actualización manual. */
function threatCard(threats: Connection[]): HTMLElement {
  const st = store.threat;
  const on = store.threatEnabled;
  const toggle = button(t(on ? "threat.disable" : "threat.enable"), {
    kind: on ? "ghost" : "primary",
    icon: on ? "lock" : "shield",
    disabled: store.threatLoading,
    testid: "threat-toggle",
    onClick: () => void setThreatEnabled(!on),
  });
  const ips = new Set(threats.map((c) => c.remoteAddress)).size;
  return h(
    "section",
    { class: `card threat-card ${on && ips ? "threat-alert" : ""}`, "data-testid": "threat-card" },
    h(
      "div",
      { class: "threat-head" },
      h("h3", { class: `card-title ${on ? (ips ? "" : "ok") : ""}` }, icon(on && ips ? "alert" : "shield"), t("threat.title")),
      h("span", { class: "spacer" }),
      on
        ? button(store.threatLoading ? t("threat.loading") : t("threat.update"), {
            kind: "ghost",
            icon: "refresh",
            disabled: store.threatLoading,
            testid: "threat-update",
            onClick: () => void updateThreats(true),
          })
        : null,
      toggle,
    ),
    !on
      ? h("p", { class: "muted small" }, t("threat.intro"))
      : h(
          "div",
          { class: "threat-body" },
          h(
            "p",
            { class: ips ? "threat-verdict bad" : "threat-verdict ok", "data-testid": "threat-verdict" },
            store.threatLoading && !st ? t("threat.loading") : ips === 1 ? t("threat.found1") : ips ? t("threat.found", { n: ips }) : t("threat.clean"),
          ),
          st
            ? h(
                "ul",
                { class: "feeds" },
                ...st.feeds.map((f) =>
                  h(
                    "li",
                    { class: f.error && !f.entries ? "bad" : "" },
                    h("strong", null, f.name),
                    " · ",
                    t("threat.entries", { n: f.entries.toLocaleString() }),
                    f.updatedAt ? ` · ${t("threat.updatedAt", { time: formatTime(f.updatedAt, true) })}` : "",
                    f.error ? h("span", { class: "muted small", title: f.error }, ` · ${t("threat.feedError")}`) : null,
                  ),
                ),
              )
            : null,
          h("p", { class: "muted small" }, t("threat.privacy")),
        ),
  );
}

/** Diálogo para introducir la Auth-Key de abuse.ch (en un modal: la vista se redibuja cada 5 s). */
function keyDialog() {
  const input = h("input", {
    class: "search key-input",
    type: "password",
    autocomplete: "off",
    spellcheck: "false",
    placeholder: t("mb.keyPlaceholder"),
    "data-testid": "mb-key-input",
  });
  let close: () => void = () => {};
  const save = button(t("mb.saveKey"), {
    kind: "primary",
    icon: "check",
    testid: "mb-key-save",
    onClick: async () => {
      const key = input.value.trim();
      if (!key) return;
      save.disabled = true;
      save.textContent = t("mb.verifying");
      if (await setMalwareKey(key)) close();
      else {
        save.disabled = false;
        save.textContent = t("mb.saveKey");
      }
    },
  });
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter") save.click();
  });
  const content = h(
    "div",
    { "data-testid": "mb-key-modal" },
    h("h2", { class: "modal-title" }, t("mb.keyTitle")),
    h("p", { class: "modal-body" }, t("mb.keyHelp")),
    h("p", { class: "modal-body mono small" }, "https://auth.abuse.ch/"),
    input,
    h("p", { class: "muted small" }, t("mb.keyStorage")),
    h("div", { class: "modal-actions" }, button(t("common.cancel"), { kind: "ghost", onClick: () => close() }), save),
  );
  close = modal(content);
  input.focus();
}

function verdictChip(v: ProgramVerdict): HTMLElement {
  return h(
    "span",
    { class: "chip risk-critical", title: v.sha256 ?? "", "data-testid": "malware-chip" },
    v.signature ? t("mb.chipFamily", { family: v.signature }) : t("mb.chip"),
  );
}

/** Tarjeta de MalwareBazaar: configurar la clave, estado y programas con coincidencias. */
function malwareCard(programs: ProgramVerdict[]): HTMLElement {
  const on = store.malwareConfigured;
  const bad = programs.filter((p) => p.status === "malicious");
  const errors = programs.filter((p) => p.status === "error");
  const clean = programs.filter((p) => p.status === "clean");
  const blockedApps = blockedPrograms();
  return h(
    "section",
    { class: `card threat-card ${bad.length ? "threat-alert" : ""}`, "data-testid": "mb-card" },
    h(
      "div",
      { class: "threat-head" },
      h("h3", { class: `card-title ${on && programs.length && !bad.length ? "ok" : ""}` }, icon(bad.length ? "alert" : "shield"), t("mb.title")),
      h("span", { class: "spacer" }),
      on
        ? button(store.malwareScanning ? t("mb.scanning") : t("mb.scan"), {
            kind: "ghost",
            icon: "refresh",
            disabled: store.malwareScanning,
            testid: "mb-scan",
            onClick: () => void scanMalware(true),
          })
        : null,
      on
        ? button(t("mb.removeKey"), { kind: "ghost", icon: "lock", disabled: store.malwareScanning, testid: "mb-remove", onClick: () => void setMalwareKey(null) })
        : button(t("mb.setKey"), { kind: "primary", icon: "shield", testid: "mb-setup", onClick: keyDialog }),
    ),
    !on
      ? h("p", { class: "muted small" }, t("mb.intro"))
      : h(
          "div",
          { class: "threat-body" },
          h(
            "p",
            { class: `threat-verdict ${bad.length ? "bad" : "ok"}`, "data-testid": "mb-verdict" },
            store.malwareScanning && !programs.length
              ? t("mb.scanning")
              : bad.length
                ? t(bad.length === 1 ? "mb.found1" : "mb.found", { n: bad.length })
                : programs.length
                  ? t("mb.clean", { n: clean.length })
                  : t("mb.pending"),
          ),
          bad.length
            ? h(
                "ul",
                { class: "plain" },
                ...bad.map((v) => {
                  const isBlocked = blockedApps.has(v.path.toLowerCase());
                  return h(
                    "li",
                    { class: "rule-item" },
                    h("span", { class: "mb-item" }, h("strong", null, v.name), " ", verdictChip(v), h("div", { class: "mono small muted", title: v.path }, v.path)),
                    store.info?.capabilities.blockProgram
                      ? button(t(isBlocked ? "conn.unblockApp" : "conn.blockApp"), {
                          kind: isBlocked ? "ghost" : "danger",
                          icon: isBlocked ? "unlock" : "ban",
                          disabled: store.busy,
                          onClick: () => void toggleApp(v.path, v.name, isBlocked),
                        })
                      : null,
                  );
                }),
              )
            : null,
          h(
            "p",
            { class: "muted small" },
            t("mb.stats", { n: programs.length, clean: clean.length, err: errors.length }),
            store.malwareLastScan ? ` · ${t("mb.lastScan", { time: formatTime(store.malwareLastScan) })}` : "",
            errors.length ? h("span", { title: errors.map((e) => `${e.name}: ${e.error}`).join("\n") }, ` · ${t("mb.errorsHint")}`) : null,
          ),
          h("p", { class: "muted small" }, t("mb.privacy")),
        ),
  );
}

function row(c: Connection, blocked: Set<string>, verdicts: Map<string, ProgramVerdict>): HTMLElement {
  const verdict = c.process?.path ? verdicts.get(c.process.path.toLowerCase()) : undefined;
  const malicious = verdict?.status === "malicious";
  const path = c.process?.path ?? null;
  const isBlocked = !!path && blocked.has(path.toLowerCase());
  const canBlock = !!path && (store.info?.capabilities.blockProgram ?? false);
  const threat = c.threat?.length > 0;
  const canBlockIp = c.remotePublic && (store.info?.capabilities.blockRemote ?? false) && (threat || c.remoteBlocked);
  return h(
    "tr",
    { class: (threat && !c.remoteBlocked) || malicious ? "risk-row-critical" : c.inbound && c.remotePublic ? "risk-row-high" : "", "data-testid": threat ? "conn-threat" : null },
    h("td", null, h("span", { class: `dir ${c.inbound ? "dir-in" : "dir-out"}` }, icon(c.inbound ? "arrowIn" : "arrowOut"), t(c.inbound ? "conn.in" : "conn.out"))),
    h(
      "td",
      { title: path ?? "" },
      h("div", { class: "cell-main" }, c.process?.name ?? "—"),
      h("div", { class: "cell-sub mono" }, c.process ? `PID ${c.process.pid}` : ""),
      malicious ? h("div", { class: "cell-sub" }, verdictChip(verdict!)) : null,
    ),
    h(
      "td",
      { class: "mono" },
      h("div", { class: "cell-main" }, fmtAddr(c.remoteAddress, c.remotePort)),
      h("div", { class: "cell-sub" }, h("span", { class: `reach reach-${c.remotePublic ? "internet" : "network"}` }, icon(c.remotePublic ? "globe" : "lan"), t(c.remotePublic ? "conn.public" : "conn.private")), " ← ", `:${c.localPort}`),
      threat
        ? h(
            "div",
            { class: "cell-sub" },
            h("span", { class: `chip ${c.remoteBlocked ? "chip-muted" : "risk-critical"}`, title: c.threat.map(feedName).join(", ") }, t(c.remoteBlocked ? "threat.chipBlocked" : "threat.chip")),
          )
        : null,
    ),
    h("td", { class: "mono small" }, c.state),
    h(
      "td",
      { class: "cell-action" },
      canBlockIp
        ? button(t(c.remoteBlocked ? "threat.unblock" : "threat.block"), {
            kind: c.remoteBlocked ? "ghost" : "danger",
            icon: c.remoteBlocked ? "unlock" : "ban",
            disabled: store.busy,
            testid: "block-ip",
            onClick: () => void toggleRemote(c.remoteAddress, c.remoteBlocked),
          })
        : null,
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
  // Primero las conexiones con IP en listas de reputación.
  const programs = snap.programs ?? [];
  const verdicts = new Map(programs.map((p) => [p.path.toLowerCase(), p]));
  const danger = (c: Connection) =>
    Number(c.threat?.length > 0 && !c.remoteBlocked) + Number(!!c.process?.path && verdicts.get(c.process.path.toLowerCase())?.status === "malicious");
  const conns = [...snap.connections].sort((a, b) => danger(b) - danger(a));
  const threats = conns.filter((c) => c.threat?.length && !c.remoteBlocked);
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
  const blockedIps = snap.firewall.rules.filter((r) => r.kind === "remoteAddress" && r.remote);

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
    threatCard(threats),
    malwareCard(programs),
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
                h("tbody", null, ...conns.map((c) => row(c, blocked, verdicts))),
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
        blockedIps.length
          ? h(
              "section",
              { class: "card", "data-testid": "blocked-ips" },
              h("h3", { class: "card-title" }, icon("ban"), t("threat.blockedIps")),
              h(
                "ul",
                { class: "plain" },
                ...blockedIps.map((r) =>
                  h(
                    "li",
                    { class: "rule-item" },
                    h("span", { class: "mono small" }, r.remote ?? ""),
                    button(t("threat.unblock"), { kind: "ghost", icon: "unlock", disabled: store.busy, onClick: () => void toggleRemote(r.remote!, true) }),
                  ),
                ),
              ),
            )
          : null,
      ),
    ),
  );
}
