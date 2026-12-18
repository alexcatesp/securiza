import { findingText, postureText, t, tl } from "../i18n";
import { harden, latestBackup, run, store } from "../store";
import type { Finding, Snapshot } from "../types";
import { button, confirmDialog, formatTime, h, icon, riskChip } from "../ui";

function scoreRing(score: number, grade: string): HTMLElement {
  const r = 52;
  const c = 2 * Math.PI * r;
  const level = score >= 80 ? "good" : score >= 55 ? "fair" : "bad";
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 128 128");
  svg.setAttribute("class", "ring");
  const track = document.createElementNS(svg.namespaceURI, "circle");
  const arc = document.createElementNS(svg.namespaceURI, "circle");
  for (const el of [track, arc]) {
    el.setAttribute("cx", "64");
    el.setAttribute("cy", "64");
    el.setAttribute("r", String(r));
  }
  track.setAttribute("class", "ring-track");
  arc.setAttribute("class", "ring-arc");
  arc.setAttribute("stroke-dasharray", `${(score / 100) * c} ${c}`);
  svg.append(track, arc);
  return h(
    "div",
    { class: `score score-${level}`, "data-testid": "score" },
    svg,
    h("div", { class: "score-center" }, h("span", { class: "score-num" }, String(score)), h("span", { class: "score-grade" }, grade)),
  );
}

function stat(label: string, value: number, tone = "", testid?: string): HTMLElement {
  return h("div", { class: `stat ${tone}`, "data-testid": testid }, h("span", { class: "stat-value" }, String(value)), h("span", { class: "stat-label" }, label));
}

function findingRow(f: Finding): HTMLElement {
  const quick =
    f.code === "exposedPort" && store.info?.capabilities.blockPort
      ? button(t("common.block"), {
          kind: "subtle",
          icon: "lock",
          disabled: store.busy,
          onClick: () => void run([{ type: "blockPort", protocol: f.params.protocol as "TCP" | "UDP", port: Number(f.params.port) }]),
        })
      : null;
  return h(
    "li",
    { class: `finding finding-${f.risk}` },
    riskChip(f.risk),
    h("span", { class: "finding-text" }, findingText(f.code, f.params)),
    f.penalty ? h("span", { class: "finding-pen", title: "−pts" }, `−${f.penalty}`) : null,
    quick,
  );
}

function actionCards(snap: Snapshot): HTMLElement {
  const caps = store.info?.capabilities;
  const mode = snap.firewall.mode;
  const backup = latestBackup();
  const cards: HTMLElement[] = [];

  const shieldOn = mode === "shield" || mode === "isolate";
  cards.push(
    h(
      "section",
      { class: `card action-card shield-card ${shieldOn ? "is-on" : ""}` },
      h("div", { class: "action-head" }, icon("shield", "icon icon-lg"), h("h3", null, t("shield.title"))),
      h("p", { class: "muted" }, t("shield.desc")),
      h("ul", { class: "ticks" }, ...tl("shield.points").map((p) => h("li", null, icon("check"), p))),
      shieldOn
        ? h("div", { class: "on-badge" }, icon("check"), t("shield.active"))
        : button(t("shield.button"), {
            kind: "primary",
            icon: "shield",
            disabled: store.busy || !caps?.harden,
            onClick: () => void harden("shield"),
            testid: "btn-shield",
          }),
    ),
  );

  cards.push(
    h(
      "section",
      { class: `card action-card isolate-card ${mode === "isolate" ? "is-on" : ""}` },
      h("div", { class: "action-head" }, icon("power", "icon icon-lg"), h("h3", null, t("isolate.title"))),
      h("p", { class: "muted" }, t("isolate.desc")),
      mode === "isolate"
        ? h("div", { class: "on-badge danger" }, icon("power"), t("mode.isolate"))
        : button(t("isolate.button"), {
            kind: "danger",
            icon: "power",
            disabled: store.busy || !caps?.isolate,
            testid: "btn-isolate",
            onClick: async () => {
              if (await confirmDialog(t("isolate.confirm.title"), t("isolate.confirm.body"), t("isolate.button"), true)) {
                await harden("isolate");
              }
            },
          }),
      backup && caps?.restore
        ? h(
            "div",
            { class: "restore-box" },
            h("p", { class: "muted small" }, t("restore.desc", { date: formatTime(backup.createdAt, true) })),
            button(t("restore.button"), {
              kind: "ghost",
              icon: "undo",
              disabled: store.busy,
              testid: "btn-restore",
              onClick: () => void run([{ type: "restore", backupId: backup.id }], t("toast.restored")),
            }),
          )
        : null,
    ),
  );
  return h("div", { class: "action-grid" }, ...cards);
}

function firewallCard(snap: Snapshot): HTMLElement {
  const fw = snap.firewall;
  const yes = (b: boolean, on: string, off: string) => h("span", { class: b ? "ok" : "bad" }, b ? on : off);
  const rows = fw.profiles.map((p) =>
    h(
      "tr",
      { class: p.active ? "active-row" : "" },
      h("td", null, p.name, p.active ? h("span", { class: "chip chip-muted" }, t("dash.profile.active")) : null),
      h("td", null, yes(p.enabled, t("dash.profile.on"), t("dash.profile.off"))),
      h("td", null, yes(p.defaultInbound === "block", t("dash.block"), t("dash.allow"))),
      h("td", null, h("span", { class: p.defaultOutbound === "block" ? "warn" : "" }, p.defaultOutbound === "block" ? t("dash.block") : t("dash.allow"))),
      h("td", null, yes(!p.allowInboundRules, t("dash.exceptionsOff"), t("dash.exceptionsOn"))),
    ),
  );
  return h(
    "section",
    { class: "card" },
    h("h3", { class: "card-title" }, icon("lock"), t("dash.firewall"), h("span", { class: `mode-pill mode-${fw.mode}`, "data-testid": "mode" }, t(`mode.${fw.mode}`))),
    h("p", { class: "muted small" }, t(`mode.${fw.mode}.desc`)),
    !fw.available ? h("p", { class: "bad" }, t("dash.unavailable", { note: fw.note ?? "" })) : null,
    fw.profiles.length
      ? h(
          "table",
          { class: "table compact" },
          h("thead", null, h("tr", null, h("th", null, t("dash.profile")), h("th", null, ""), h("th", null, t("dash.inbound")), h("th", null, t("dash.outbound")), h("th", null, t("dash.exceptions")))),
          h("tbody", null, ...rows),
        )
      : null,
    fw.posture.length
      ? h(
          "div",
          { class: "posture" },
          h("h4", null, t("dash.posture")),
          h(
            "ul",
            null,
            ...fw.posture.map((c) => h("li", { class: c.ok === false ? "bad" : c.ok ? "ok" : "muted" }, icon(c.ok === false ? "alert" : "check"), postureText(c.id, c.ok))),
          ),
        )
      : null,
  );
}

export function dashboardView(): HTMLElement {
  const snap = store.snap;
  if (!snap) return h("div", { class: "loading" }, h("div", { class: "spinner" }), t("header.scanning"));
  const a = snap.assessment;
  const status = a.score >= 80 ? "good" : a.score >= 55 ? "fair" : "bad";
  const internet = snap.connections.filter((c) => c.remotePublic).length;
  const findings = a.findings.filter((f) => f.code !== "exposedPortMitigated").slice(0, 10);

  return h(
    "div",
    { class: "view dashboard" },
    h(
      "section",
      { class: "card hero" },
      scoreRing(a.score, a.grade),
      h(
        "div",
        { class: "hero-text" },
        h("span", { class: "eyebrow" }, t("dash.score")),
        h("h1", { class: `status-${status}`, "data-testid": "status" }, t(`dash.status.${status}`)),
        h(
          "div",
          { class: "stats" },
          stat(t("dash.listening"), a.listening, "", "stat-listening"),
          stat(t("dash.exposed"), a.exposed, a.exposed ? "tone-warn" : "", "stat-exposed"),
          stat(t("dash.highRisk"), a.highRisk, a.highRisk ? "tone-bad" : "tone-ok", "stat-high"),
          stat(t("dash.blocked"), a.blocked, a.blocked ? "tone-ok" : "", "stat-blocked"),
          stat(t("dash.internetConns"), internet),
        ),
      ),
    ),
    actionCards(snap),
    h(
      "div",
      { class: "two-col" },
      h(
        "section",
        { class: "card" },
        h("h3", { class: "card-title" }, icon("alert"), t("dash.findings")),
        findings.length
          ? h("ul", { class: "findings", "data-testid": "findings" }, ...findings.map(findingRow))
          : h("p", { class: "empty ok" }, icon("check"), t("dash.noFindings")),
      ),
      firewallCard(snap),
    ),
  );
}
