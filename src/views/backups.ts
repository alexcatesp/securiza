import { t, tl } from "../i18n";
import { run, store } from "../store";
import { button, confirmDialog, formatTime, h, icon } from "../ui";

export function backupsView(): HTMLElement {
  const rules = store.snap?.firewall.rules ?? [];
  const canRestore = store.info?.capabilities.restore ?? false;
  return h(
    "div",
    { class: "view" },
    h("header", { class: "view-head" }, h("h1", null, t("backups.title")), h("p", { class: "muted" }, t("backups.subtitle"))),
    h(
      "section",
      { class: "card" },
      store.backups.length
        ? h(
            "ul",
            { class: "timeline", "data-testid": "backups" },
            ...store.backups.map((b) =>
              h(
                "li",
                { class: b.restored ? "restored" : "" },
                h("span", { class: "dot" }),
                h("div", { class: "tl-main" }, h("strong", null, formatTime(b.createdAt, true)), h("span", { class: "chip chip-muted" }, t(`backups.level.${b.level ?? "shield"}`)), b.restored ? h("span", { class: "chip risk-low" }, t("backups.restored")) : null),
                h("span", { class: "mono small muted" }, b.id),
                button(t("restore.button"), {
                  kind: "ghost",
                  icon: "undo",
                  disabled: store.busy || !canRestore,
                  onClick: () => void run([{ type: "restore", backupId: b.id }], t("toast.restored")),
                }),
              ),
            ),
          )
        : h("p", { class: "empty" }, t("backups.none")),
    ),
    h(
      "section",
      { class: "card" },
      h("h3", { class: "card-title" }, icon("lock"), t("backups.rules")),
      rules.length
        ? h(
            "ul",
            { class: "plain rules", "data-testid": "rules" },
            ...rules.map((r) =>
              h(
                "li",
                { class: "rule-item" },
                h("span", null, r.kind === "portInbound" ? t("backups.rule.port", { proto: r.protocol, port: r.port }) : t("backups.rule.program", { program: r.program })),
                h("span", { class: "mono small muted" }, r.id),
              ),
            ),
          )
        : h("p", { class: "empty" }, t("backups.noRules")),
      rules.length
        ? button(t("backups.removeAll"), {
            kind: "ghost",
            icon: "trash",
            disabled: store.busy,
            onClick: async () => {
              if (await confirmDialog(t("backups.removeAllConfirm", { n: rules.length }), "", t("common.confirm"), true)) {
                await run([{ type: "removeAllRules" }]);
              }
            },
          })
        : null,
    ),
  );
}

export function helpView(): HTMLElement {
  const list = (key: string, cls: string, ic: string) => h("ul", { class: `ticks ${cls}` }, ...tl(key).map((x) => h("li", null, icon(ic), x)));
  return h(
    "div",
    { class: "view" },
    h("header", { class: "view-head" }, h("h1", null, t("help.title"))),
    h(
      "div",
      { class: "two-col" },
      h("section", { class: "card" }, h("h3", { class: "card-title ok" }, icon("shield"), t("help.protects")), list("help.protects.list", "ok", "check")),
      h("section", { class: "card" }, h("h3", { class: "card-title warn" }, icon("alert"), t("help.notProtects")), list("help.notProtects.list", "warn", "alert")),
    ),
    h("section", { class: "card" }, h("h3", { class: "card-title" }, icon("help"), t("help.advice")), list("help.advice.list", "", "check")),
    h("section", { class: "card" }, h("h3", { class: "card-title" }, icon("lock"), t("help.how")), h("p", null, t("help.how.body")), h("p", { class: "muted small" }, t("help.experimental"))),
  );
}
