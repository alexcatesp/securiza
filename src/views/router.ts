import { t } from "../i18n";
import { removeMapping, scanRouter, store } from "../store";
import { button, h, icon } from "../ui";

export function routerView(): HTMLElement {
  const u = store.upnp;
  const scanBtn = button(store.upnpScanning ? t("router.scanning") : t("router.scan"), {
    kind: "primary",
    icon: "router",
    disabled: store.upnpScanning,
    testid: "router-scan",
    onClick: () => void scanRouter(),
  });

  let body: HTMLElement;
  if (store.upnpScanning) {
    body = h("div", { class: "loading" }, h("div", { class: "spinner" }), t("router.scanning"));
  } else if (!u) {
    body = h("p", { class: "empty" }, t("router.notScanned"));
  } else if (!u.gatewayFound) {
    body = h("p", { class: "empty ok", "data-testid": "router-none" }, icon("check"), t("router.noGateway"));
  } else {
    const kv = (k: string, v: string | null) => h("div", { class: "kv" }, h("span", { class: "muted small" }, k), h("span", { class: "mono" }, v ?? "—"));
    body = h(
      "div",
      null,
      h("div", { class: "kv-row" }, kv(t("router.gateway"), u.gateway), kv(t("router.externalIp"), u.externalIp), kv(t("router.localIp"), u.localIp)),
      h("h3", { class: "card-title" }, t("router.mappings")),
      u.mappings.length
        ? h(
            "table",
            { class: "table", "data-testid": "router-table" },
            h("thead", null, h("tr", null, h("th", null, t("router.col.external")), h("th", null, t("router.col.target")), h("th", null, t("router.col.desc")), h("th", null, ""))),
            h(
              "tbody",
              null,
              ...u.mappings.map((m) =>
                h(
                  "tr",
                  { class: m.toThisHost ? "risk-row-high" : "" },
                  h("td", { class: "mono" }, h("span", { class: "proto" }, m.protocol), " ", h("strong", null, String(m.externalPort))),
                  h(
                    "td",
                    { class: "mono" },
                    `${m.internalClient}:${m.internalPort}`,
                    " ",
                    h("span", { class: `chip ${m.toThisHost ? "risk-high" : "chip-muted"}` }, m.toThisHost ? t("router.thisPc") : t("router.otherDevice")),
                  ),
                  h("td", null, m.description || "—"),
                  h(
                    "td",
                    { class: "cell-action" },
                    m.toThisHost
                      ? button(t("router.remove"), { kind: "subtle", icon: "trash", testid: `upnp-remove-${m.externalPort}`, onClick: () => void removeMapping(m.protocol, m.externalPort) })
                      : null,
                  ),
                ),
              ),
            ),
          )
        : h("p", { class: "empty ok" }, icon("check"), t("router.noMappings")),
      u.error ? h("p", { class: "muted small" }, u.error) : null,
    );
  }

  return h(
    "div",
    { class: "view" },
    h("header", { class: "view-head" }, h("h1", null, t("router.title")), h("p", { class: "muted" }, t("router.subtitle"))),
    h("div", { class: "toolbar" }, scanBtn),
    h("section", { class: "card" }, body),
    h("p", { class: "tip" }, icon("help"), t("router.tip")),
  );
}
