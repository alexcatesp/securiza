import { expect, test } from "@playwright/test";

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("securiza.lang", "es"));
  await page.goto("/");
  await expect(page.getByTestId("score")).toBeVisible();
});

test("el panel muestra la puntuación, el modo y los hallazgos", async ({ page }) => {
  await expect(page.getByTestId("demo")).toBeVisible();
  await expect(page.getByTestId("status")).toHaveText("Expuesto");
  await expect(page.getByTestId("mode")).toHaveText("Abierto");
  await expect(page.getByTestId("findings")).toContainText("SMB (carpetas compartidas)");
  await expect(page.getByTestId("stat-blocked")).toContainText("1");
});

test("Securizar todo abre la ventana de seguridad y se puede confirmar", async ({ page }) => {
  await page.getByTestId("btn-shield").click();
  await expect(page.getByTestId("safety-modal")).toBeVisible();
  await expect(page.getByTestId("safety-countdown")).toBeVisible();
  await page.getByTestId("safety-keep").click();
  await expect(page.getByTestId("safety-modal")).toBeHidden();
  await expect(page.getByTestId("mode")).toHaveText("Escudo activo");
  await expect(page.getByTestId("stat-high")).toContainText("0");
  await expect(page.getByTestId("btn-restore")).toBeVisible();
});

test("deshacer en la ventana de seguridad restaura la configuración", async ({ page }) => {
  await page.getByTestId("btn-shield").click();
  await page.getByTestId("safety-revert").click();
  await expect(page.getByTestId("safety-modal")).toBeHidden();
  await expect(page.getByTestId("mode")).toHaveText("Abierto");
});

test("Aislamiento total pide confirmación y se puede restaurar", async ({ page }) => {
  await page.getByTestId("btn-isolate").click();
  await page.getByTestId("confirm-cancel").click();
  await expect(page.getByTestId("mode")).toHaveText("Abierto");

  await page.getByTestId("btn-isolate").click();
  await page.getByTestId("confirm-ok").click();
  await expect(page.getByTestId("mode")).toHaveText("Aislado");

  await page.getByTestId("btn-restore").click();
  await expect(page.getByTestId("mode")).toHaveText("Abierto");
});

test("bloquear y desbloquear un puerto desde la tabla", async ({ page }) => {
  await page.getByTestId("nav-ports").click();
  const row = page.getByTestId("port-TCP-445");
  await expect(row).toContainText("Crítico");
  await page.getByTestId("toggle-TCP-445").click();
  await expect(page.getByTestId("toggle-TCP-445")).toHaveText("Desbloquear");
  await page.getByTestId("toggle-TCP-445").click();
  await expect(page.getByTestId("toggle-TCP-445")).toHaveText("Bloquear");
});

test("filtros y búsqueda de puertos", async ({ page }) => {
  await page.getByTestId("nav-ports").click();
  await expect(page.getByTestId("port-TCP-3306")).toHaveCount(0); // solo local
  await page.getByTestId("filter-all").click();
  await expect(page.getByTestId("port-TCP-3306")).toBeVisible();
  await page.getByTestId("ports-search").fill("ssh");
  await expect(page.locator("[data-testid=ports-table] tbody tr")).toHaveCount(1);
});

test("bloquear todos los puertos de alto riesgo", async ({ page }) => {
  await page.getByTestId("nav-ports").click();
  await page.getByTestId("block-risky").click();
  await expect(page.getByTestId("block-risky")).toHaveCount(0);
  await page.getByTestId("nav-dashboard").click();
  await expect(page.getByTestId("stat-high")).toContainText("0");
});

test("router: detecta y elimina un reenvío UPnP hacia este PC", async ({ page }) => {
  await page.getByTestId("nav-router").click();
  await page.getByTestId("router-scan").click();
  await expect(page.locator("[data-testid=router-table] tbody tr")).toHaveCount(2);
  await page.getByTestId("upnp-remove-8080").click();
  await expect(page.locator("[data-testid=router-table] tbody tr")).toHaveCount(1);
});

test("conexiones: resumen y corte de una app", async ({ page }) => {
  await page.getByTestId("nav-connections").click();
  await expect(page.getByTestId("conn-summary")).toContainText("6 conexiones");
  const row = page.locator("[data-testid=conn-table] tbody tr", { hasText: "updater32.exe" });
  await row.getByRole("button", { name: "Cortar app" }).click();
  await page.getByTestId("confirm-ok").click();
  await expect(row.getByRole("button", { name: "Permitir app" })).toBeVisible();
});

test("reputación: desactivada por defecto, detecta y bloquea una IP maliciosa", async ({ page }) => {
  await page.getByTestId("nav-connections").click();
  await expect(page.getByTestId("threat-card")).toContainText("No sustituye a un antivirus");
  await expect(page.getByTestId("conn-threat")).toHaveCount(0);

  await page.getByTestId("threat-toggle").click();
  await expect(page.getByTestId("threat-verdict")).toContainText("Una IP remota aparece");
  await expect(page.getByTestId("threat-card")).toContainText("FireHOL level 1");
  await expect(page.getByTestId("threat-badge")).toHaveText("1");
  const row = page.getByTestId("conn-threat");
  await expect(row).toContainText("updater32.exe");
  await expect(row).toContainText("En lista negra");

  // El hallazgo aparece en el panel con prioridad crítica.
  await page.getByTestId("nav-dashboard").click();
  await expect(page.getByTestId("findings")).toContainText("updater32.exe está conectado a 198.51.100.77");

  await page.getByTestId("nav-connections").click();
  await page.getByTestId("block-ip").click();
  await page.getByTestId("confirm-ok").click();
  await expect(page.getByTestId("threat-verdict")).toContainText("Ninguna conexión");
  await expect(page.getByTestId("blocked-ips")).toContainText("198.51.100.77");
  await expect(page.getByTestId("threat-badge")).toHaveCount(0);

  // Se recuerda entre sesiones.
  await page.reload();
  await page.getByTestId("nav-connections").click();
  await expect(page.getByTestId("threat-toggle")).toHaveText("Desactivar");
  await page.getByTestId("threat-toggle").click();
  await expect(page.getByTestId("threat-card")).toContainText("No sustituye a un antivirus");
});

test("MalwareBazaar: clave, detección de un programa y corte de red", async ({ page }) => {
  await page.getByTestId("nav-connections").click();
  await expect(page.getByTestId("mb-card")).toContainText("Necesita una clave gratuita");

  // Una clave rechazada no se guarda y el diálogo sigue abierto.
  await page.getByTestId("mb-setup").click();
  await page.getByTestId("mb-key-input").fill("badkey0123456789abcdef");
  await page.getByTestId("mb-key-save").click();
  await expect(page.locator(".toast-error")).toContainText("abuse.ch no reconoce la clave");
  await expect(page.getByTestId("mb-key-modal")).toBeVisible();

  await page.getByTestId("mb-key-input").fill("demo0123456789abcdef0123456789");
  await page.getByTestId("mb-key-input").press("Enter");
  await expect(page.getByTestId("mb-key-modal")).toBeHidden();
  await expect(page.getByTestId("mb-verdict")).toContainText("Un programa con actividad de red coincide con malware conocido");
  await expect(page.getByTestId("mb-card")).toContainText("Malware: AgentTesla");
  await expect(page.getByTestId("threat-badge")).toHaveText("1");
  await expect(page.locator("[data-testid=conn-table] tbody tr").first()).toContainText("updater32.exe");
  await expect(page.locator("[data-testid=conn-table] tbody tr").first().getByTestId("malware-chip")).toBeVisible();

  await page.getByTestId("nav-dashboard").click();
  await expect(page.getByTestId("findings")).toContainText("updater32.exe coincide con malware conocido en MalwareBazaar (AgentTesla)");

  // Cortar la red del programa desde la tarjeta.
  await page.getByTestId("nav-connections").click();
  await page.getByTestId("mb-card").getByRole("button", { name: "Cortar app" }).click();
  await page.getByTestId("confirm-ok").click();
  await expect(page.getByTestId("mb-card").getByRole("button", { name: "Permitir app" })).toBeVisible();

  // La clave se recuerda; al quitarla vuelve la explicación.
  await page.reload();
  await page.getByTestId("nav-connections").click();
  await expect(page.getByTestId("mb-card")).toContainText("Malware: AgentTesla");
  await page.getByTestId("mb-remove").click();
  await expect(page.getByTestId("mb-card")).toContainText("Necesita una clave gratuita");
  await expect(page.getByTestId("malware-chip")).toHaveCount(0);
});

test("cambio de idioma a inglés", async ({ page }) => {
  await page.getByTestId("lang-toggle").click();
  await expect(page.getByTestId("nav-dashboard")).toHaveText("Dashboard");
  await expect(page.getByTestId("status")).toHaveText("Exposed");
});
