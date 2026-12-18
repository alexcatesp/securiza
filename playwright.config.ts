import { defineConfig } from "@playwright/test";

// Las pruebas E2E usan la interfaz en modo demostración (backend simulado en src/mock.ts),
// así se ejecutan en cualquier sistema sin tocar el firewall real.
export default defineConfig({
  testDir: "tests/e2e",
  timeout: 30_000,
  retries: process.env.CI ? 1 : 0,
  use: {
    baseURL: "http://localhost:1420",
    viewport: { width: 1360, height: 900 },
    locale: "es-ES",
    // En local se usa el Chrome instalado; en CI, el Chromium de Playwright.
    channel: process.env.CI ? undefined : "chrome",
  },
  webServer: {
    command: "npx vite --port 1420 --strictPort",
    url: "http://localhost:1420",
    reuseExistingServer: !process.env.CI,
  },
});
