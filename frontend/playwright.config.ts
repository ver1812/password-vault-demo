import { defineConfig, devices } from "@playwright/test";

export default defineConfig({
  testDir: "./e2e",
  timeout: 90_000,
  expect: { timeout: 15_000 },
  workers: 1,
  use: {
    ...devices["Desktop Chrome"],
    baseURL: process.env.VAULT_TEST_ORIGIN ?? "http://127.0.0.1:8000",
    launchOptions: { executablePath: process.env.VAULT_CHROMIUM_PATH },
    trace: "off",
    screenshot: "off",
    video: "off",
  },
});
