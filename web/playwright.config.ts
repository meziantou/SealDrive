import { defineConfig, devices } from "@playwright/test";

// End-to-end tests: the real server with web/dist, a real browser, and the sealdrive CLI, which changes the vaults on the disk
// as an app on a computer would. See tests/global-setup.ts.
export default defineConfig({
  testDir: "./tests",
  timeout: 120_000,
  expect: { timeout: 20_000 },
  // Every test has its own vault.
  fullyParallel: true,
  workers: 4,
  outputDir: "test-results/output",
  reporter: [["list"]],
  globalSetup: "./tests/global-setup.ts",
  globalTeardown: "./tests/global-teardown.ts",
  use: {
    trace: "retain-on-failure",
    acceptDownloads: true,
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
});
