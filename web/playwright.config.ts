import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "./e2e",
  testIgnore: "**/auth.spec.ts",
  timeout: 240_000,
  use: { browserName: "chromium", baseURL: "http://localhost:3000", trace: "retain-on-failure" },
  webServer: {
    command: "npm run preview -- --host localhost --port 3000 --strictPort",
    url: "http://localhost:3000",
    reuseExistingServer: false,
  },
});
