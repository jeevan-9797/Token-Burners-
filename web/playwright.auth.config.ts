import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "./e2e",
  testMatch: "**/auth.spec.ts",
  outputDir: "test-results/auth",
  use: { browserName: "chromium", baseURL: "http://localhost:3001" },
  webServer: {
    command: "npm run dev -- --mode vercel --port 3001",
    url: "http://localhost:3001",
    reuseExistingServer: false,
    env: {
      VITE_API_BASE_URL: "same-origin",
      VITE_SUPABASE_URL: "https://abcdefghijklmnopqrst.supabase.co",
      VITE_SUPABASE_PUBLISHABLE_KEY: "sb_publishable_fixture_not_real",
    },
  },
});
