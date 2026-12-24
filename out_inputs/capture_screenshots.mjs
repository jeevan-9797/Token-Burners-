import { mkdirSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";

const require = createRequire(import.meta.url);
const { chromium } = require(path.resolve("web/node_modules/@playwright/test"));

const summaryPath = path.resolve("out/app-aware-verify/summary.json");
const summary = JSON.parse(readFileSync(summaryPath, "utf-8"));
const shotsDir = path.resolve("out/app-aware-verify/screenshots");
mkdirSync(shotsDir, { recursive: true });

const browser = await chromium.launch({ headless: true });
const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
const page = await context.newPage();

try {
  for (const row of summary.targets) {
    const url = `http://localhost:3000/scans/${encodeURIComponent(row.scan_id)}`;
    console.log(`Capturing ${row.package} report from ${url}`);
    await page.goto(url, { waitUntil: "networkidle" });
    await page.locator(".verdict").waitFor({ state: "visible", timeout: 30_000 });
    await page.locator(".dependency").first().waitFor({ state: "visible", timeout: 30_000 });

    const callPathStep = page.getByRole("list", { name: "Call path" }).getByRole("button", { name: /Your code/ });
    if ((await callPathStep.count()) > 0) {
      await callPathStep.first().click();
    }

    const outPath = path.join(shotsDir, `${row.package}.png`);
    await page.screenshot({ path: outPath, fullPage: true });
    console.log(`Saved ${outPath}`);
  }
} finally {
  await browser.close();
}