import { expect, test } from "@playwright/test";
import { strToU8, zipSync } from "fflate";

// Opt in with CHAINPROOF_APPLICATION_E2E=true. Needs a running backend on http://localhost:8000 with
// application scans and registry mode. release.spec.ts starts its own backend on the same port.
test.skip(process.env.CHAINPROOF_APPLICATION_E2E !== "true", "needs an application-aware backend");

const project = {
  name: "sample-app.zip",
  mimeType: "application/zip",
  buffer: Buffer.from(zipSync({
    "sample-app/package.json": strToU8('{"name":"sample-app","dependencies":{"cross-spawn":"2.0.0"}}'),
    "sample-app/src/run.js": strToU8(
      'const spawn = require("cross-spawn");\n\nfunction build() {\n  return spawn("npm", ["run", "build"]);\n}\n\nmodule.exports = build;\n',
    ),
  })),
};

for (const [name, viewport] of [
  ["desktop", { width: 1280, height: 900 }],
  ["phone", { width: 390, height: 844 }],
] as const) {
  test(`a ZIP scan shows how the update reaches the code (${name})`, async ({ page }, info) => {
    await page.setViewportSize(viewport);
    const fits = async () =>
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
    await page.goto("/");
    await page.getByRole("link", { name: /Application scan/ }).click();
    await page.getByLabel("Project ZIP").setInputFiles(project);
    await expect(page.getByRole("radio", { name: /cross-spawn 2\.0\.0/ })).toBeChecked();
    await page.getByLabel("New version of cross-spawn").fill("3.0.0");
    await fits();
    await page.screenshot({ path: info.outputPath("form.png"), fullPage: true });

    const answer = page.waitForResponse((response) => response.url().includes("/v1/application-scans/zip"));
    await page.getByRole("button", { name: "Scan application" }).click();
    const response = await answer;
    expect(response.status()).toBe(201);
    const report = await response.json();
    const [path] = report.dependencies[0].application_reachability.paths;

    await expect(page.getByText("Your code reaches the new behavior")).toBeVisible();
    await expect(page.locator(".verdict")).toHaveText(report.decision);
    const flow = page.getByRole("list", { name: "Call path" });
    await flow.getByRole("button", { name: /Your code/ }).click();
    await expect(page.getByText(`Open ${path.consumer.path} at line ${path.consumer.line}.`, { exact: false })).toBeVisible();
    await fits();
    await page.screenshot({ path: info.outputPath("report.png"), fullPage: true });

    await page.getByRole("link", { name: "History" }).click();
    await expect(page.getByText("Application scan").first()).toBeVisible();
  });
}

test("the server's own check still applies", async ({ page }) => {
  await page.goto("/application");
  await page.getByLabel("Project ZIP").setInputFiles(project);
  await page.getByLabel("New version of cross-spawn").fill("999.0.0");
  await page.getByRole("button", { name: "Scan application" }).click();
  await expect(page.getByRole("alert")).toContainText("No verdict was produced.");
});
