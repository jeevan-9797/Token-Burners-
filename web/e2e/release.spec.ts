import { spawn, type ChildProcess } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test, type Page } from "@playwright/test";
import type { ScanReport } from "../src/api/types";

const root = fileURLToPath(new URL("../..", import.meta.url));
const api = "http://localhost:8000";
const worker = process.env.CHAINPROOF_REGISTRY_WORKER_IMAGE ?? "chainproof-analyzer:local";
const live = process.env.CHAINPROOF_BROWSER_LIVE === "true";
let backend: ChildProcess | undefined;
let scratch: string;

async function startBackend() {
  const python = process.platform === "win32" ? ".venv/Scripts/python.exe" : ".venv/bin/python";
  backend = spawn(join(root, python), [
    "-m", "uvicorn", "chainproof.main:app", "--host", "127.0.0.1", "--port", "8000",
  ], {
    cwd: root,
    env: {
      ...process.env,
      CHAINPROOF_SCAN_MODE: "real",
      CHAINPROOF_ANALYZER: "static",
      CHAINPROOF_REPORT_STORE: "sqlite",
      CHAINPROOF_DEMO_CASES_ENABLED: "true",
      CHAINPROOF_CASE_DIR: join(scratch, "cases"),
      CHAINPROOF_REPORT_DB_PATH: join(scratch, "reports.sqlite3"),
      CHAINPROOF_REGISTRY_ENABLED: "true",
      CHAINPROOF_REGISTRY_WORKER_IMAGE: worker,
      CHAINPROOF_ADVISORY_LOOKUP_ENABLED: String(live),
      CHAINPROOF_CORS_ORIGINS: '["http://localhost:3000"]',
    },
    stdio: "inherit",
    windowsHide: true,
  });
  const started = backend;
  await expect.poll(async () => {
    if (started.exitCode !== null) throw new Error("The backend exited before startup");
    return (await fetch(`${api}/health`).catch(() => undefined))?.status;
  }, { timeout: 25_000 }).toBe(200);
}

async function stopBackend() {
  if (!backend || backend.exitCode !== null || backend.signalCode !== null) return;
  const proc = backend;
  await new Promise<void>((resolve) => {
    proc.once("exit", () => resolve());
    proc.kill();
  });
}

async function submit(page: Page, path: string, button: string): Promise<ScanReport> {
  const pending = page.waitForResponse((response) =>
    response.url() === `${api}${path}` && response.request().method() === "POST"
  , { timeout: 60_000 });
  await page.getByRole("button", { name: button, exact: true }).click();
  const response = await pending;
  expect(response.status(), await response.text()).toBe(201);
  const report: ScanReport = await response.json();
  await expect(page.locator(".band .verdict")).toHaveText(report.decision);
  await expect(page.locator(".band-score")).toContainText(`${report.dependencies[0].score}/100`);
  return report;
}

test.beforeAll(async () => {
  scratch = await mkdtemp(join(tmpdir(), "chainproof-browser-"));
  await startBackend();
});

test.afterAll(async () => {
  await stopBackend();
  if (scratch) await rm(scratch, { recursive: true, force: true });
});

test("prepared demos, evidence, benchmark, exports and durable history", async ({ page }) => {
  const all = [];
  for (const [id, score, decision] of [
    ["clean", 0, "ALLOW"], ["review", 51, "WARN"], ["hook", 70, "BLOCK"],
  ] as const) {
    await page.goto("/");
    await page.locator(`input[value="${id}"]`).check();
    const report = await submit(page, "/v1/scans", "Run scan");
    expect([report.case_id, report.dependencies[0].score, report.decision, report.synthetic])
      .toEqual([id, score, decision, false]);
    all.push(report);
  }
  await expect(page.getByRole("region", { name: "Evidence" }).getByText("package.json:5"))
    .toBeVisible();
  await expect(page.getByText("A03:2025", { exact: true })).toBeVisible();
  await expect(page.getByText(all[2].dependencies[0].explanation!.action, { exact: true }))
    .toBeVisible();
  const fixed = await submit(page, "/v1/scans", "Scan the corrected version");
  const dep = fixed.dependencies[0];
  expect([fixed.case_id, fixed.decision, dep.score, dep.dependency.old, dep.dependency.new])
    .toEqual(["hook_fixed", "ALLOW", 0, "1.0.1", "1.0.2"]);
  all.push(fixed);
  for (const [label, filename] of [
    ["JSON", "report.json"], ["SARIF", "report.sarif"], ["PR comment", "comment.md"],
  ]) {
    const pending = page.waitForEvent("download");
    await page.getByRole("link", { name: label, exact: true }).click();
    const download = await pending;
    expect(download.suggestedFilename()).toBe(filename);
    expect(await readFile((await download.path())!, "utf8")).toContain("ALLOW");
  }
  await stopBackend();
  await startBackend();
  await page.getByRole("link", { name: "History" }).click();
  for (const report of all) {
    await expect(page.locator(`a[href="/scans/${report.scan_id}"]`).first()).toBeVisible();
    const saved = await page.request.get(`${api}/v1/scans/${report.scan_id}`);
    expect(await saved.json()).toEqual(report);
  }
  await page.getByRole("link", { name: "Benchmark" }).click();
  await expect(page.getByText("96.77%", { exact: true })).toBeVisible();
});

test("registry form reaches the Docker worker and displays verified artifacts and OSV", async ({ page }) => {
  test.skip(!live, "Requires Docker and access to the public registries and OSV");
  for (const [ecosystem, pkg, old, next] of [
    ["npm", "is-number", "6.0.0", "7.0.0"],
    ["pypi", "six", "1.16.0", "1.17.0"],
    ["npm", "lodash", "4.17.19", "4.17.20"],
  ]) {
    await page.goto("/");
    await page.getByLabel("Ecosystem").selectOption(ecosystem);
    await page.getByLabel("Package name").fill(pkg);
    await page.getByLabel("Old version").fill(old);
    await page.getByLabel("New version").fill(next);
    const report = await submit(page, "/v1/registry-scans", "Compare versions");
    expect(report.source_mode).toBe("registry");
    expect(report.synthetic).toBe(false);
    const [dependency] = report.dependencies;
    expect(dependency.dependency).toMatchObject({ package: pkg, old, new: next });
    expect(dependency.artifacts?.map(({ version, integrity }) => [version, integrity]))
      .toEqual([[old, "verified"], [next, "verified"]]);
    await expect(page.getByText("Checksum verified", { exact: true })).toHaveCount(2);
    if (pkg === "lodash") {
      expect(dependency.advisory_lookup?.status).toBe("complete");
      const known = page.getByRole("region", { name: "Known vulnerabilities" });
      await expect(known.getByText(/CVSS [34]\.[01]: \d/).first()).toBeVisible();
      const advisory = dependency.advisory_lookup!.advisories.find((item) => item.cvss.length);
      expect(advisory?.version).toBe(next);
      await expect(known.getByText(advisory!.advisory_id, { exact: true })).toBeVisible();
    }
    console.log(`${ecosystem} ${pkg} ${old} -> ${next}: ${dependency.score} ${report.decision}, ${dependency.advisory_lookup?.advisories.length ?? 0} OSV advisories`);
  }
});
