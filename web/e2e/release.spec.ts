import { spawn, type ChildProcess } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test, type Page } from "@playwright/test";
import type { ScanReport } from "../src/api/types";

const root = fileURLToPath(new URL("../..", import.meta.url));
const api = "http://localhost:8000";
const worker = process.env.CHAINPROOF_REGISTRY_WORKER_IMAGE ?? "chainproof-analyzer:local";
const live = process.env.CHAINPROOF_BROWSER_LIVE === "true";
const capture = process.env.CHAINPROOF_AUDIT_EVIDENCE === "true";
const comparisons = [
  ["npm", "is-number", "6.0.0", "7.0.0"],
  ["npm", "lodash", "4.17.19", "4.17.20"],
  ["npm", "axios", "1.6.0", "1.7.0"],
  ["npm", "express", "4.18.2", "4.21.2"],
  ["pypi", "six", "1.16.0", "1.17.0"],
  ["pypi", "requests", "2.31.0", "2.32.3"],
  ["pypi", "urllib3", "1.26.18", "2.2.3"],
  ["npm", "@types/is-number", "", "7.0.5"],
  ["npm", "is-number", "7.0.0", "6.0.0"],
] as const;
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

test("shows a pending scan and can leave the wait screen", async ({ page }) => {
  let resume: (() => void) | undefined;
  const paused = new Promise<void>((resolve) => { resume = resolve; });
  let notifyIntercepted: (() => void) | undefined;
  const intercepted = new Promise<void>((resolve) => { notifyIntercepted = resolve; });
  await page.route(`${api}/v1/scans`, async (route) => {
    if (route.request().method() !== "POST") {
      await route.continue();
      return;
    }
    notifyIntercepted?.();
    await paused;
    // The user cancels before this deliberately held request reaches the API.
    await route.abort();
  });
  await page.goto("/");
  await page.getByRole("button", { name: "Run scan", exact: true }).click();
  try {
    await intercepted;
    await expect(page.getByRole("status")).toContainText("Comparing versions");
    await expect(page.getByText(/scan to finish in History/)).toBeVisible();
    await page.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(page.getByRole("heading", { name: "Should this update merge?" })).toBeVisible();
  } finally {
    resume?.();
    await page.unrouteAll({ behavior: "wait" });
  }
});

test("prepared demos, evidence, benchmark, exports and durable history", async ({ page }, info) => {
  const all = [];
  await page.goto("/history");
  await expect(page.getByText("No scans yet")).toBeVisible();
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
  const evidence = page.getByRole("button", { name: "Why it matters: package.json:5" });
  await evidence.click();
  await expect(evidence).toHaveAttribute("aria-expanded", "true");
  const mapping = page.getByRole("button", { name: "Details: A03:2025" });
  await mapping.click();
  await expect(mapping).toHaveAttribute("aria-expanded", "true");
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
  const errors: string[] = [];
  page.on("pageerror", (error) => errors.push(error.message));
  page.on("requestfailed", (request) => {
    if (request.failure()?.errorText !== "net::ERR_ABORTED") errors.push(request.url());
  });
  for (const width of [390, 768, 1024, 1440, 1920]) {
    await page.setViewportSize({ width, height: 900 });
    for (const [label, path, heading] of [
      ["scan", "/", "Should this update merge?"],
      ["history", "/history", "History"],
      ["report", `/scans/${all[2].scan_id}`, null],
      ["benchmark", "/benchmark", "Benchmark"],
    ] as const) {
      await page.goto(path);
      if (heading) await expect(page.getByRole("heading", { name: heading, exact: true })).toBeVisible();
      if (label === "report") await expect(page.locator(".band .verdict")).toHaveText("BLOCK");
      if (label === "history") await expect(page.getByRole("table")).toBeVisible();
      if (capture && (label === "report" || label === "benchmark")) {
        await page.screenshot({ path: info.outputPath(`${label}-${width}.png`), fullPage: true });
      }
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth > innerWidth);
      expect.soft(overflow, `${label} horizontal overflow at ${width}px`).toBe(false);
    }
  }
  expect(errors).toEqual([]);
  await page.goto("/scans/no-such-audit-report");
  await expect(page.getByRole("heading", { name: "Report not found" })).toBeVisible();
  await page.getByRole("link", { name: "Go to History" }).click();
  await expect(page.getByRole("heading", { name: "History" })).toBeVisible();
  await page.goto("/");
  await page.getByLabel("New version").fill("*");
  await page.getByRole("button", { name: "Compare versions" }).click();
  await expect(page.getByText("Enter an exact version")).toBeVisible();
});

test("registry form reaches the Docker worker and displays verified artifacts and OSV", async ({ page }, info) => {
  test.skip(!live, "Requires Docker and access to the public registries and OSV");
  const observations = [];
  for (const [ecosystem, pkg, old, next] of comparisons) {
    const input = { ecosystem, package: pkg, old: old || null, new: next };
    await page.goto("/");
    await page.getByLabel("Ecosystem").selectOption(ecosystem);
    await page.getByLabel("Package name").fill(pkg);
    await page.getByLabel("Old version").fill(old);
    await page.getByLabel("New version").fill(next);
    const beforeSubmit = performance.now();
    const report = await submit(page, "/v1/registry-scans", "Compare versions");
    const scanMs = Math.round(performance.now() - beforeSubmit);
    expect(report.source_mode).toBe("registry");
    expect(report.synthetic).toBe(false);
    const [dependency] = report.dependencies;
    expect(dependency.dependency).toMatchObject({ package: pkg, old: old || null, new: next });
    expect(dependency.artifacts?.map(({ version, integrity }) => [version, integrity]))
      .toEqual((old ? [old, next] : [next]).map((version) => [version, "verified"]));
    await expect(page.getByText("Checksum verified", { exact: true })).toHaveCount(old ? 2 : 1);
    const downloaded = await page.request.get(`${api}/v1/scans/${report.scan_id}/report.json`);
    expect(await downloaded.json()).toEqual(report);
    if (dependency.security_mappings?.length) {
      const standards = page.getByRole("region", { name: "Security standards" });
      for (const mapping of dependency.security_mappings) {
        await expect(standards.getByText(mapping.identifier, { exact: true }).first()).toBeVisible();
      }
    }
    if (dependency.advisory_lookup) {
      const known = page.getByRole("region", { name: "Known vulnerabilities" });
      if (dependency.advisory_lookup.advisories.length > 0) {
        await expect(
          known.getByText(dependency.advisory_lookup.advisories[0].advisory_id, { exact: true }).first(),
        ).toBeVisible();
      } else if (dependency.advisory_lookup.status === "complete") {
        await expect(
          known.getByText(`OSV lists no known vulnerabilities for version ${next}.`),
        ).toBeVisible();
      }
    }
    if (pkg === "lodash") {
      expect(dependency.advisory_lookup?.status).toBe("complete");
      const known = page.getByRole("region", { name: "Known vulnerabilities" });
      await expect(known.getByText(/CVSS [34]\.[01]: \d/).first()).toBeVisible();
      const advisory = dependency.advisory_lookup!.advisories.find((item) => item.cvss.length);
      expect(advisory?.version).toBe(next);
      await expect(known.getByText(advisory!.advisory_id, { exact: true })).toBeVisible();

      const exactMatch = dependency.security_mappings?.find((mapping) =>
        mapping.supporting_signals.includes("exact_version_advisory_match")
      );
      expect(exactMatch).toBeDefined();
      const standards = page.getByRole("region", { name: "Security standards" });
      await standards.getByRole("button", { name: `Details: ${exactMatch!.identifier}` }).click();
      await expect(standards.getByText("Known vulnerability matched")).toBeVisible();

      if (capture) await page.screenshot({ path: info.outputPath("lodash-advisories.png"), fullPage: true });
    }
    observations.push({ input, scanMs, report });
    if (capture) await writeFile(info.outputPath("live-observations.json"), JSON.stringify(observations, null, 2));
    console.log(`AUDIT ${ecosystem} ${pkg} ${old || "added"} -> ${next}: ${dependency.score} ${report.decision}, ${dependency.coverage}, ${dependency.advisory_lookup?.advisories.length ?? 0} advisories (${scanMs}ms browser)`);
  }
  const last = await page.request.get(`${api}/v1/scans?limit=1`);
  const [saved] = await last.json();
  for (const [patch, status, code] of [
    [{ package: "invalid name" }, 422, "VALIDATION_ERROR"],
    [{ ecosystem: "cargo" }, 422, "VALIDATION_ERROR"],
    [{ new: "999999.0.0" }, 404, "PACKAGE_OR_VERSION_NOT_FOUND"],
  ] as const) {
    const response = await page.request.post(`${api}/v1/registry-scans`, {
      data: { ecosystem: "npm", package: "is-number", old: null, new: "7.0.0", ...patch },
    });
    expect(response.status()).toBe(status);
    expect(await response.json()).toMatchObject({ code });
  }
  await page.goto("/");
  await page.getByLabel("New version").fill("999999.0.0");
  await page.getByRole("button", { name: "Compare versions" }).click();
  await expect(page.getByRole("alert")).toContainText("No verdict was produced.");
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(page.getByRole("alert")).toContainText("No verdict was produced.");
  await page.getByRole("button", { name: "Try a demo case" }).click();
  await expect(page.getByRole("heading", { name: "Try a demo case" })).toBeFocused();
  const after = await page.request.get(`${api}/v1/scans?limit=1`);
  expect(await after.json()).toEqual([saved]);
});
