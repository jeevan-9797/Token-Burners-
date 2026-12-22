// @vitest-environment jsdom
import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, expect, test, vi } from "vitest";
import clean from "./api/__fixtures__/clean.json";
import hook from "./api/__fixtures__/hook.json";
import hookFixed from "./api/__fixtures__/hook_fixed.json";
import hookPhase7 from "./api/__fixtures__/hook_phase7.json";
import registryAdvisories from "./api/__fixtures__/registry_advisories.json";
import registryNpm from "./api/__fixtures__/registry_is_number.json";
import registryPypi from "./api/__fixtures__/registry_six.json";
import review from "./api/__fixtures__/review.json";
import { App } from "./App";

type Handler = (url: string, init?: RequestInit) => Response | Promise<Response>;
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
const fail = (code: string, status: number) => json({ code, message: "x", details: [] }, status);

function open(path: string, handler: Handler) {
  vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => handler(url, init)));
  render(
    <MemoryRouter initialEntries={[path]}>
      <App />
    </MemoryRouter>,
  );
}
const button = (name: string | RegExp) => screen.findByRole("button", { name });

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test.each([
  ["BLOCK", "70/100", hook],
  ["WARN", "51/100", review],
  ["ALLOW", "0/100", clean],
])("shows the %s verdict", async (decision, score, report) => {
  open("/scans/x", () => json(report));
  expect(await screen.findByText(decision)).toBeTruthy();
  expect(screen.getAllByText(score).length).toBeGreaterThan(0);
  expect(screen.getByText("Demo data")).toBeTruthy();
});

test("explains hook line 5 and links all three downloads", async () => {
  open("/scans/x", () => json(hook));
  await userEvent.click(await button("Why it matters: package.json:5"));
  expect(screen.getByText(/run automatically while the package is installed/).hidden).toBe(false);
  expect(screen.getByRole("heading", { level: 1 }).textContent).toBe(
    "This update adds an install step with a repository change.",
  );
  for (const name of ["JSON", "SARIF", "PR comment"]) {
    expect(screen.getByRole("link", { name }).getAttribute("href")).toContain("/v1/scans/x/");
  }
});

test("runs a demo scan and opens its report", async () => {
  open("/", (_url, init) => json(hook, init?.method === "POST" ? 201 : 200));
  await userEvent.click(await button("Run scan"));
  expect(await screen.findByText("BLOCK")).toBeTruthy();
});

test("re-scans the corrected version from the blocked report", async () => {
  open("/scans/old", (url, init) =>
    json(init?.method === "POST" || url.includes(hookFixed.scan_id) ? hookFixed : hook),
  );
  await userEvent.click(await button("Scan the corrected version"));
  expect(await screen.findByText("ALLOW")).toBeTruthy();
  expect(screen.queryByText("BLOCK")).toBeNull();
});

test("a failed re-scan removes the earlier verdict", async () => {
  open("/scans/x", (_url, init) =>
    init?.method === "POST" ? fail("ANALYZER_FAILED", 500) : json(hook),
  );
  await userEvent.click(await button("Scan the corrected version"));
  expect(await screen.findByRole("alert")).toBeTruthy();
  expect(screen.queryByText("BLOCK")).toBeNull();
});

test("keeps the form values when Docker is unavailable", async () => {
  open("/", () => fail("DOCKER_UNAVAILABLE", 503));
  const name = await screen.findByLabelText("Package name");
  await userEvent.clear(name);
  await userEvent.type(name, "left-pad");
  await userEvent.click(await button("Compare versions"));
  expect((await screen.findByRole("alert")).textContent).toContain("No verdict was produced");
  expect(screen.getByLabelText<HTMLInputElement>("Package name").value).toBe("left-pad");
});

test("rejects version ranges before sending", async () => {
  open("/", () => json(hook));
  const version = await screen.findByLabelText("New version");
  await userEvent.clear(version);
  await userEvent.type(version, "latest");
  await userEvent.click(await button("Compare versions"));
  expect(screen.getByText("Enter an exact version")).toBeTruthy();
  expect(fetch).not.toHaveBeenCalled();
});

test("a cancelled scan cannot open its report later", async () => {
  let finish = (_response: Response) => {};
  open("/", () => new Promise((resolve) => (finish = resolve)));
  await userEvent.click(await button("Run scan"));
  await userEvent.click(await button("Cancel"));
  finish(json(hook, 201));
  await new Promise((resolve) => setTimeout(resolve, 20));
  expect(screen.getByRole("heading", { level: 1 }).textContent).toBe("Should this update merge?");
});

test("shows partial coverage, several packages and unsafe names as text", async () => {
  const one = structuredClone(review);
  one.dependencies[0].coverage = "partial";
  one.dependencies.push(structuredClone(clean.dependencies[0]) as never);
  one.dependencies[0].dependency.package = "<img src=x onerror=alert(1)>";
  open("/scans/x", () => json(one));
  expect(await screen.findByText(/Partial coverage/)).toBeTruthy();
  expect(screen.getByText("2 dependency updates")).toBeTruthy();
  expect(screen.getByText(/<img src=x/)).toBeTruthy();
  expect(document.querySelector("img")).toBeNull();
});

test("shows empty history, missing reports and scans with no updates", async () => {
  open("/history", () => json([]));
  expect(await screen.findByText("No scans yet")).toBeTruthy();
  cleanup();
  open("/scans/nope", () => fail("SCAN_NOT_FOUND", 404));
  expect(await screen.findByText("Report not found")).toBeTruthy();
  cleanup();
  open("/scans/x", () => json({ ...clean, dependencies: [] }));
  await waitFor(() => expect(screen.getByText("No dependency updates were found.")).toBeTruthy());
});

test("treats packaged cases from a real-mode server as demos", async () => {
  open("/scans/x", () => json({ ...hook, synthetic: false }));
  expect(await screen.findByText("Demo data")).toBeTruthy();
  expect(await button("Scan the corrected version")).toBeTruthy();
});

test("shows version, integrity, source and digest for every registry artifact", async () => {
  open("/scans/x", () => json(registryNpm));
  const section = within(await screen.findByRole("region", { name: "Package file integrity" }));
  expect(screen.getByText("Live registry")).toBeTruthy();
  expect(section.getAllByText("Checksum verified")).toHaveLength(2);
  expect(section.getAllByText("Registry checksum")).toHaveLength(2);
  for (const artifact of registryNpm.dependencies[0].artifacts) {
    expect(section.getByText(artifact.version)).toBeTruthy();
    expect(section.getByText(artifact.sha256)).toBeTruthy();
  }
});

test("keeps verified files separate from a partial provenance WARN", async () => {
  open("/scans/x", () => json(registryPypi));
  expect(await screen.findByText("WARN")).toBeTruthy();
  expect(screen.getByText(/Partial coverage/)).toBeTruthy();
  expect(screen.getAllByText("Checksum verified")).toHaveLength(2);
  expect(screen.getByText(/does not mean the publisher or the code is safe/)).toBeTruthy();
  expect(screen.getAllByText(/could not check this/)).toHaveLength(2);
  expect(screen.queryByText(/publish this package changed/)).toBeNull();
});

test("never implies integrity that the report does not state", async () => {
  const report = structuredClone(registryNpm);
  report.dependencies[0].artifacts[0].integrity = "failed";
  report.dependencies[0].artifacts[1].verified_against = ["registry", "lockfile"];
  open("/scans/x", () => json(report));
  expect(await screen.findByText("Checksum not verified")).toBeTruthy();
  expect(screen.getByText("Registry checksum, Lockfile checksum")).toBeTruthy();
  cleanup();
  report.dependencies[0].artifacts = [];
  open("/scans/x", () => json(report));
  expect(await screen.findByText(/no integrity details/)).toBeTruthy();
  cleanup();
  open("/scans/x", () => json(hook));
  await screen.findByText("BLOCK");
  expect(screen.queryByText("Package file integrity")).toBeNull();
});

test("an ALLOW still warns about known vulnerabilities", async () => {
  // Sample advisory data in the backend's format, not real vulnerabilities.
  const report = structuredClone(registryAdvisories);
  report.decision = "ALLOW";
  report.dependencies[0].decision = "ALLOW";
  open("/scans/x", () => json(report));
  expect(await screen.findByText("ALLOW")).toBeTruthy();
  expect(screen.getByText(/2 known vulnerabilities reported. ALLOW is only about what changed/)).toBeTruthy();
  const section = within(screen.getByRole("region", { name: "Known vulnerabilities" }));
  expect(section.getByText(/CVSS 3.1: 7.2\/10 High/)).toBeTruthy();
  expect(section.getByText("No severity score is available.")).toBeTruthy();
  expect(section.getByText(/does not change the verdict/)).toBeTruthy();
  expect(screen.getAllByText(/some files were not read/)).toHaveLength(2);
});

test.each([
  ["complete", /lists no known vulnerabilities/],
  ["partial", /may be missing here/],
  ["unavailable", /were not checked/],
  [undefined, /were not checked for this scan/],
])("explains an empty %s advisory lookup", async (status, text) => {
  const report = structuredClone(registryAdvisories) as Record<string, any>;
  if (status) report.dependencies[0].advisory_lookup = { source: "OSV", status, advisories: [] };
  else delete report.dependencies[0].advisory_lookup;
  open("/scans/x", () => json(report));
  expect(await screen.findByText(text)).toBeTruthy();
  expect(screen.queryByText("See details")).toBeNull();
});

test("shows standards with their status and never as compliance", async () => {
  open("/scans/x", () => json(hookPhase7));
  const section = within(await screen.findByRole("region", { name: "Security standards" }));
  expect(section.getByText("NIST SSDF 1.1")).toBeTruthy();
  expect(section.getByText("Implemented")).toBeTruthy();
  expect(section.getAllByText("Partial support")).toHaveLength(3);
  expect(section.getByText(/not a certification or a compliance/)).toBeTruthy();
  await userEvent.click(section.getByRole("button", { name: "Details: A03:2025" }));
  expect(section.getByText("package.json:5, metadata.json:3")).toBeTruthy();
});

test("links only https references", async () => {
  const report = structuredClone(registryAdvisories);
  report.dependencies[0].advisory_lookup.advisories[0].reference_url = "javascript:alert(1)";
  open("/scans/x", () => json(report));
  const id = await screen.findByText("GHSA-fixture-1");
  expect(id.closest("a")!.hasAttribute("href")).toBe(false);
});

test("shows the related standard when a checksum does not match", async () => {
  const mapping = {
    ...hookPhase7.dependencies[0].security_mappings[0],
    identifier: "A08:2025",
    title: "Software or Data Integrity Failures",
  };
  open("/", () =>
    json({ code: "INTEGRITY_MISMATCH", message: "x", details: [], security_mappings: [mapping] }, 502),
  );
  await userEvent.click(await button("Compare versions"));
  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toContain("did not match its published checksum");
  expect(alert.textContent).toContain("A08:2025");
});

test("shows benchmark results with their limits and misses", async () => {
  open("/benchmark", () => json([]));
  expect(await screen.findByText("96.77%")).toBeTruthy();
  expect(screen.getByText("90.91%")).toBeTruthy();
  expect(screen.getByText(/not real-world malware accuracy/)).toBeTruthy();
  expect(screen.getByText("pypi-build-script")).toBeTruthy();
});
