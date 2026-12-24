// @vitest-environment jsdom
import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { strToU8, unzipSync, zipSync } from "fflate";
import { MemoryRouter } from "react-router-dom";
import { afterEach, expect, test, vi } from "vitest";
import install from "../api/__fixtures__/application_install.json";
import noPath from "../api/__fixtures__/application_no_path.json";
import paths from "../api/__fixtures__/application_paths.json";
import unknown from "../api/__fixtures__/application_unknown.json";
import { App } from "../App";

type Handler = (url: string, init?: RequestInit) => Response | Promise<Response>;
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });

function open(path: string, handler: Handler) {
  const fetcher = vi.fn(async (url: string, init?: RequestInit) => handler(url, init));
  vi.stubGlobal("fetch", fetcher);
  render(
    <MemoryRouter initialEntries={[path]}>
      <App />
    </MemoryRouter>,
  );
  return fetcher;
}

const project = () =>
  new File([zipSync({
    "package.json": strToU8('{"dependencies":{"dotenv":"16.0.0","loose":"^1.0.0"}}'),
    "src/app.js": strToU8('require("dotenv").config();\n'),
  }) as BlobPart], "shop.zip");

async function fill(version = "16.4.5") {
  await userEvent.upload(await screen.findByLabelText("Project ZIP"), project());
  await userEvent.type(await screen.findByLabelText("New version of dotenv"), version);
  await userEvent.click(screen.getByRole("button", { name: "Scan application" }));
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test("goes from a ZIP to its report with the published request format", async () => {
  const fetcher = open("/", (_url, init) => json(paths, init?.method === "POST" ? 201 : 200));
  await userEvent.click(await screen.findByRole("link", { name: /Application scan/ }));
  await fill();
  expect(await screen.findByText("Your code reaches the new behavior")).toBeTruthy();
  const [url, init] = fetcher.mock.calls[0]!;
  expect(url).toBe(
    "http://localhost:8000/v1/application-scans/zip?ecosystem=npm&package=dotenv&old=16.0.0&new=16.4.5",
  );
  expect(new Headers(init?.headers).get("Content-Type")).toBe("application/zip");
  expect(Object.keys(unzipSync(init!.body as Uint8Array)).sort()).toEqual(["package.json", "src/app.js"]);
  expect(screen.getByText("Application scan")).toBeTruthy();
});

test("shows dependencies that cannot be scanned and why", async () => {
  open("/application", () => json({}));
  await userEvent.upload(await screen.findByLabelText("Project ZIP"), project());
  expect(await screen.findByText("1 of 2 direct dependencies can be scanned.")).toBeTruthy();
  const loose = screen.getByRole("radio", { name: /loose/ }) as HTMLInputElement;
  expect(loose.disabled).toBe(true);
  expect(screen.getByText(/No exact version/)).toBeTruthy();
});

test("sends a GitHub scan with the exact commit", async () => {
  const sha = "b".repeat(40);
  const fetcher = open("/application", (url, init) => {
    if (url.startsWith("https://raw.")) {
      return url.endsWith("/package.json") ? new Response('{"dependencies":{"dotenv":"16.0.0"}}') : json({}, 404);
    }
    return json(paths, init?.method === "POST" ? 201 : 200);
  });
  await userEvent.click(await screen.findByRole("radio", { name: /GitHub/ }));
  await userEvent.type(screen.getByLabelText("Repository"), "github.com/a/shop");
  await userEvent.type(screen.getByLabelText("Branch, tag or commit"), sha);
  await userEvent.click(screen.getByRole("button", { name: "Find dependencies" }));
  await userEvent.type(await screen.findByLabelText("New version of dotenv"), "16.4.5");
  await userEvent.click(screen.getByRole("button", { name: "Scan application" }));
  await screen.findByText("Your code reaches the new behavior");
  const post = fetcher.mock.calls.find(([, init]) => init?.method === "POST")!;
  expect(post[0]).toBe("http://localhost:8000/v1/application-scans/github");
  expect(JSON.parse(String(post[1]!.body))).toEqual({
    owner: "a", repository: "shop", commit: sha,
    ecosystem: "npm", package: "dotenv", old: "16.0.0", new: "16.4.5",
  });
});

test.each([
  ["SCAN_QUOTA", 429, /scan limit/],
  ["APPLICATION_WORKER_UNAVAILABLE", 503, /does not support application scans/],
  ["APPLICATION_VERSION_UNVERIFIED", 422, /could not be confirmed/],
  ["HTTP_404", 404, /not available on this server/],
])("shows %s without a verdict and keeps the choices", async (code, status, text) => {
  open("/application", () => json({ code, message: "x", details: [] }, status));
  await fill();
  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toMatch(text);
  expect(alert.textContent).toContain("No verdict was produced.");
  expect((screen.getByLabelText("New version of dotenv") as HTMLInputElement).value).toBe("16.4.5");
});

test("rejects ranges and the installed version before sending", async () => {
  const fetcher = open("/application", () => json(paths));
  await fill("^16.4.5");
  expect(screen.getByText("Enter an exact version")).toBeTruthy();
  await userEvent.clear(screen.getByLabelText("New version of dotenv"));
  await userEvent.type(screen.getByLabelText("New version of dotenv"), "16.0.0{Enter}");
  expect(screen.getByText("Enter a different version")).toBeTruthy();
  expect(fetcher).not.toHaveBeenCalled();
});

test("explains an unexpected backend validation error without blaming the chosen version", async () => {
  open("/application", () => json({
    code: "VALIDATION_ERROR",
    message: "Request validation failed.",
    details: [{ location: ["query", "path"], message: "Extra inputs are not permitted" }],
  }, 422));
  await fill();
  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toContain("The server could not validate this application scan request.");
  expect(alert.textContent).toContain("No verdict was produced.");
  expect(alert.textContent).not.toContain("Check the package name");
  expect(alert.textContent).not.toContain("Extra inputs");
});

test("each step of a call path opens its own explanation", async () => {
  open("/scans/x", () => json(paths));
  const flow = await screen.findByRole("list", { name: "Call path" });
  const reach = paths.dependencies[0]!.application_reachability;
  const [first, second] = reach.paths;
  await userEvent.click(within(flow).getByRole("button", { name: /Your code/ }));
  expect(screen.getByText(new RegExp(`Open ${first!.consumer.path} at line ${first!.consumer.line}`))).toBeTruthy();
  await userEvent.click(screen.getByRole("button", { name: /^Path 2/ }));
  expect(screen.getByText(new RegExp(`^${second!.affected.path}:${second!.affected.line}\\.`))).toBeTruthy();
});

test.each([
  ["install", install, "It can run during installation"],
  ["no path", noPath, "No path found from your code"],
  ["unknown", unknown, "Reach is unknown"],
])("keeps the %s result distinct and draws no path", async (_name, report, title) => {
  open("/scans/x", () => json(report));
  expect(await screen.findByText(title)).toBeTruthy();
  expect(screen.queryByRole("list", { name: "Call path" })).toBeNull();
});

test("states a missing application result instead of hiding it", async () => {
  const report = structuredClone(noPath) as { dependencies: { application_reachability?: unknown }[] };
  delete report.dependencies[0]!.application_reachability;
  open("/scans/x", () => json(report));
  expect(await screen.findByText(/does not include an application result/)).toBeTruthy();
});

test("keeps the headline to one sentence when the summary lists files and reach", async () => {
  const report = structuredClone(paths);
  report.dependencies[0]!.explanation.summary =
    "This update introduces process launch capability (call: index.js:17; lib/a.js:3; e1, e2). " +
    "Static call path confirmed from application code (3 path(s)).";
  open("/scans/x", () => json(report));
  const heading = await screen.findByText("This update introduces process launch capability.");
  expect(heading.tagName).toBe("H1");
});
