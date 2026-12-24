import { afterEach, expect, test, vi } from "vitest";
import {
  ApiError, listScans, runApplicationGitHubScan, runApplicationZipScan,
  runDemoScan, runRegistryScan,
} from "./client";
import hook from "./__fixtures__/hook.json";

const reply = (status: number, body: string) =>
  vi.stubGlobal("fetch", vi.fn(async () => new Response(body, { status })));
const failure = (promise: Promise<unknown>) =>
  promise.then(
    () => { throw new Error("expected a failure"); },
    (error: ApiError) => error,
  );
const input = { ecosystem: "npm", package: "is-number", old: "6.0.0", new: "7.0.0" } as const;

afterEach(() => vi.unstubAllGlobals());

test("returns the report from a demo scan", async () => {
  reply(201, JSON.stringify(hook));
  expect((await runDemoScan("hook")).decision).toBe("BLOCK");
});

test("sends the registry form to its own endpoint", async () => {
  reply(201, JSON.stringify(hook));
  const selection = { ...input, path: "package.json" };
  await runRegistryScan(selection);
  const [url, init] = vi.mocked(fetch).mock.calls[0];
  expect(url).toBe("http://localhost:8000/v1/registry-scans");
  expect(JSON.parse(init!.body as string)).toEqual(input);
});

test("omits dependency and revision metadata from application requests", async () => {
  reply(201, JSON.stringify(hook));
  const dependency = { ...input, path: "apps/shop/package.json" };
  const revision = { owner: "team", repository: "shop", commit: "a".repeat(40) };
  const resolved = { ...revision, path: "apps/shop" };
  await runApplicationZipScan(new Uint8Array([1]), dependency);
  await runApplicationGitHubScan(resolved, dependency);

  const [[zipUrl], [githubUrl, init]] = vi.mocked(fetch).mock.calls;
  expect(new URL(zipUrl as string).pathname).toBe("/v1/application-scans/zip");
  expect(Object.fromEntries(new URL(zipUrl as string).searchParams)).toEqual(input);
  expect(new URL(githubUrl as string).search).toBe("");
  expect(JSON.parse(init!.body as string)).toEqual({ ...revision, ...input });
});

test("DOCKER_UNAVAILABLE becomes an error without a verdict", async () => {
  reply(503, '{"code":"DOCKER_UNAVAILABLE","message":"No Docker.","details":[]}');
  const error = await failure(runRegistryScan(input));
  expect(error).toMatchObject({ code: "DOCKER_UNAVAILABLE", status: 503 });
  expect(error).not.toHaveProperty("decision");
});

test("rejects success responses that are not reports", async () => {
  for (const body of ["<html>", "null", '{"scan_id":"x","decision":"OK","dependencies":[]}']) {
    reply(200, body);
    expect((await failure(runDemoScan("hook"))).code).toBe("INVALID_RESPONSE");
  }
});

test("handles a non-JSON server error", async () => {
  reply(502, "Bad gateway");
  expect((await failure(listScans())).code).toBe("HTTP_502");
});

test("separates cancelled requests from network failures", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => { throw new TypeError("failed"); }));
  expect((await failure(runDemoScan("hook"))).code).toBe("NETWORK_ERROR");
  expect((await failure(runDemoScan("hook", AbortSignal.abort()))).code).toBe("CANCELLED");
});
