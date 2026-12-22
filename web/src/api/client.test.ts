import { afterEach, expect, test, vi } from "vitest";
import { ApiError, listScans, runDemoScan, runRegistryScan } from "./client";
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
  await runRegistryScan(input);
  const [url, init] = vi.mocked(fetch).mock.calls[0];
  expect(url).toBe("http://localhost:8000/v1/registry-scans");
  expect(JSON.parse(init!.body as string)).toEqual(input);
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
