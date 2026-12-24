import { strToU8, unzipSync, zipSync } from "fflate";
import { afterEach, expect, test, vi } from "vitest";
import { detectDependencies, parseRepository, readRepository, readZip } from "./application";

const zip = (files: Record<string, string>, name = "app.zip") =>
  new File(
    [zipSync(Object.fromEntries(Object.entries(files).map(([path, text]) => [path, strToU8(text)]))) as BlobPart],
    name,
  );
const code = (promise: Promise<unknown>) => promise.then(() => "resolved", (error) => error.code);
const versions = (manifests: Record<string, string>) =>
  Object.fromEntries(detectDependencies(manifests).map((item) => [item.name, item.version]));

afterEach(() => vi.unstubAllGlobals());

test("reads installed npm versions from the lockfile and marks ranges as unsupported", () => {
  const lock = {
    lockfileVersion: 3,
    packages: {
      "": { dependencies: { "@a/b": "^1.0.0", linked: "file:x" }, devDependencies: { tool: "~2.0.0" } },
      "node_modules/@a/b": { version: "1.4.2" },
      "node_modules/tool": { version: "2.0.9" },
      "node_modules/linked": { link: true },
      "node_modules/transitive": { version: "9.0.0" },
    },
  };
  const found = detectDependencies({ "package-lock.json": JSON.stringify(lock) });
  expect(found.map((item) => [item.name, item.version, item.development])).toEqual([
    ["@a/b", "1.4.2", false],
    ["tool", "2.0.9", true],
    ["linked", null, false],
  ]);
  expect(found[2]!.problem).toContain("package-lock.json");
  const manifest = JSON.stringify({ dependencies: { exact: "1.2.3", range: "^1.2.3" } });
  expect(versions({ "package.json": manifest })).toEqual({ exact: "1.2.3", range: null });
  // Version 1 lockfiles are not supported by the scanner.
  expect(versions({ "package.json": manifest, "package-lock.json": '{"lockfileVersion":1}' }).range).toBeNull();
});

test("reads Python pins and rejects ranges, conditions and conflicts", () => {
  const requirements = [
    "# comment", "-r other.txt", "https://example.com/x.whl", "Six==1.16.0  # note",
    "requests[socks]==2.31.0", "flask>=2", "wild==1.*", 'cond==1.0; python_version<"3"', "dup==1.0",
  ].join("\r\n");
  const pyproject = '[project]\nname = "x"\ndependencies = ["dup==2.0", "zope.interface==6.0"]\n';
  expect(versions({ "requirements.txt": requirements, "pyproject.toml": pyproject })).toEqual({
    six: "1.16.0", requests: "2.31.0", "zope-interface": "6.0",
    flask: null, wild: null, cond: null, dup: null,
  });
  expect(() => detectDependencies({ "package.json": "{" })).toThrow(/could not be read/);
});

test("removes the wrapping folder and never keeps secrets or unrelated files", async () => {
  const result = await readZip(zip({
    "project/package.json": '{"dependencies":{"is-number":"6.0.0"}}',
    "project/src/app.js": "1",
    "project/.env": "KEY=1",
    "project/config/credentials.js": "x",
    "project/node_modules/a/index.js": "x",
    "project/photo one.png": "x",
    "__MACOSX/project/._app.js": "x",
  }));
  if (result.source.kind !== "zip") throw new Error("expected a ZIP");
  expect(Object.keys(unzipSync(result.source.content)).sort()).toEqual(["package.json", "src/app.js"]);
  expect(result.source.typescript).toBe(false);
  expect(result.dependencies[0]).toMatchObject({ name: "is-number", version: "6.0.0" });
});

test("explains files it cannot accept", async () => {
  expect(await code(readZip(zip({}, "app.rar")))).toBe("APPLICATION_NOT_ZIP");
  expect(await code(readZip(new File(["nope"], "a.zip")))).toBe("APPLICATION_ZIP_UNREADABLE");
  expect(await code(readZip(zip({ "main.go": "x" })))).toBe("APPLICATION_UNSUPPORTED");
  await expect(readZip(zip({ "readme.md": "x", "web/package.json": "{}" }))).rejects.toThrow(/web\/package\.json/);
  await expect(readZip(zip({ "package.json": "{}", "pages/[id].js": "x" }))).rejects.toThrow(/\[id\]\.js/);
  expect(await code(readZip(zip({ "package.json": "{}", "big.js": "x".repeat(1024 * 1024 + 1) })))).toBe("APPLICATION_TOO_LARGE");
});

test("accepts common GitHub links only", () => {
  expect(parseRepository("https://github.com/a/b.git")).toEqual({ owner: "a", repository: "b", revision: "" });
  expect(parseRepository("github.com/a/b/tree/feat/x")).toMatchObject({ revision: "feat/x" });
  expect(parseRepository("https://gitlab.com/a/b")).toBeNull();
  expect(parseRepository("a")).toBeNull();
});

test("resolves a branch to one commit and reads its manifests without credentials", async () => {
  const sha = "a".repeat(40);
  const fetcher = vi.fn(async (url: string, _init?: RequestInit) =>
    url.startsWith("https://api.github.com/") ? new Response(sha)
      : url.endsWith("requirements.txt") ? new Response("six==1.16.0")
        : new Response("", { status: 404 }));
  vi.stubGlobal("fetch", fetcher);
  const result = await readRepository("github.com/a/b", "feat/x", new AbortController().signal);
  expect(fetcher.mock.calls[0]![0]).toBe("https://api.github.com/repos/a/b/commits/feat/x");
  expect(result.source).toEqual({ kind: "github", revision: { owner: "a", repository: "b", commit: sha } });
  expect(result.dependencies[0]).toMatchObject({ name: "six", version: "1.16.0" });
  for (const [, init] of fetcher.mock.calls) {
    expect(init?.credentials).toBe("omit");
    expect(new Headers(init?.headers).has("Authorization")).toBe(false);
  }
});

test.each([[403, "APPLICATION_GITHUB_LIMIT"], [404, "APPLICATION_REPOSITORY_NOT_FOUND"], [500, "APPLICATION_GITHUB_UNAVAILABLE"]])(
  "reports GitHub status %i", async (status, expected) => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response("", { status })));
    expect(await code(readRepository("a/b", "", new AbortController().signal))).toBe(expected);
  },
);
