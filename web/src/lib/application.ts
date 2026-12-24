import { strFromU8, unzipSync, zipSync } from "fflate";
import { parse as parseToml } from "smol-toml";
import { ApiError } from "../api/client";
import type { Ecosystem, GitHubRevision } from "../api/types";

/** Mirrors chainproof/application.py. The server always makes the final decision. */
const MB = 1024 * 1024;
const LIMITS = { zip: 2 * MB, expanded: 4 * MB, file: MB, entries: 1000 };
const MAX_SELECTED_ZIP = 50 * MB;
export const MANIFESTS = ["package-lock.json", "package.json", "requirements.txt", "pyproject.toml"];
const SOURCE = /\.(?:py|js|cjs|mjs|jsx|ts|tsx)$/;
const EXCLUDED = new Set([
  "node_modules", "venv", "virtualenv", "__pycache__", "vendor", "dist", "build", "secrets",
  "credentials",
]);
const SECRET =
  /(?:^|[_.-])(?:secrets?|credentials?|passwords?|tokens?|private[_-]?key)(?:[_.-]|$)/i;
const SAFE_PART = /^[A-Za-z0-9_.@+-]{1,100}$/;
const DEVICE = /^(?:CON|PRN|AUX|NUL|COM\d|LPT\d)(?:\.|$)/i;
const EXACT_NPM = /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?$/;
const EXACT_PYPI = /^v?\d[0-9A-Za-z.!+_-]*$/;

export interface Dependency {
  ecosystem: Ecosystem;
  name: string;
  /** null when no exact version can be confirmed */
  version: string | null;
  /** The manifest that states the version */
  manifest: string;
  development: boolean;
  /** Why this dependency cannot be scanned */
  problem?: string;
}

export interface Application {
  label: string;
  detail: string;
  dependencies: Dependency[];
  source:
    | { kind: "zip"; content: Uint8Array<ArrayBuffer>; typescript: boolean }
    | { kind: "github"; revision: GitHubRevision };
}

const problem = (code: string, message: string) => new ApiError(code, message, 0);

function kept(path: string): boolean {
  const parts = path.split("/");
  const name = parts[parts.length - 1]!;
  return (
    (MANIFESTS.includes(name) || SOURCE.test(name)) &&
    !parts.some(
      (part) => part.startsWith(".") || EXCLUDED.has(part.toLowerCase()) || SECRET.test(part),
    )
  );
}

function supportedName(path: string): boolean {
  const parts = path.split("/");
  return (
    path.length <= 200 &&
    parts.length <= 16 &&
    parts.every((part) => SAFE_PART.test(part) && !part.endsWith(".") && !DEVICE.test(part))
  );
}

/** Finds the folder that wraps the whole project, which most zip tools add. */
function wrapper(names: string[]): string {
  if (names.some((name) => MANIFESTS.includes(name))) return "";
  const roots = new Set(names.map((name) => name.split("/")[0]));
  const [root] = roots;
  return roots.size === 1 && MANIFESTS.some((file) => names.includes(`${root}/${file}`))
    ? `${root}/`
    : "";
}

/** Keeps only the files the scanner reads, so nothing else leaves the browser. */
export async function readZip(file: File): Promise<Application> {
  if (!/\.zip$/i.test(file.name)) {
    throw problem("APPLICATION_NOT_ZIP", "Choose a .zip file.");
  }
  if (file.size > MAX_SELECTED_ZIP) {
    throw problem(
      "APPLICATION_ZIP_SELECTED_SIZE",
      "This ZIP is over 50 MB. Remove node_modules and other generated folders, then try again.",
    );
  }
  const bytes = new Uint8Array(await file.arrayBuffer());
  const clean = (name: string) => name.replaceAll("\\", "/");
  const junk = (name: string) => name.startsWith("__MACOSX/") || name.endsWith(".DS_Store");
  const names: string[] = [];
  let expanded = 0;
  let entries: Record<string, Uint8Array>;
  try {
    unzipSync(bytes, {
      filter: ({ name }) => {
        const path = clean(name);
        if (!path.endsWith("/") && !junk(path)) names.push(path);
        return false;
      },
    });
    const prefix = wrapper(names);
    const wanted = names.filter((name) => kept(name.slice(prefix.length)));
    if (!wanted.some((name) => MANIFESTS.includes(name.slice(prefix.length)))) {
      const nested = wanted.find((name) => MANIFESTS.includes(name.split("/").pop()!));
      throw problem(
        "APPLICATION_UNSUPPORTED",
        nested
          ? `The project is inside a subfolder (${nested}). ZIP that folder on its own and try again.`
          : "No supported project was found. Add package.json for npm, or requirements.txt or pyproject.toml for Python.",
      );
    }
    const unsupported = wanted.find((name) => !supportedName(name.slice(prefix.length)));
    if (unsupported) {
      throw problem(
        "APPLICATION_FILE_NAME",
        `The scanner cannot read this file name: ${unsupported.slice(prefix.length)}. Use only letters, numbers and _ . @ + - then try again.`,
      );
    }
    if (wanted.length > LIMITS.entries) throw problem("APPLICATION_TOO_LARGE", "");
    const selected = new Set(wanted);
    const raw = unzipSync(bytes, {
      filter: ({ name, originalSize }) => {
        if (!selected.has(clean(name))) return false;
        expanded += originalSize;
        if (originalSize > LIMITS.file || expanded > LIMITS.expanded) {
          throw problem("APPLICATION_TOO_LARGE", "");
        }
        return true;
      },
    });
    entries = Object.fromEntries(
      Object.entries(raw).map(([name, data]) => [clean(name).slice(prefix.length), data]),
    );
  } catch (error) {
    if (error instanceof ApiError) throw error;
    throw problem("APPLICATION_ZIP_UNREADABLE", "This ZIP is damaged, protected or not supported.");
  }
  const content = zipSync(entries, { level: 6 });
  if (content.length > LIMITS.zip) throw problem("APPLICATION_TOO_LARGE", "");
  const paths = Object.keys(entries);
  const manifests = Object.fromEntries(
    MANIFESTS.filter((name) => name in entries).map((name) => [name, strFromU8(entries[name]!)]),
  );
  return {
    label: file.name,
    detail: `${paths.length} ${paths.length === 1 ? "file" : "files"} will be sent for the scan`,
    dependencies: detectDependencies(manifests),
    source: {
      kind: "zip",
      content: content as Uint8Array<ArrayBuffer>,
      typescript: paths.some((path) => /\.tsx?$/.test(path)),
    },
  };
}

type Table = Record<string, unknown>;
const table = (value: unknown): Table =>
  typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Table) : {};

const NPM_GROUPS = ["dependencies", "devDependencies", "optionalDependencies"];

function npmDependencies(manifests: Record<string, string>): Dependency[] {
  const read = (name: string) => table(JSON.parse((manifests[name] ?? "{}").replace(/^\uFEFF/, "")));
  const manifest = read("package.json");
  const lock = read("package-lock.json");
  const readable = lock.lockfileVersion === 2 || lock.lockfileVersion === 3;
  const packages = readable ? table(lock.packages) : {};
  const root = table(packages[""]);
  const found = new Map<string, Dependency>();
  for (const group of NPM_GROUPS) {
    const locked = table(root[group]);
    const declared = table(manifest[group]);
    for (const name of [...Object.keys(locked), ...Object.keys(declared)]) {
      if (found.has(name)) continue;
      const base = { ecosystem: "npm" as const, name, development: group === "devDependencies" };
      const entry = table(packages[`node_modules/${name}`]);
      const range = declared[name];
      if (name in locked && typeof entry.version === "string" && !entry.link) {
        found.set(name, { ...base, version: entry.version, manifest: "package-lock.json" });
      } else if (typeof range === "string" && EXACT_NPM.test(range)) {
        found.set(name, { ...base, version: range, manifest: "package.json" });
      } else {
        found.set(name, {
          ...base,
          version: null,
          manifest: "package.json",
          problem: "No exact version. Add package-lock.json (version 2 or 3).",
        });
      }
    }
  }
  return [...found.values()];
}

const REQUIREMENT = /^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*(.*)$/;

function pypiDependencies(manifests: Record<string, string>): Dependency[] {
  const project = table(table(parseToml(manifests["pyproject.toml"] ?? "")).project);
  const listed = Array.isArray(project.dependencies) ? project.dependencies : [];
  const lines: [string, unknown][] = [
    ...(manifests["requirements.txt"] ?? "")
      .replace(/^\uFEFF/, "")
      .split(/\r?\n/)
      .map((line): [string, unknown] => ["requirements.txt", line]),
    ...listed.map((line): [string, unknown] => ["pyproject.toml", line]),
  ];
  const found = new Map<string, Dependency>();
  for (const [manifest, line] of lines) {
    if (typeof line !== "string") continue;
    const match = REQUIREMENT.exec(line.split(" #", 1)[0]!.trim());
    // Skips pip options and direct links, which have no package version to compare.
    if (!match || (match[2] && !/^[=<>!~;@(]/.test(match[2]))) continue;
    const name = match[1]!.toLowerCase().replace(/[-_.]+/g, "-");
    const pinned = /^==\s*([^\s=]+)$/.exec(match[2]!)?.[1];
    const version = pinned && EXACT_PYPI.test(pinned) ? pinned : null;
    const earlier = found.get(name);
    if (earlier?.version && version && earlier.version !== version) {
      found.set(name, {
        ...earlier, version: null, problem: "The project pins two different versions.",
      });
    } else if (!earlier || (!earlier.version && version && !earlier.problem?.includes("two"))) {
      found.set(name, {
        ecosystem: "pypi",
        name,
        version,
        manifest,
        development: false,
        ...(version ? {} : { problem: "No exact version. Pin it with ==, without conditions." }),
      });
    }
  }
  return [...found.values()];
}

/** Direct dependencies only. Those with a confirmed version come first. */
export function detectDependencies(manifests: Record<string, string>): Dependency[] {
  let found: Dependency[];
  try {
    found = [...npmDependencies(manifests), ...pypiDependencies(manifests)];
  } catch {
    throw problem(
      "APPLICATION_MANIFEST_INVALID",
      "A dependency file in this project could not be read. Fix its format and try again.",
    );
  }
  return found.sort(
    (a, b) => Number(!a.version) - Number(!b.version) || a.name.localeCompare(b.name),
  );
}

const SHA = /^[0-9a-f]{40}$/;

export function parseRepository(input: string) {
  const text = input.trim().replace(/^(?:https?:\/\/)?(?:www\.)?github\.com\//i, "");
  const match =
    /^([A-Za-z0-9][A-Za-z0-9-]{0,38})\/([A-Za-z0-9_-][A-Za-z0-9_.-]{0,99}?)(?:\.git)?(?:\/(?:tree|commit)\/([^?#]+?))?\/?$/.exec(text);
  return match ? { owner: match[1]!, repository: match[2]!, revision: match[3] ?? "" } : null;
}

async function github(url: string, init: RequestInit, signal: AbortSignal): Promise<Response> {
  try {
    return await fetch(url, {
      ...init, credentials: "omit", signal: AbortSignal.any([signal, AbortSignal.timeout(15_000)]),
    });
  } catch {
    throw signal.aborted
      ? problem("CANCELLED", "Request cancelled.")
      : problem("APPLICATION_GITHUB_UNAVAILABLE", "");
  }
}

/** Reads the public manifests straight from GitHub. The server downloads the code itself later. */
export async function readRepository(
  input: string, revision: string, signal: AbortSignal,
): Promise<Application> {
  const repo = parseRepository(input);
  if (!repo) {
    throw problem("APPLICATION_REPOSITORY_URL", "Enter a GitHub link such as github.com/owner/project.");
  }
  const { owner, repository } = repo;
  let commit = (revision.trim() || repo.revision || "HEAD").replace(/^\/+/, "");
  if (!SHA.test(commit)) {
    const ref = commit.split("/").map(encodeURIComponent).join("/");
    const response = await github(
      `https://api.github.com/repos/${owner}/${repository}/commits/${ref}`,
      { headers: { Accept: "application/vnd.github.sha" } },
      signal,
    );
    if (response.status === 403 || response.status === 429) {
      throw problem(
        "APPLICATION_GITHUB_LIMIT",
        "GitHub is limiting requests. Wait a while, or paste the full 40-character commit.",
      );
    }
    if (response.status === 404 || response.status === 422) {
      throw problem("APPLICATION_REPOSITORY_NOT_FOUND", "");
    }
    commit = response.ok ? (await response.text()).trim() : "";
    if (!SHA.test(commit)) throw problem("APPLICATION_GITHUB_UNAVAILABLE", "");
  }
  const files = await Promise.all(
    MANIFESTS.map(async (name): Promise<[string, string] | null> => {
      const response = await github(
        `https://raw.githubusercontent.com/${owner}/${repository}/${commit}/${name}`, {}, signal,
      );
      if (response.status === 404) return null;
      if (!response.ok) throw problem("APPLICATION_GITHUB_UNAVAILABLE", "");
      return [name, await response.text()];
    }),
  );
  const manifests = files.filter((file) => file !== null);
  if (manifests.length === 0) {
    throw problem(
      "APPLICATION_UNSUPPORTED",
      "No supported project was found at the top of this repository. It may be private, or the project may be in a subfolder. You can ZIP that folder instead.",
    );
  }
  return {
    label: `${owner}/${repository}`,
    detail: `Commit ${commit.slice(0, 7)}`,
    dependencies: detectDependencies(Object.fromEntries(manifests)),
    source: { kind: "github", revision: { owner, repository, commit } },
  };
}
