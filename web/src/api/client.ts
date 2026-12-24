import type {
  ApplicationSelection, DemoCase, ErrorBody, GitHubRevision, RegistryScanRequest, ScanReport,
  SecurityMapping,
} from "./types";

import { apiBase } from "./origin";
import { authClient, hosted } from "./session";

const BASE = apiBase(import.meta.env.VITE_API_BASE_URL, import.meta.env.MODE === "vercel");
export const apiConfigured = BASE !== null;
const DEFAULT_TIMEOUT_MS = 30_000;
// Registry scans download and analyze both versions before responding.
const REGISTRY_TIMEOUT_MS = 120_000;

/** Every failure becomes an ApiError. It never carries a verdict. */
export class ApiError extends Error {
  constructor(
    readonly code: string,
    message: string,
    /** 0 when there was no usable HTTP response */
    readonly status: number,
    readonly details: ErrorBody["details"] = [],
    readonly mappings: SecurityMapping[] = [],
  ) {
    super(message);
    this.name = "ApiError";
  }
}

const DECISIONS = ["ALLOW", "WARN", "BLOCK"];

function isReport(value: unknown): value is ScanReport {
  const report = value as ScanReport | null;
  return (
    typeof report === "object" &&
    report !== null &&
    typeof report.scan_id === "string" &&
    DECISIONS.includes(report.decision) &&
    Array.isArray(report.dependencies) &&
    report.dependencies.every((item) => DECISIONS.includes(item?.decision))
  );
}

async function request(
  path: string,
  init: RequestInit,
  signal?: AbortSignal,
  timeoutMs = DEFAULT_TIMEOUT_MS,
): Promise<unknown> {
  const response = await apiResponse(path, init, signal, timeoutMs);
  return response.json().catch(() => null);
}

async function apiResponse(
  path: string,
  init: RequestInit,
  signal?: AbortSignal,
  timeoutMs = DEFAULT_TIMEOUT_MS,
): Promise<Response> {
  if (BASE === null) {
    throw new ApiError("BACKEND_UNCONFIGURED", "The hosted scan service is not connected.", 0);
  }
  const timeout = AbortSignal.timeout(timeoutMs);
  try {
    const headers = new Headers(init.headers);
    if (hosted) {
      const token = (await authClient?.auth.getSession())?.data.session?.access_token;
      if (!token) throw new ApiError("AUTH_REQUIRED", "Sign in to access ChainProof scans.", 401);
      headers.set("Authorization", `Bearer ${token}`);
    }
    const response = await fetch(BASE + path, {
      ...init,
      headers,
      signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
    });
    if (!response.ok) {
      const body: unknown = await response.json().catch(() => null);
      const error = body as Partial<ErrorBody> | null;
      throw new ApiError(
        error?.code ?? `HTTP_${response.status}`,
        error?.message ?? "The server returned an unexpected error.",
        response.status,
        error?.details ?? [],
        error?.security_mappings ?? [],
      );
    }
    return response;
  } catch (error) {
    if (error instanceof ApiError) throw error;
    // Cancelled by the caller: a newer request replaced this one. Ignore it in the UI.
    if (signal?.aborted) throw new ApiError("CANCELLED", "Request cancelled.", 0);
    if (timeout.aborted) throw new ApiError("CLIENT_TIMEOUT", "The request took too long.", 0);
    throw new ApiError("NETWORK_ERROR", "Could not reach the ChainProof server.", 0);
  }
}

function asReport(body: unknown): ScanReport {
  if (!isReport(body)) {
    throw new ApiError("INVALID_RESPONSE", "The server returned an unreadable report.", 0);
  }
  return body;
}

const post = (body: unknown): RequestInit => ({
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify(body),
});

export async function runDemoScan(caseId: DemoCase, signal?: AbortSignal) {
  return asReport(await request("/v1/scans", post({ case_id: caseId }), signal));
}

export async function runRegistryScan(input: RegistryScanRequest, signal?: AbortSignal) {
  const { ecosystem, package: name, old, new: candidate } = input;
  return asReport(await request(
    "/v1/registry-scans", post({ ecosystem, package: name, old, new: candidate }),
    signal, REGISTRY_TIMEOUT_MS,
  ));
}

async function applicationScan(path: string, init: RequestInit, signal?: AbortSignal) {
  try {
    return asReport(await request(path, init, signal, REGISTRY_TIMEOUT_MS));
  } catch (error) {
    // An older backend has no application endpoints and answers with a plain 404 or 405.
    if (error instanceof ApiError && ["HTTP_404", "HTTP_405"].includes(error.code)) {
      throw new ApiError("APPLICATION_DISABLED", error.message, error.status);
    }
    throw error;
  }
}

export function runApplicationZipScan(
  zip: Uint8Array<ArrayBuffer>, selection: ApplicationSelection, signal?: AbortSignal,
) {
  const { ecosystem, package: name, old, new: candidate } = selection;
  return applicationScan(
    `/v1/application-scans/zip?${new URLSearchParams({ ecosystem, package: name, old, new: candidate })}`,
    { method: "POST", headers: { "Content-Type": "application/zip" }, body: zip },
    signal,
  );
}

export function runApplicationGitHubScan(
  revision: GitHubRevision, selection: ApplicationSelection, signal?: AbortSignal,
) {
  const { owner, repository, commit } = revision;
  const { ecosystem, package: name, old, new: candidate } = selection;
  return applicationScan(
    "/v1/application-scans/github",
    post({ owner, repository, commit, ecosystem, package: name, old, new: candidate }),
    signal,
  );
}

export async function getScan(scanId: string, signal?: AbortSignal) {
  return asReport(await request(`/v1/scans/${encodeURIComponent(scanId)}`, {}, signal));
}

/** Newest first. limit: 1 to 100. */
export async function listScans(limit = 20, signal?: AbortSignal): Promise<ScanReport[]> {
  const body = await request(`/v1/scans?limit=${limit}`, {}, signal);
  if (!Array.isArray(body)) {
    throw new ApiError("INVALID_RESPONSE", "The server returned an unreadable history.", 0);
  }
  return body.map(asReport);
}

export function downloadUrl(
  scanId: string,
  file: "report.json" | "report.sarif" | "comment.md",
): string | undefined {
  return BASE === null ? undefined : `${BASE}/v1/scans/${encodeURIComponent(scanId)}/${file}`;
}

export async function downloadAuthenticatedReport(
  scanId: string, file: "report.json" | "report.sarif" | "comment.md",
) {
  const response = await apiResponse(`/v1/scans/${encodeURIComponent(scanId)}/${file}`, {});
  const url = URL.createObjectURL(await response.blob());
  const link = document.createElement("a");
  link.href = url;
  link.download = file;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}
