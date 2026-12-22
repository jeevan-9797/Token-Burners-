import type { ApiError } from "../api/client";
import type { DependencyReport, Evidence, FactorKey } from "../api/types";

const FACTORS: { key: FactorKey; label: string; weight: number }[] = [
  { key: "C", label: "Capability", weight: 35 },
  { key: "R", label: "Reachability", weight: 20 },
  { key: "E", label: "Exposure", weight: 10 },
  { key: "P", label: "Provenance", weight: 25 },
  { key: "O", label: "Obfuscation", weight: 10 },
];

/** Points for the breakdown bar only. Always show the API's own score and decision. */
export function scoreBreakdown(report: DependencyReport) {
  return FACTORS.map(({ key, label, weight }) => ({
    key,
    label,
    max: weight,
    points: (report.factors[key] * weight) / 100,
  }));
}

/**
 * Nodes for the chain visual, or null when the evidence has no path.
 * The API has no path field, so this reads "... via a -> b -> c" or the hook name.
 */
export function evidenceChain(evidence: Evidence): string[] | null {
  if (evidence.lifecycle_hook) return [evidence.path, evidence.lifecycle_hook];
  const start = evidence.message.indexOf(" via ");
  if (start === -1) return null;
  const nodes = evidence.message.slice(start + 5).split(" -> ").filter(Boolean);
  return nodes.length > 1 ? nodes : null;
}

/** Evidence text without the path, which the chain already shows. */
export function evidenceTitle(evidence: Evidence): string {
  return evidenceChain(evidence) ? evidence.message.split(" via ", 1)[0] : evidence.message;
}

const REASONS: Record<string, string> = {
  HIGH_SCORE: "High review priority score",
  REVIEW_SCORE: "Score is in the review range",
  NEW_HOOK: "New or changed install hook",
  MODIFIED_HOOK: "Changed install hook",
  NEW_NETWORK_ACCESS: "New network access",
  NEW_ENVIRONMENT_ACCESS: "New environment variable access",
  PARTIAL_COVERAGE: "Some checks could not be completed",
  TECHNICAL_FAILURE: "A technical failure affected the analysis",
  NEW_CREDENTIAL_PATH_ACCESS: "New access to credential files",
  NEW_NETWORK_AND_ENVIRONMENT_ACCESS: "New network and environment access together",
};

export function reasonText(code: string): string {
  return REASONS[code] ?? code.toLowerCase().replaceAll("_", " ");
}

export function actionText(report: DependencyReport): string | null {
  return report.explanation?.action ?? report.remediation ?? null;
}

const ERRORS: Record<string, string> = {
  DOCKER_UNAVAILABLE: "Live package analysis is unavailable right now.",
  REGISTRY_DISABLED: "Live package analysis is turned off on this server.",
  PACKAGE_OR_VERSION_NOT_FOUND: "That package or exact version was not found.",
  VALIDATION_ERROR: "Check the package name and enter exact, different versions.",
  INVALID_PACKAGE_VERSION: "Enter an exact version, such as 7.0.0.",
  REGISTRY_BUSY: "Other scans are running. Try again shortly.",
  REGISTRY_RATE_LIMITED: "The package registry is limiting requests. Try again shortly.",
  INTEGRITY_MISMATCH: "A downloaded file did not match its published checksum, so the scan was stopped.",
  SCAN_NOT_FOUND: "This scan was not found.",
};

export function errorText(error: ApiError): string {
  return ERRORS[error.code] ?? error.message;
}
