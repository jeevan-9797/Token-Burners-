// Mirrors contracts/report.schema.json and contracts/openapi.json on `backend`.
// Ask Jeevan before adding fields here.

export type Ecosystem = "npm" | "pypi";
export type Decision = "ALLOW" | "WARN" | "BLOCK";
export type Coverage = "complete" | "partial";
export type Reachability = "install" | "call" | "import" | "none" | "unknown";
export type Change = "upgrade" | "downgrade" | "added";
export type FactorKey = "C" | "P" | "R" | "O" | "E";

export interface DependencyChange {
  package_id: string;
  package: string;
  ecosystem: Ecosystem;
  install_path?: string | null;
  change: Change;
  /** null only when change is "added" */
  old: string | null;
  new: string;
}

export interface Evidence {
  path: string;
  line: number | null;
  message: string;
  /** Script name such as "install" or "postinstall". Never hardcode it. */
  lifecycle_hook?: string;
}

export interface Artifact {
  ecosystem: Ecosystem;
  package: string;
  version: string;
  sha256: string;
  integrity: "verified";
  verified_against: ("registry" | "lockfile")[];
  source: string;
}

export interface SecurityMapping {
  framework: "OWASP Top 10:2025" | "NIST CSF 2.0" | "NIST SSDF 1.1";
  identifier: string;
  title: string;
  status: "implemented" | "partial";
  justification: string;
  reference_url: string;
  evidence?: Evidence[];
  supporting_signals: string[];
}

/** Severity of a known vulnerability, 0 to 10. Unrelated to DependencyReport.score. */
export interface CvssSeverity {
  version: "2.0" | "3.0" | "3.1" | "4.0";
  vector: string;
  score: number;
  score_source: "calculated_from_published_vector";
}

export interface VulnerabilityAdvisory {
  advisory_id: string;
  cve_ids: string[];
  ecosystem: Ecosystem;
  package: string;
  version: string;
  reference_url: string;
  /** Empty when no usable severity was published */
  cvss: CvssSeverity[];
}

export interface AdvisoryLookup {
  source: "OSV";
  status: "complete" | "partial" | "unavailable";
  advisories: VulnerabilityAdvisory[];
}

export interface DependencyReport {
  dependency: DependencyChange;
  coverage: Coverage;
  reachability: Reachability;
  factors: Record<FactorKey, number>;
  score: number;
  decision: Decision;
  reasons: string[];
  evidence: Evidence[];
  new_capabilities?: string[];
  artifacts?: Artifact[];
  severity?: "note" | "warning" | "error";
  remediation?: string;
  explanation?: { summary: string; action: string; source: "template" };
  security_mappings?: SecurityMapping[];
  /** Omitted when the lookup was disabled or does not apply */
  advisory_lookup?: AdvisoryLookup;
}

export interface ScanReport {
  schema_version: "1.0";
  scan_id: string;
  case_id: string;
  /** true for fixture data: always show a "Demo data" label */
  synthetic: boolean;
  decision: Decision;
  dependencies: DependencyReport[];
  source_mode?: "registry";
  coverage?: Coverage;
}

export type DemoCase = "clean" | "review" | "hook" | "hook_fixed";

export interface RegistryScanRequest {
  ecosystem: Ecosystem;
  package: string;
  /** null means the package is newly added */
  old: string | null;
  new: string;
}

export interface ErrorBody {
  code: string;
  message: string;
  details: { location: (string | number)[]; message: string }[];
  security_mappings?: SecurityMapping[];
}
