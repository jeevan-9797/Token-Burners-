import type { ApplicationSource, DependencyReport, Evidence, ScanReport } from "../api/types";

export const ecosystemName = { npm: "npm", pypi: "PyPI" } as const;

export function packageLine({ dependency: d }: DependencyReport): string {
  const versions = d.old === null ? `${d.new} (new package)` : `${d.old} → ${d.new}`;
  return `${d.package} ${versions}, ${ecosystemName[d.ecosystem]}`;
}

const DEMO_CASES = ["clean", "review", "hook", "hook_fixed"];

/** In real mode the packaged demos have synthetic: false, so check the case ID too. */
export function isDemo(report: ScanReport): boolean {
  return (
    report.synthetic ||
    (report.source_mode !== "registry" && DEMO_CASES.includes(report.case_id))
  );
}

export function sourceLabel(report: ScanReport): string {
  if (isDemo(report)) return "Demo data";
  if (report.application_source) return "Application scan";
  return report.source_mode === "registry" ? "Live registry" : "Local snapshot";
}

export function applicationSource({ kind, commit, manifest }: ApplicationSource): string {
  const origin = kind === "github" ? `GitHub commit ${commit?.slice(0, 7) ?? "not stated"}` : "Uploaded ZIP";
  return `${origin}, installed version from ${manifest}`;
}

/**
 * Summaries hold evidence references such as "(package.json:5; e1)". Application scans add a second
 * sentence about reach, which the Reach section already explains.
 */
export function headline(report: DependencyReport): string {
  const summary = report.explanation?.summary.replace(
    / \([^()]*(?:\([^()]*\)[^()]*)*\be\d+\)(?=\.?(?: |$))/, "",
  );
  if (!summary) return "Review the evidence for this update.";
  return report.application_reachability ? summary.split(/(?<=\.) (?=[A-Z])/, 1)[0]! : summary;
}

export function changeTag({ message }: Evidence): "added" | "changed" | null {
  if (message.startsWith("new ")) return "added";
  return /\b(?:changed?|modified)\b/.test(message) ? "changed" : null;
}

/** Fixed explanations of each finding type. They add no facts about the package. */
const WHY: [RegExp, string][] = [
  [/truncated/, "The package is too large to check fully, so some files were not read. Review it yourself."],
  [/unavailable/, "ChainProof could not check this, so it cannot rule out a change. Review it yourself."],
  [/hook/, "This script can run automatically while the package is installed, before your app imports it."],
  [/network/, "The new version can contact other systems. Check where it connects and what it sends."],
  [/credential/, "The new version can read files that may hold passwords, tokens or keys."],
  [/environment/, "Environment variables often hold secrets, especially in CI."],
  [/process/, "The new version can start other programs on the machine."],
  [/file write/, "The new version can create or change files on the machine."],
  [/encoded/, "Encoded content hides what the code does and makes it harder to review."],
  [/repository/, "The source repository in the package metadata changed. Confirm the move is legitimate."],
  [/maintainer/, "The people who can publish this package changed. Confirm the change is expected."],
];

export function whyItMatters({ message }: Evidence): string {
  return (
    WHY.find(([pattern]) => pattern.test(message))?.[1] ??
    "This finding is new compared with the old version. Review the file before approving."
  );
}
