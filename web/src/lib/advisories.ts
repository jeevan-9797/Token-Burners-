import type { CvssSeverity, ScanReport } from "../api/types";

export function advisoryCount(report: ScanReport): number {
  return report.dependencies.reduce(
    (total, item) => total + (item.advisory_lookup?.advisories.length ?? 0),
    0,
  );
}

export function countText(count: number): string {
  return count === 1 ? "1 known vulnerability" : `${count} known vulnerabilities`;
}

/** Published qualitative ratings. CVSS 2.0 has no None or Critical level. */
export function cvssRating({ version, score }: CvssSeverity): string {
  if (version === "2.0") return score >= 7 ? "High" : score >= 4 ? "Medium" : "Low";
  if (score >= 9) return "Critical";
  if (score >= 7) return "High";
  if (score >= 4) return "Medium";
  return score > 0 ? "Low" : "None";
}

/** Report links come from the API, so only https links become clickable. */
export function safeUrl(url: string): string | undefined {
  return url.startsWith("https://") ? url : undefined;
}
