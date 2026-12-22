import type { DependencyReport, ScanReport } from "../api/types";
import { advisoryCount, countText, cvssRating, safeUrl } from "../lib/advisories";
import { Icon } from "./Icon";

/** Sits under the verdict so an ALLOW can never hide a known vulnerability. */
export function AdvisoryNotice({ report }: { report: ScanReport }) {
  const count = advisoryCount(report);
  if (count === 0) return null;
  return (
    <div className="band band-advisory">
      <div className="wrap">
        <p className="with-icon">
          <Icon name="alert" />
          {countText(count)} reported. {report.decision} is only about what changed, so review{" "}
          {count === 1 ? "this" : "these"} too.
        </p>
        <a href="#known-vulnerabilities">See details</a>
      </div>
    </div>
  );
}

function emptyText(report: DependencyReport): string {
  const version = report.dependency.new;
  switch (report.advisory_lookup?.status) {
    case "complete":
      return `OSV lists no known vulnerabilities for version ${version}. New ones can still be reported later.`;
    case "partial":
      return "OSV returned incomplete results. Vulnerabilities may be missing here.";
    case "unavailable":
      return "OSV could not be reached. Known vulnerabilities were not checked.";
    default:
      return "Known vulnerabilities were not checked for this scan.";
  }
}

export function KnownVulnerabilities({ report }: { report: DependencyReport }) {
  const lookup = report.advisory_lookup;
  const advisories = lookup?.advisories ?? [];
  return (
    <section id="known-vulnerabilities" className="ruled" aria-label="Known vulnerabilities">
      <h2>Known vulnerabilities</h2>
      <p className="muted section-lead">
        Public advisories for version {report.dependency.new}. CVSS rates each vulnerability from 0
        to 10. It is separate from the behavior risk score and does not change the verdict.
      </p>
      {advisories.length > 0 && (
        <ul className="advisories">
          {advisories.map((advisory) => (
            <li key={advisory.advisory_id}>
              <p className="advisory-head">
                <a href={safeUrl(advisory.reference_url)} target="_blank" rel="noreferrer">
                  <code>{advisory.advisory_id}</code>
                </a>
                {advisory.cve_ids.map((id) => (
                  <code key={id}>{id}</code>
                ))}
              </p>
              {advisory.cvss.length === 0 ? (
                <p className="muted">No severity score is available.</p>
              ) : (
                advisory.cvss.map((severity) => (
                  <div key={severity.vector} className="cvss">
                    <strong>
                      CVSS {severity.version}: {severity.score.toFixed(1)}/10{" "}
                      {cvssRating(severity)}
                    </strong>
                    <code>{severity.vector}</code>
                  </div>
                ))
              )}
            </li>
          ))}
        </ul>
      )}
      {(advisories.length === 0 || lookup?.status !== "complete") && (
        <p
          className={
            lookup?.status === "complete" ? "advisory-state" : "advisory-state with-icon warn-icon"
          }
        >
          {lookup?.status !== "complete" && <Icon name="alert" />}
          {emptyText(report)}
        </p>
      )}
    </section>
  );
}
