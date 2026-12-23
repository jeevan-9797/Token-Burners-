import type { Artifact, DependencyReport } from "../api/types";
import { Icon } from "./Icon";

const CHECKED_AGAINST: Record<string, string> = {
  registry: "Registry checksum",
  lockfile: "Lockfile checksum",
};

function role({ version }: Artifact, { dependency }: DependencyReport): string {
  if (version === dependency.new) return "New version";
  if (version === dependency.old) return "Old version";
  return "Version";
}

/** Download checks for registry scans. Prepared demos have no downloaded files to verify. */
export function ArtifactIntegrity({ report }: { report: DependencyReport }) {
  const artifacts = report.artifacts ?? [];
  return (
    <section id="integrity" className="ruled" aria-label="Package file integrity">
      <h2>Package file integrity</h2>
      {artifacts.length === 0 ? (
        <p className="with-icon warn-icon artifact-missing">
          <Icon name="alert" /> The report has no integrity details for this package.
        </p>
      ) : (
        <ul className="artifacts">
          {artifacts.map((artifact) => {
            // The contract only allows "verified". Never assume it for anything else.
            const verified = artifact.integrity === "verified";
            return (
              <li key={`${artifact.version}:${artifact.sha256}`}>
                <p className="artifact-head">
                  <span className="muted">{role(artifact, report)}</span>
                  <code>{artifact.version}</code>
                  <span className={`with-icon ${verified ? "ok-icon" : "error-icon"}`}>
                    <Icon name={verified ? "ALLOW" : "alert"} />
                    {verified ? "Checksum verified" : "Checksum not verified"}
                  </span>
                </p>
                <dl className="artifact-facts">
                  <div>
                    <dt>Checked against</dt>
                    <dd>
                      {artifact.verified_against
                        .map((source) => CHECKED_AGAINST[source] ?? source)
                        .join(", ") || "Not reported"}
                    </dd>
                  </div>
                  <div>
                    <dt>Downloaded from</dt>
                    <dd>
                      <code>{artifact.source}</code>
                    </dd>
                  </div>
                  <div className="digest">
                    <dt>SHA-256</dt>
                    <dd>
                      <code>{artifact.sha256}</code>
                    </dd>
                  </div>
                </dl>
              </li>
            );
          })}
        </ul>
      )}
      <p className="artifact-note muted">
        A verified checksum means the file matches the published one. It does not mean the
        publisher or the code is safe.
      </p>
    </section>
  );
}
