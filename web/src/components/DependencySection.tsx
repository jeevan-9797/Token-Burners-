import { useId, useState } from "react";
import type { DependencyReport, Evidence, FactorKey } from "../api/types";
import { changeTag, headline, packageLine, whyItMatters } from "../lib/presentation";
import { actionText, evidenceChain, evidenceTitle, reasonText, scoreBreakdown } from "../lib/report";
import { ApplicationImpact } from "./ApplicationImpact";
import { ArtifactIntegrity } from "./ArtifactIntegrity";
import { Icon } from "./Icon";
import { KnownVulnerabilities } from "./KnownVulnerabilities";
import { SecurityStandards } from "./SecurityStandards";

function EvidenceRow({ item }: { item: Evidence }) {
  const [open, setOpen] = useState(false);
  const id = useId();
  const location = item.line === null ? item.path : `${item.path}:${item.line}`;
  return (
    <li>
      <div className="evidence-row">
        <code className="evidence-file">{location}</code>
        <span className="evidence-title sentence">{evidenceTitle(item)}</span>
        <code className="evidence-tag muted">{changeTag(item)}</code>
        <button
          type="button"
          className="button small"
          aria-expanded={open}
          aria-controls={id}
          aria-label={`Why it matters: ${location}`}
          onClick={() => setOpen(!open)}
        >
          Why it matters
        </button>
      </div>
      <p id={id} className="evidence-why" hidden={!open}>
        {whyItMatters(item)}
      </p>
    </li>
  );
}

function Chain({ nodes }: { nodes: string[] }) {
  return (
    <ol className="chain">
      {nodes.map((node, index) => (
        <li key={index}>
          {index > 0 && <Icon name="arrow" />}
          <code>{node}</code>
        </li>
      ))}
    </ol>
  );
}

const FACTOR_HELP: Record<FactorKey, string> = {
  C: "Capability, up to 35 points: what the new version can do that the old one could not.",
  R: "Reachability, up to 20 points: whether that code can run on install, on import or from your app.",
  E: "Exposure, up to 10 points: whether it affects production or only development.",
  P: "Provenance, up to 25 points: whether the maintainer or source repository changed.",
  O: "Obfuscation, up to 10 points: whether the new code hides content by encoding it.",
};

/** One package. `showIdentity` repeats its name and verdict when a scan has several. */
export function DependencySection({
  report,
  showIdentity,
  fromRegistry,
  application = false,
}: {
  report: DependencyReport;
  showIdentity: boolean;
  fromRegistry: boolean;
  /** True for application scans, so a missing result is stated instead of hidden. */
  application?: boolean;
}) {
  const Heading = showIdentity ? "h2" : "h1";
  const breakdown = scoreBreakdown(report);
  const chains = report.evidence.map(evidenceChain).filter((nodes) => nodes !== null);
  // Findings with a path come first because they explain how the code can run.
  const evidence = [...report.evidence].sort(
    (a, b) => Number(!evidenceChain(a)) - Number(!evidenceChain(b)),
  );
  const action = actionText(report);
  const [factor, setFactor] = useState<FactorKey>(
    () => breakdown.reduce((top, item) => (item.points > top.points ? item : top)).key,
  );

  return (
    <article className="dependency">
      <section id="summary" className="summary">
        {showIdentity && (
          <p className="identity">
            <span className={`verdict-tag ${report.decision}`}>
              <Icon name={report.decision} />
              {report.decision}
            </span>
            <code>
              {packageLine(report)}, {report.score}/100
            </code>
          </p>
        )}
        <Heading className="headline">{headline(report)}</Heading>
        {action && <p className="lead">{action}</p>}
      </section>

      {report.coverage === "partial" && showIdentity && (
        <p className="with-icon warn-icon">
          <Icon name="alert" /> Some checks could not be completed.
        </p>
      )}

      {application && <ApplicationImpact report={report} />}

      {chains.length > 0 && (
        <section className="ruled" aria-label="How the new code can run">
          {chains.map((nodes, index) => (
            <Chain key={index} nodes={nodes} />
          ))}
        </section>
      )}

      <section id="evidence" aria-label="Evidence">
        <h2>Evidence</h2>
        {evidence.length > 0 ? (
          <ul className="evidence">
            {evidence.map((item, index) => (
              <EvidenceRow key={index} item={item} />
            ))}
          </ul>
        ) : (
          <p className="evidence empty muted">No evidence to review.</p>
        )}
      </section>

      <section id="score" className="ruled" aria-label="Behavior risk score">
        <h2 className="score-title">
          Behavior risk score <code>{report.score}/100</code>
        </h2>
        <p className="muted score-help">
          ChainProof's own score for what changed in this update. The score and policy rules decide
          the verdict.
        </p>
        <div className="bar" aria-hidden="true">
          {breakdown.map(({ key, points }) => (
            points > 0 && (
              <button
                key={key}
                type="button"
                tabIndex={-1}
                className={`segment-${key} ${factor === key ? "active" : ""}`}
                style={{ width: `${points}%` }}
                onClick={() => setFactor(key)}
              >
                {points}
              </button>
            )
          ))}
        </div>
        <ul className="legend">
          {breakdown.map(({ key, label, points }) => (
            <li key={key} className={points === 0 ? "muted" : undefined}>
              <button type="button" aria-pressed={factor === key} onClick={() => setFactor(key)}>
                <span className={`swatch segment-${key}`} aria-hidden="true" />
                {label} <code>{points}</code>
              </button>
            </li>
          ))}
        </ul>
        <p className="factor-help" aria-live="polite">
          {FACTOR_HELP[factor]}
        </p>
        <dl className="facts">
          {report.reasons.length > 0 && (
            <div>
              <dt>Why this verdict</dt>
              <dd>{report.reasons.map(reasonText).join("; ")}</dd>
            </div>
          )}
          <div>
            <dt>Coverage</dt>
            <dd className="sentence">{report.coverage}</dd>
          </div>
          <div>
            <dt>Reachability</dt>
            <dd className="sentence">
              {report.reachability === "none" ? "No path found" : report.reachability}
            </dd>
          </div>
        </dl>
      </section>

      {(fromRegistry || report.advisory_lookup) && <KnownVulnerabilities report={report} />}

      {(fromRegistry || report.artifacts) && <ArtifactIntegrity report={report} />}

      {report.security_mappings && report.security_mappings.length > 0 && (
        <SecurityStandards mappings={report.security_mappings} />
      )}
    </article>
  );
}
