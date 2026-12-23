import { useId, useState } from "react";
import type { SecurityMapping } from "../api/types";
import { safeUrl } from "../lib/advisories";

const STATUS = { implemented: "Implemented", partial: "Partial support" } as const;

const SIGNALS: Record<string, string> = {
  introduced_behavior: "New behavior found",
  changed_provenance: "Repository or maintainer changed",
  dependency_delta: "Version change recorded",
  policy_decision: "Verdict recorded",
  template_action: "Action suggested",
  verified_artifact_digest: "Package checksums verified",
  exact_version_advisory_match: "Known vulnerability matched",
};

function StandardRow({ mapping }: { mapping: SecurityMapping }) {
  const [open, setOpen] = useState(false);
  const id = useId();
  const evidence = mapping.evidence ?? [];
  return (
    <li>
      <div className="standard-row">
        <code>{mapping.identifier}</code>
        <span className="standard-title">{mapping.title}</span>
        <span className="standard-status muted">{STATUS[mapping.status] ?? mapping.status}</span>
        <button
          type="button"
          className="button small"
          aria-expanded={open}
          aria-controls={id}
          aria-label={`Details: ${mapping.identifier}`}
          onClick={() => setOpen(!open)}
        >
          Details
        </button>
      </div>
      <div id={id} className="standard-details" hidden={!open}>
        <p>{mapping.justification}</p>
        <p className="muted">
          Based on:{" "}
          {mapping.supporting_signals
            .map((signal) => SIGNALS[signal] ?? signal.replaceAll("_", " "))
            .join("; ")}
        </p>
        {evidence.length > 0 && (
          <p>
            <code>
              {evidence
                .map((item) => (item.line === null ? item.path : `${item.path}:${item.line}`))
                .join(", ")}
            </code>
          </p>
        )}
        <p>
          <a href={safeUrl(mapping.reference_url)} target="_blank" rel="noreferrer">
            Read the official document
          </a>
        </p>
      </div>
    </li>
  );
}

function Group({ title, mappings }: { title: string; mappings: SecurityMapping[] }) {
  if (mappings.length === 0) return null;
  return (
    <>
      <h3 className="framework">{title}</h3>
      <ul className="standards">
        {mappings.map((mapping) => (
          <StandardRow key={mapping.identifier} mapping={mapping} />
        ))}
      </ul>
    </>
  );
}

export function SecurityStandards({ mappings }: { mappings: SecurityMapping[] }) {
  const frameworks = [...new Set(mappings.map((item) => item.framework))];
  return (
    <section id="standards" className="ruled" aria-label="Security standards">
      <h2>Security standards</h2>
      <p className="muted section-lead">
        Published guidance that this report relates to. This is not a certification or a compliance
        result.
      </p>
      {frameworks.map((framework) => (
        <Group
          key={framework}
          title={framework}
          mappings={mappings.filter((item) => item.framework === framework)}
        />
      ))}
    </section>
  );
}
