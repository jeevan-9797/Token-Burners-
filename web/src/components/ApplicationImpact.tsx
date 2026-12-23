import { useId, useState } from "react";
import type { ApplicationCallPath, DependencyReport } from "../api/types";
import { whyItMatters } from "../lib/presentation";
import { Icon } from "./Icon";

const PATH_LIMIT = 20;
const place = ({ path, line }: { path: string; line: number }) => `${path}:${line}`;

const STATUS = {
  confirmed_static: {
    icon: "WARN",
    tone: "warn-icon",
    title: "Your code reaches the new behavior",
    text: "ChainProof found a route in the source code. It did not run your application.",
  },
  install: {
    icon: "WARN",
    tone: "warn-icon",
    title: "It can run during installation",
    text: "The new script can run when the package is installed, even if your code never uses it.",
  },
  no_detected_path: {
    icon: "none",
    tone: "",
    title: "No path found from your code",
    text: "The supported checks found no route to new risky behavior. This does not prove the update is safe.",
  },
  unknown: {
    icon: "alert",
    tone: "warn-icon",
    title: "Reach is unknown",
    text: "Some code could not be read or resolved, so a path cannot be ruled in or out. Review it yourself.",
  },
} as const;

function functionName({ affected_function: name }: ApplicationCallPath): string {
  if (name === "<module>") return "code that runs on import";
  return name === "default" ? "default export" : `${name}()`;
}

function CallPath({ path, report }: { path: ApplicationCallPath; report: DependencyReport }) {
  const [step, setStep] = useState(2);
  const id = useId();
  const evidence = report.evidence.filter(
    (item) => item.path === path.affected.path && item.line === path.affected.line,
  );
  const target = functionName(path);
  const name = `${report.dependency.package} ${report.dependency.new}`;
  const steps = [
    {
      label: "Your code",
      value: place(path.consumer),
      detail: `Open ${path.consumer.path} at line ${path.consumer.line}. ${
        path.kind === "import"
          ? "It imports the package there."
          : "It calls the package there."
      } The report keeps only the file and line, not your source code.`,
    },
    {
      label: path.kind === "import" ? "Loads in the package" : "Calls in the package",
      value: target,
      detail: `In ${name}, this leads to ${target} in ${path.affected.path}.`,
    },
    {
      label: "New behavior",
      value: evidence.map((item) => item.message).join(", ") || "Finding not listed",
      detail: evidence.length > 0
        ? `${place(path.affected)}. ${[...new Set(evidence.map(whyItMatters))].join(" ")}`
        : `${place(path.affected)}. The report has no matching evidence for this step.`,
    },
  ];
  return (
    <div className="call-path">
      <ol className="flow" aria-label="Call path">
        {steps.map(({ label, value }, index) => (
          <li key={index}>
            {index > 0 && <Icon name="arrow" />}
            <button
              type="button"
              aria-pressed={step === index}
              aria-controls={id}
              onClick={() => setStep(index)}
            >
              <span>{label}</span>
              <code>{value}</code>
            </button>
          </li>
        ))}
      </ol>
      <p id={id} className="flow-detail" aria-live="polite">
        {steps[step]!.detail}
      </p>
    </div>
  );
}

export function ApplicationImpact({ report }: { report: DependencyReport }) {
  const [selected, setSelected] = useState(0);
  const reach = report.application_reachability;
  if (!reach) {
    return (
      <section id="reach" className="ruled" aria-label="Reach in your application">
        <h2>Reach in your application</h2>
        <p className="with-icon warn-icon reach-missing">
          <Icon name="alert" /> This report does not include an application result.
        </p>
      </section>
    );
  }
  const { paths, status, coverage } = reach;
  const { icon, tone, title, text } = STATUS[status];
  const files = [...new Set(paths.map((path) => path.consumer.path))];
  const functions = [...new Set(paths.map(functionName))];
  const path = paths[selected];

  return (
    <section id="reach" className="ruled reach" aria-label="Reach in your application">
      <h2>Reach in your application</h2>
      <div className={`reach-status ${status}`}>
        <p className={`with-icon ${tone}`}>
          <Icon name={icon} />
          <strong>{title}</strong>
        </p>
        <p>{text}</p>
      </div>

      {paths.length > 1 && (
        <div className="path-list" role="group" aria-label="Paths found">
          {paths.map((item, index) => (
            <button
              key={index}
              type="button"
              className="button small"
              aria-pressed={index === selected}
              onClick={() => setSelected(index)}
            >
              Path {index + 1}: {place(item.affected)}
            </button>
          ))}
        </div>
      )}
      {path && <CallPath key={selected} path={path} report={report} />}
      {paths.length === PATH_LIMIT && (
        <p className="muted">Showing the first {PATH_LIMIT} paths. There may be more.</p>
      )}

      <dl className="facts">
        {files.length > 0 && (
          <div>
            <dt>Your affected files</dt>
            <dd>{files.map((file) => <code key={file}>{file}</code>)}</dd>
          </div>
        )}
        {functions.length > 0 && (
          <div>
            <dt>Package functions reached</dt>
            <dd>{functions.map((name) => <code key={name}>{name}</code>)}</dd>
          </div>
        )}
        <div>
          <dt>Application coverage</dt>
          <dd>
            {coverage === "complete"
              ? "Complete for the supported checks"
              : "Partial, some code could not be read or resolved"}
          </dd>
        </div>
      </dl>
    </section>
  );
}
