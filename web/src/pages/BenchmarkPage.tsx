import { useState } from "react";
import data from "../../../benchmarks/risk_model_results.json";
import type { FactorKey } from "../api/types";
import { useTitle } from "../lib/useTitle";

const percent = (value: number) => `${Number((value * 100).toFixed(2))}%`;
const signed = (value: number) => (value > 0 ? `+${value.toFixed(2)}` : value.toFixed(2));

const detection = data.capability_detection;
const review = data.policy_review;

const ROWS: [string, string | number, string | number][] = [
  ["Risky cases caught", detection.confusion.tp, review.confusion.tp],
  ["Risky cases missed", detection.confusion.fn, review.confusion.fn],
  ["False alarms", detection.confusion.fp, review.confusion.fp],
  ["Harmless cases left alone", detection.confusion.tn, review.confusion.tn],
  ["Precision", percent(detection.precision), percent(review.precision)],
  ["Recall", percent(detection.recall), percent(review.recall)],
  ["F1", percent(detection.f1), percent(review.f1)],
];

const FACTORS: [FactorKey, string][] = [
  ["C", "Capability"],
  ["P", "Provenance"],
  ["R", "Reachability"],
  ["O", "Obfuscation"],
  ["E", "Exposure"],
];

function transitions(factor: FactorKey): string {
  const { perturbations } = data.weight_sensitivity[factor];
  const changes = Object.values(perturbations).flatMap((item) =>
    Object.entries(item.decision_transitions as Record<string, number>),
  );
  return changes.map(([name, count]) => `${count} ${name.replace("->", " → ")}`).join(", ") || "None";
}

function missReason(item: (typeof data.cases)[number]): string {
  const missed = item.expected_capabilities.filter(
    (name) => !(item.observed_capabilities as string[]).includes(name),
  );
  const parts = [];
  if (missed.length > 0) parts.push(`did not detect: ${missed.join(", ")}`);
  if (item.expected_review && !item.observed_review) {
    parts.push(`gave ${item.report.decision} at ${item.report.score}/100, but a person should review it`);
  }
  return parts.join("; ");
}

type Outcome = "caught" | "missed" | "clear" | "false-alarm";
const OUTCOMES: Record<Outcome, string> = {
  caught: "Needed a review, and got one",
  missed: "Needed a review, but was missed",
  clear: "Harmless, and left alone",
  "false-alarm": "Harmless, but flagged",
};

function outcome({ expected_review, observed_review }: (typeof data.cases)[number]): Outcome {
  if (expected_review) return observed_review ? "caught" : "missed";
  return observed_review ? "false-alarm" : "clear";
}

const ORDER = Object.keys(OUTCOMES);
const CASES = [...data.cases].sort(
  (a, b) => ORDER.indexOf(outcome(a)) - ORDER.indexOf(outcome(b)),
);

/** Every benchmark case as one square. Pick one to see what happened. */
function CaseField() {
  const [index, setIndex] = useState(() => CASES.findIndex((item) => outcome(item) === "missed"));
  const item = CASES[index]!;
  return (
    <div className="case-field">
      <div role="group" aria-label="Benchmark cases">
        {CASES.map((entry, position) => (
          <button
            key={entry.id}
            type="button"
            className={outcome(entry)}
            aria-label={`${entry.id}: ${OUTCOMES[outcome(entry)]}`}
            aria-pressed={position === index}
            onClick={() => setIndex(position)}
            onPointerEnter={() => setIndex(position)}
          />
        ))}
      </div>
      <p aria-live="polite">
        <strong>{OUTCOMES[outcome(item)]}</strong>
        <span>
          Case {item.id.replaceAll("-", " ")}, scored {item.report.score} of 100
        </span>
      </p>
      <ul>
        {(["caught", "missed", "clear"] as const).map((kind) => (
          <li key={kind}>
            <i className={kind} aria-hidden="true" />
            {CASES.filter((entry) => outcome(entry) === kind).length}{" "}
            {{ caught: "caught", missed: "missed", clear: "left alone" }[kind]}
          </li>
        ))}
      </ul>
    </div>
  );
}

/** Displays the same committed results that the backend reproducibility test checks. */
export function BenchmarkPage() {
  useTitle("Benchmark");
  return (
    <main className="wrap page">
      <h1 className="display">Benchmark</h1>
      <section className="benchmark-top">
        <CaseField />
        <div>
        <p className="headline">
          ChainProof caught {review.confusion.tp} of {review.positive_labels} updates that needed a
          human review.
        </p>
        <p className="lead">
          Measured on {data.dataset.sample_count} small examples written by our team. This is not
          real-world malware accuracy.
        </p>
        </div>
      </section>

      <section aria-label="Results">
        <h2>Results</h2>
        <table className="data-table">
          <thead>
            <tr>
              <th scope="col">Measure</th>
              <th scope="col" className="number">
                Finding risky behavior
              </th>
              <th scope="col" className="number">
                Asking for review
              </th>
            </tr>
          </thead>
          <tbody>
            {ROWS.map(([label, first, second]) => (
              <tr key={label}>
                <th scope="row">{label}</th>
                <td className="number">
                  <code>{first}</code>
                </td>
                <td className="number">
                  <code>{second}</code>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      <section className="ruled" aria-label="What it missed">
        <h2>What it missed</h2>
        <ul className="plain-list">
          {data.cases.map((item) => {
            const reason = missReason(item);
            return reason ? (
              <li key={item.id}>
                <code>{item.id}</code>: {reason}
              </li>
            ) : null;
          })}
        </ul>
      </section>

      <section aria-label="How sensitive the score is">
        <h2>How sensitive the score is</h2>
        <p className="muted section-lead">
          Average score change when one factor is lowered or raised by 20 points.
        </p>
        <table className="data-table">
          <thead>
            <tr>
              <th scope="col">Factor</th>
              <th scope="col">Weight</th>
              <th scope="col" className="number">
                −20
              </th>
              <th scope="col" className="number">
                +20
              </th>
              <th scope="col">Verdicts changed</th>
            </tr>
          </thead>
          <tbody>
            {FACTORS.map(([key, label]) => {
              const { weight_percent, perturbations } = data.weight_sensitivity[key];
              return (
                <tr key={key}>
                  <th scope="row">{label}</th>
                  <td>
                    <code>{weight_percent}%</code>
                  </td>
                  <td className="number">
                    <code>{signed(perturbations["-20"].average_score_delta)}</code>
                  </td>
                  <td className="number">
                    <code>{signed(perturbations["20"].average_score_delta)}</code>
                  </td>
                  <td>{transitions(key)}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </section>

      <footer className="note">
        Saved results from dataset <code>{data.dataset.dataset}</code> in{" "}
        <code>benchmarks/risk_model_results.json</code>. Average analysis time was{" "}
        {data.timing.average_scan_ms.toFixed(0)} ms per example, without downloads or Docker
        startup. Examples cover npm and PyPI and never ran any package code.
      </footer>
    </main>
  );
}
