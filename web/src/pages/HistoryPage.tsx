import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { listScans, type ApiError } from "../api/client";
import type { Decision, ScanReport } from "../api/types";
import { Icon } from "../components/Icon";
import { advisoryCount, countText } from "../lib/advisories";
import { Loading } from "../components/ScanStates";
import { ecosystemName, sourceLabel } from "../lib/presentation";
import { errorText } from "../lib/report";
import { useTitle } from "../lib/useTitle";

const LIMIT = 50;
const FILTER_NAMES = { BLOCK: "Blocked", WARN: "Warned", ALLOW: "Allowed" } as const;

function Row({ scan }: { scan: ScanReport }) {
  const [first, ...rest] = scan.dependencies;
  const only = first && rest.length === 0 ? first : null;
  return (
    <tr>
      <td data-label="Package">
        <Link className="row-link" to={`/scans/${encodeURIComponent(scan.scan_id)}`}>
          <code>{first ? first.dependency.package : "No updates"}</code>
          {rest.length > 0 && ` +${rest.length} more`}
        </Link>
      </td>
      <td data-label="Ecosystem" className="muted">
        {first ? ecosystemName[first.dependency.ecosystem] : "–"}
      </td>
      <td data-label="Versions">
        <code>
          {only ? `${only.dependency.old ?? "new"} → ${only.dependency.new}` : "–"}
        </code>
      </td>
      <td data-label="Source" className="muted">
        {sourceLabel(scan)}
      </td>
      <td data-label="Verdict">
        <span className={`verdict-tag ${scan.decision}`}>
          <Icon name={scan.decision} />
          {scan.decision}
        </span>
        {advisoryCount(scan) > 0 && (
          <span className="history-advisories">
            {countText(advisoryCount(scan))}
          </span>
        )}
      </td>
      <td data-label="Behavior risk" className="score">
        <code>{only ? `${only.score}/100` : "–"}</code>
      </td>
    </tr>
  );
}

export function HistoryPage() {
  useTitle("History");
  const [scans, setScans] = useState<ScanReport[] | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [attempt, setAttempt] = useState(0);
  const [verdict, setVerdict] = useState<Decision | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    setScans(null);
    setError(null);
    listScans(LIMIT, controller.signal).then(setScans, (reason: ApiError) => {
      if (!controller.signal.aborted) setError(reason);
    });
    return () => controller.abort();
  }, [attempt]);

  if (!scans && !error) return <Loading title="Loading history…" />;

  return (
    <main className="wrap page">
      <h1 className="display">History</h1>
      {error && (
        <section className="notice" role="alert">
          <p className="with-icon error-icon">
            <Icon name="alert" />
            History could not be loaded. {errorText(error)}
          </p>
          <div>
            <button type="button" className="button primary" onClick={() => setAttempt(attempt + 1)}>
              Retry
            </button>
          </div>
        </section>
      )}
      {scans?.length === 0 && (
        <div className="empty-history">
          <p className="lead">No scans yet</p>
          <Link to="/">New scan</Link>
        </div>
      )}
      {scans && scans.length > 0 && (
        <>
          <div className="filters" role="group" aria-label="Filter by verdict">
            {([null, "BLOCK", "WARN", "ALLOW"] as const).map((value) => {
              const count = value ? scans.filter((scan) => scan.decision === value).length : scans.length;
              return (
                <button
                  key={value ?? "all"}
                  type="button"
                  className="button"
                  aria-pressed={verdict === value}
                  disabled={count === 0}
                  onClick={() => setVerdict(value)}
                >
                  {value ? FILTER_NAMES[value] : "All"} <span>{count}</span>
                </button>
              );
            })}
          </div>
          <table className="history">
            <thead>
              <tr>
                <th scope="col">Package</th>
                <th scope="col">Ecosystem</th>
                <th scope="col">Versions</th>
                <th scope="col">Source</th>
                <th scope="col">Verdict</th>
                <th scope="col" className="score">
                  Behavior risk
                </th>
              </tr>
            </thead>
            <tbody>
              {scans.filter((scan) => !verdict || scan.decision === verdict).map((scan) => (
                <Row key={scan.scan_id} scan={scan} />
              ))}
            </tbody>
          </table>
          {scans.length === LIMIT && <p className="note">Showing the latest {LIMIT} scans.</p>}
        </>
      )}
    </main>
  );
}
