import { useCallback, useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { ApiError, downloadAuthenticatedReport, downloadUrl, getScan, runDemoScan } from "../api/client";
import { hosted } from "../api/session";
import type { DependencyReport, ScanReport } from "../api/types";
import { DependencySection } from "../components/DependencySection";
import { Icon } from "../components/Icon";
import { AdvisoryNotice } from "../components/KnownVulnerabilities";
import { ReportIndex, type IndexItem } from "../components/ReportIndex";
import { Loading, ScanFailed } from "../components/ScanStates";
import { ScoreRuler, scoreZone } from "../components/ScoreRuler";
import { applicationSource, isDemo, packageLine, sourceLabel } from "../lib/presentation";
import { errorText } from "../lib/report";
import { useTitle } from "../lib/useTitle";
import { useScan } from "../lib/useScan";

function indexItems(report: ScanReport, item: DependencyReport): IndexItem[] {
  const registry = report.source_mode === "registry";
  const sections: [boolean, string, string][] = [
    [true, "summary", "Summary"],
    [Boolean(report.application_source), "reach", "Reach"],
    [true, "evidence", "Evidence"],
    [true, "score", "Score"],
    [registry || Boolean(item.advisory_lookup), "known-vulnerabilities", "Vulnerabilities"],
    [registry || Boolean(item.artifacts), "integrity", "File integrity"],
    [Boolean(item.security_mappings?.length), "standards", "Standards"],
  ];
  return sections.filter(([shown]) => shown).map(([, id, label]) => ({ id, label }));
}

export function ReportPage() {
  const { scanId = "" } = useParams();
  // Keyed so one scan's report can never stay on screen for another scan.
  return <Report key={scanId} scanId={scanId} />;
}

function Report({ scanId }: { scanId: string }) {
  const [report, setReport] = useState<ScanReport | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [attempt, setAttempt] = useState(0);
  const [downloadError, setDownloadError] = useState("");
  const { state, start, cancel } = useScan();
  useTitle(report ? `${report.decision} report` : "Report");

  useEffect(() => {
    const controller = new AbortController();
    setReport(null);
    setError(null);
    getScan(scanId, controller.signal).then(setReport, (reason: ApiError) => {
      if (!controller.signal.aborted) setError(reason);
    });
    return () => controller.abort();
  }, [scanId, attempt]);

  const runFixed = useCallback(
    () => start("Demo case: hook_fixed", (signal) => runDemoScan("hook_fixed", signal)),
    [start],
  );

  if (state.status === "running") return <Loading label={state.label} onCancel={cancel} />;
  if (state.status === "failed") {
    return (
      <ScanFailed label={state.label} error={state.error} onRetry={runFixed} onBack={cancel} />
    );
  }
  if (error?.code === "SCAN_NOT_FOUND") {
    return (
      <main className="wrap page">
        <h1 className="display">Report not found</h1>
        <p className="lead">The requested scan report is not available.</p>
        <p>
          <Link to="/history">Go to History</Link>
        </p>
      </main>
    );
  }
  if (error) {
    return (
      <main className="wrap page">
        <div role="alert">
          <h1 className="headline with-icon error-icon">
            <Icon name="alert" />
            The report could not be loaded. No verdict is shown.
          </h1>
          <p className="lead">{errorText(error)}</p>
        </div>
        <div>
          <button type="button" className="button primary" onClick={() => setAttempt(attempt + 1)}>
            Retry
          </button>
        </div>
      </main>
    );
  }
  if (!report) return <Loading title="Loading report…" />;

  const { dependencies } = report;
  const single = dependencies.length === 1 ? dependencies[0] : null;
  const partial =
    report.coverage === "partial" || dependencies.some((item) => item.coverage === "partial");

  return (
    <>
      <div className={`band verdict-band ${report.decision}`}>
        <div className="wrap">
          <p className="verdict">
            <Icon name={report.decision} />
            {report.decision}
          </p>
          <div className="band-facts">
          <code className="band-package">
            {single ? packageLine(single) : `${dependencies.length} dependency updates`}
          </code>
          {single && (
            <span className="band-score">
              Behavior risk <code>{single.score}/100</code>
            </span>
          )}
          </div>
          {single && <ScoreRuler score={single.score} />}
          {single && scoreZone(single.score) !== report.decision && (
            <p className="band-rule">The score alone would be lower. A review rule raised this result.</p>
          )}
        </div>
      </div>
      {partial && (
        <div className="band band-notice">
          <p className="wrap with-icon warn-icon">
            <Icon name="alert" />
            Partial coverage: some checks could not be completed.
          </p>
        </div>
      )}
      <AdvisoryNotice report={report} />
      <main className={`wrap page ${single ? "report" : ""}`}>
        {single && <ReportIndex items={indexItems(report, single)} />}
        <div className="report-body">
        <p className="source">
          <span className="source-tag">{sourceLabel(report)}</span>
          {isDemo(report) && <span className="muted">Prepared example, not a real package.</span>}
          {report.application_source && (
            <span className="muted">{applicationSource(report.application_source)}</span>
          )}
        </p>

        {dependencies.length === 0 && (
          <h1 className="headline">No dependency updates were found.</h1>
        )}
        {dependencies.length > 1 && (
          <h1 className="headline">The strictest package result sets the overall verdict.</h1>
        )}
        {dependencies.map((item) => (
          <DependencySection
            key={`${item.dependency.package_id}:${item.dependency.install_path}`}
            report={item}
            showIdentity={!single}
            fromRegistry={report.source_mode === "registry"}
            application={Boolean(report.application_source)}
          />
        ))}

        {isDemo(report) && report.case_id === "hook" && (
          <section className="ruled">
            <button type="button" className="button primary large" onClick={runFixed}>
              Scan the corrected version
            </button>
          </section>
        )}

        <section className="exports" aria-label="Downloads">
          {([["report.json", "JSON"], ["report.sarif", "SARIF"], ["comment.md", "PR comment"]] as const)
            .map(([file, label]) => hosted ? (
              <button className="button small" type="button" key={file} onClick={() => {
                setDownloadError("");
                void downloadAuthenticatedReport(scanId, file).catch(() => {
                  setDownloadError("The report could not be downloaded. Try again or sign in.");
                });
              }}>{label}</button>
            ) : <a key={file} href={downloadUrl(scanId, file)}>{label}</a>)}
          {downloadError && <p role="alert">{downloadError}</p>}
        </section>
        <footer className="note">
          Behavior risk (0–100) ranks review priority. It is not the probability of malware, and it is
          not a CVSS score.
        </footer>
        </div>
      </main>
    </>
  );
}
