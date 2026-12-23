import { useEffect, useState } from "react";
import type { ApiError } from "../api/client";
import { errorText } from "../lib/report";
import { Icon } from "./Icon";

function Elapsed() {
  const [seconds, setSeconds] = useState(0);
  useEffect(() => {
    const started = performance.now();
    const timer = window.setInterval(
      () => setSeconds((performance.now() - started) / 1000),
      100,
    );
    return () => window.clearInterval(timer);
  }, []);
  return (
    <p className="elapsed" aria-hidden="true">
      {seconds.toFixed(1)}
      <span>s</span>
    </p>
  );
}

/** `steps` explains what a scan does. The server reports only the final result, not live progress. */
export function Loading({
  label,
  title = "Comparing versions…",
  steps,
  onCancel,
}: {
  label?: string;
  title?: string;
  steps?: string[];
  onCancel?: () => void;
}) {
  if (!label) {
    return (
      <main className="wrap page">
        <div role="status">
          <h1 className="headline">{title}</h1>
        </div>
        <div className="progress" aria-hidden="true" />
      </main>
    );
  }
  return (
    <main className="signal scanning">
      <div className="wrap">
        <div>
          <p className="scanning-label">
            <code>{label}</code>
          </p>
          <div role="status">
            <h1 className="display">{title}</h1>
          </div>
          <div className="progress" aria-hidden="true" />
          {onCancel && (
            <div className="scanning-cancel">
              <button type="button" className="button" onClick={onCancel}>
                Cancel
              </button>
              <p>Leaving this screen may still allow the scan to finish in History.</p>
            </div>
          )}
        </div>
        <div className="scanning-side">
          <Elapsed />
          {steps && (
            <>
              <p>What this scan does</p>
              <ul>
                {steps.map((step) => (
                  <li key={step}>{step}</li>
                ))}
              </ul>
            </>
          )}
        </div>
      </div>
    </main>
  );
}

export function ScanFailed({
  label,
  error,
  onRetry,
  onBack,
}: {
  label?: string;
  error: ApiError;
  onRetry: () => void;
  onBack?: () => void;
}) {
  return (
    <main className="wrap page">
      {label && (
        <p>
          <code>{label}</code>
        </p>
      )}
      <div role="alert">
        <h1 className="headline with-icon error-icon">
          <Icon name="alert" />
          The scan could not be completed. This is not an ALLOW.
        </h1>
        <p className="lead">{errorText(error)}</p>
      </div>
      <div className="actions">
        <button type="button" className="button primary" onClick={onRetry}>
          Retry
        </button>
        {onBack && (
          <button type="button" className="button" onClick={onBack}>
            Back to scan options
          </button>
        )}
      </div>
    </main>
  );
}
