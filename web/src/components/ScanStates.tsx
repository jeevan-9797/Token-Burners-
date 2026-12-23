import type { ApiError } from "../api/client";
import { errorText } from "../lib/report";
import { Icon } from "./Icon";

export function Loading({
  label,
  title = "Comparing versions…",
  onCancel,
}: {
  label?: string;
  title?: string;
  onCancel?: () => void;
}) {
  return (
    <>
      {label && (
        <div className="band band-neutral">
          <div className="wrap">
            <code>{label}</code>
            <span className="muted">In progress</span>
          </div>
        </div>
      )}
      <main className="wrap page">
        <div role="status">
          <h1 className="headline">{title}</h1>
        </div>
        <div className="progress" aria-hidden="true" />
        {onCancel && (
          <div>
            <p className="muted">Leaving this screen may still allow the scan to finish in History.</p>
            <button type="button" className="button" onClick={onCancel}>
              Cancel
            </button>
          </div>
        )}
      </main>
    </>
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
    <>
      {label && (
        <div className="band band-neutral">
          <div className="wrap">
            <code>{label}</code>
          </div>
        </div>
      )}
      <main className="wrap page">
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
    </>
  );
}
