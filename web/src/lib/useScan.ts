import { useCallback, useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { ApiError } from "../api/client";
import type { ScanReport } from "../api/types";

type ScanState =
  | { status: "idle" }
  | { status: "running"; label: string }
  | { status: "failed"; label: string; error: ApiError };

/** Runs one scan at a time, then opens its report. Starting or cancelling drops the older one. */
export function useScan() {
  const [state, setState] = useState<ScanState>({ status: "idle" });
  const current = useRef<AbortController | null>(null);
  const navigate = useNavigate();

  const cancel = useCallback(() => {
    current.current?.abort();
    current.current = null;
    setState({ status: "idle" });
  }, []);

  useEffect(() => () => current.current?.abort(), []);

  const start = useCallback(
    async (label: string, run: (signal: AbortSignal) => Promise<ScanReport>) => {
      current.current?.abort();
      const controller = new AbortController();
      current.current = controller;
      setState({ status: "running", label });
      try {
        const report = await run(controller.signal);
        if (current.current !== controller) return;
        setState({ status: "idle" });
        navigate(`/scans/${encodeURIComponent(report.scan_id)}`);
      } catch (error) {
        if (current.current !== controller || controller.signal.aborted) return;
        setState({
          status: "failed",
          label,
          error:
            error instanceof ApiError
              ? error
              : new ApiError("UNKNOWN", "Something went wrong in the dashboard.", 0),
        });
      }
    },
    [navigate],
  );

  return { state, start, cancel };
}
