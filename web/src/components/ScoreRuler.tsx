import type { CSSProperties } from "react";
import type { Decision } from "../api/types";

export function scoreZone(score: number): Decision {
  if (score >= 70) return "BLOCK";
  return score >= 40 ? "WARN" : "ALLOW";
}

/** Where a behavior score falls between the policy thresholds, 40 and 70. */
export function ScoreRuler({ score }: { score: number }) {
  return (
    <div className="ruler" style={{ "--score": `${score}%` } as CSSProperties} aria-hidden="true">
      <div className="ruler-track">
        <span>Allow</span>
        <span>Warn from 40</span>
        <span>Block from 70</span>
      </div>
      <div className="ruler-marker">
        <i />
      </div>
    </div>
  );
}
