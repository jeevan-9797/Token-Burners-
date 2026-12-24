import { useState } from "react";
import { ScoreRuler, scoreZone } from "./ScoreRuler";

const MEANING = {
  ALLOW: ["Allow", "No review rule was triggered. Continue your normal checks."],
  WARN: ["Warn", "Something changed that a person should look at first."],
  BLOCK: ["Block", "Stop here. Review the evidence before anyone merges this."],
} as const;

export function AnswerGuide() {
  const [score, setScore] = useState(70);
  const zone = scoreZone(score);
  const [word, text] = MEANING[zone];
  return (
    <section className={`guide ${zone}`} aria-label="What the answers mean">
      <div className="wrap">
        <p className="guide-word" aria-live="polite">
          {word}
        </p>
        <div className="guide-text">
          <p className="lead">{text}</p>
          <label className="guide-slider">
            <span>
              Drag the score: <output>{score}</output>
            </span>
            <span className="guide-ruler">
              <ScoreRuler score={score} />
              <input
                type="range"
                min="0"
                max="100"
                value={score}
                aria-label="Example score"
                onChange={(event) => setScore(Number(event.target.value))}
              />
            </span>
          </label>
          <p>
            The score ranks what to review first. It is not the chance of malware. A new install
            script always asks for a review, even when the score is low.
          </p>
        </div>
      </div>
    </section>
  );
}
