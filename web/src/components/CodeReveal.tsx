import { useEffect, useState, type CSSProperties } from "react";
import type { DemoFile } from "../lib/demoFiles";

function Side({ file, side }: { file: DemoFile; side: 0 | 1 }) {
  let line = 0;
  return (
    <ol className={`code-side ${side === 0 ? "before" : "after"}`} aria-hidden="true">
      {file.rows.map((row, index) => {
        const text = row[side];
        if (text !== null) line += 1;
        const changed = text !== null && row[0] !== row[1];
        return (
          <li key={index} className={changed ? "changed" : undefined}>
            <span>{text === null ? "" : line}</span>
            <code>{text ?? ""}</code>
          </li>
        );
      })}
    </ol>
  );
}

const START = 78;

/** Drag, or use the arrow keys, to wipe the updated file over the one installed today. */
export function CodeReveal({ file }: { file: DemoFile }) {
  const [split, setSplit] = useState(0);
  const [touched, setTouched] = useState(false);

  // Opens on the old file, then uncovers part of the update once to show that it can be dragged.
  useEffect(() => {
    const timer = window.setTimeout(() => setSplit((value) => (value === 0 ? START : value)), 350);
    return () => window.clearTimeout(timer);
  }, []);

  return (
    <figure
      className={`reveal ${touched ? "" : "easing"}`}
      style={{ "--split": `${split}%` } as CSSProperties}
    >
      <figcaption>
        <code>{file.path}</code>
        <span>
          <code>{file.old}</code> to <code>{file.new}</code>
        </span>
      </figcaption>
      <div className="reveal-stage">
        <Side file={file} side={0} />
        <Side file={file} side={1} />
        <span className="reveal-handle" aria-hidden="true" />
        <input
          type="range"
          min="0"
          max="100"
          value={split}
          aria-label={`Compare ${file.path} between ${file.old} and ${file.new}`}
          aria-valuetext={`${split}% of ${file.new} shown`}
          onPointerDown={() => setTouched(true)}
          onKeyDown={() => setTouched(true)}
          onChange={(event) => setSplit(Number(event.target.value))}
        />
      </div>
      <p className="reveal-ends" aria-hidden="true">
        <span>After the update</span>
        <span>Installed today</span>
      </p>
    </figure>
  );
}
