import type { Decision } from "../api/types";

const PATHS = {
  BLOCK: "M8 2h8l6 6v8l-6 6H8l-6-6V8zM8.5 8.5l7 7M15.5 8.5l-7 7",
  WARN: "M12 3 1.8 21h20.4zM12 10v5M12 17.2v1.6",
  ALLOW: "m4 12.5 5.2 5.2L20 7",
  alert: "M12 2.5a9.5 9.5 0 1 0 0 19 9.5 9.5 0 0 0 0-19M12 7v6M12 15.4v1.8",
  arrow: "M4 12h15M13 6l6 6-6 6",
  none: "M12 2.5a9.5 9.5 0 1 0 0 19 9.5 9.5 0 0 0 0-19M7.5 12h9",
} satisfies Record<Decision | "alert" | "arrow" | "none", string>;

export function Icon({ name }: { name: keyof typeof PATHS }) {
  return (
    <svg className="icon" viewBox="0 0 24 24" aria-hidden="true">
      <path d={PATHS[name]} />
    </svg>
  );
}
