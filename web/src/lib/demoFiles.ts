import type { DemoCase } from "../api/types";

/** One aligned row. null means the line does not exist in that version. */
type Row = [before: string | null, after: string | null];

export interface DemoFile {
  path: string;
  old: string;
  new: string;
  rows: Row[];
}

const same = (line: string): Row => [line, line];

/** The changed file of each packaged case. A test compares these with the backend's own copies. */
export const DEMO_FILES: Record<DemoCase, DemoFile> = {
  hook: {
    path: "package.json", old: "1.0.0", new: "1.0.1",
    rows: [
      same("{"),
      same('  "name": "demo-lib",'),
      ['  "version": "1.0.0"', '  "version": "1.0.1",'],
      [null, '  "scripts": {'],
      [null, '    "install": "echo synthetic fixture"'],
      [null, "  }"],
      same("}"),
    ],
  },
  review: {
    path: "demo_lib/client.py", old: "1.0.0", new: "1.0.1",
    rows: [
      [null, "from urllib.request import urlopen"],
      [null, ""],
      [null, ""],
      same("def fetch():"),
      ["    return None", '    return urlopen("https://example.invalid")'],
    ],
  },
  clean: {
    path: "package.json", old: "1.0.0", new: "1.0.1",
    rows: [
      same("{"),
      same('  "name": "demo-lib",'),
      ['  "version": "1.0.0"', '  "version": "1.0.1"'],
      same("}"),
    ],
  },
  hook_fixed: {
    path: "package.json", old: "1.0.1", new: "1.0.2",
    rows: [
      same("{"),
      same('  "name": "demo-lib",'),
      ['  "version": "1.0.1",', '  "version": "1.0.2"'],
      ['  "scripts": {', null],
      ['    "install": "echo synthetic fixture"', null],
      ["  }", null],
      same("}"),
    ],
  },
};
