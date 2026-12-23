import { expect, test } from "vitest";
import { DEMO_FILES } from "./demoFiles";

const ROOT = "../../../chainproof/services/demo_cases/";
const files = import.meta.glob<string>(
  "../../../chainproof/services/demo_cases/**/{package.json,client.py}",
  { query: "?raw", import: "default", eager: true },
);
const read = (path: string) => files[ROOT + path]!.replaceAll("\r\n", "\n").trimEnd();

test.each([
  ["hook", "hook/base", "hook/head"],
  ["review", "review/base", "review/head"],
  ["clean", "clean/base", "clean/head"],
  ["hook_fixed", "hook/head", "hook_fixed/head"],
] as const)("the %s preview matches the files the backend scans", (id, before, after) => {
  const { path, rows } = DEMO_FILES[id];
  const text = (side: 0 | 1) =>
    rows.map((row) => row[side]).filter((line) => line !== null).join("\n");
  expect(text(0)).toBe(read(`${before}/${path}`));
  expect(text(1)).toBe(read(`${after}/${path}`));
});
