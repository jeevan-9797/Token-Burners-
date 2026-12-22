import { expect, test } from "vitest";
import type { ScanReport } from "../api/types";
import clean from "../api/__fixtures__/clean.json";
import hook from "../api/__fixtures__/hook.json";
import hookFixed from "../api/__fixtures__/hook_fixed.json";
import review from "../api/__fixtures__/review.json";
import { evidenceChain, evidenceTitle, scoreBreakdown } from "./report";

const first = (report: unknown) => (report as ScanReport).dependencies[0];

test.each([
  ["clean", clean],
  ["review", review],
  ["hook", hook],
  ["hook_fixed", hookFixed],
])("%s breakdown adds up to the API score", (_name, report) => {
  const total = scoreBreakdown(first(report)).reduce((sum, item) => sum + item.points, 0);
  expect(total).toBe(first(report).score);
});

test("builds the hook chain from the reported script name", () => {
  expect(first(hook).evidence.map(evidenceChain)).toEqual([null, ["package.json", "install"]]);
});

test("builds the call chain from the evidence message", () => {
  const [item] = first(review).evidence;
  expect(evidenceChain(item)).toEqual(["app/main.py", "demo_lib.fetch", "urllib.request.urlopen"]);
  expect(evidenceTitle(item)).toBe("new network call");
});
