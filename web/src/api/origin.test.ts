import { expect, test } from "vitest";
import { apiBase } from "./origin";

test("Vercel uses only an explicit HTTPS DNS origin", () => {
  expect(apiBase("https://api.example.com/", true)).toBe("https://api.example.com");
  for (const invalid of [
    undefined, "", "localhost", "http://api.example.com", "https://127.0.0.1",
    "https://worker.localhost", "https://user:secret@api.example.com",
    "https://api.example.com/extra", "https://api.example.com/?secret=1",
  ]) {
    expect(apiBase(invalid, true)).toBeNull();
  }
});

test("local development retains the loopback API and allows a custom local origin", () => {
  expect(apiBase(undefined, false)).toBe("http://localhost:8000");
  expect(apiBase("http://127.0.0.1:8080/", false)).toBe("http://127.0.0.1:8080");
});
