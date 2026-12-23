export function apiBase(value: string | undefined, hosted: boolean): string | null {
  if (!hosted) return (value ?? "http://localhost:8000").replace(/\/+$/, "");
  if (value === "same-origin") return "";
  if (!value) return null;
  try {
    const url = new URL(value);
    if (
      url.protocol !== "https:" || url.username || url.password ||
      url.pathname !== "/" || url.search || url.hash ||
      !url.hostname.includes(".") || url.hostname.endsWith(".localhost") ||
      /^(\d+\.){3}\d+$/.test(url.hostname)
    ) return null;
    return url.origin;
  } catch {
    return null;
  }
}
