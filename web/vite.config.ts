import react from "@vitejs/plugin-react";
import { configDefaults, defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [react()],
  // The backend's example CORS setting allows exactly http://localhost:3000.
  server: { host: "localhost", port: 3000, strictPort: true },
  test: { exclude: [...configDefaults.exclude, "e2e/**"] },
});
