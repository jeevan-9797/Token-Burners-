import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [react()],
  // The backend's example CORS setting allows exactly http://localhost:3000.
  server: { host: "localhost", port: 3000, strictPort: true },
});
