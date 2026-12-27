import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [react()],
  // The Content-Security-Policy allows fonts from the website itself, not from data: addresses.
  build: { assetsInlineLimit: 0 },
  test: { environment: "jsdom", setupFiles: "src/test/setup.ts" },
  // `npm run dev` with the API from docker compose. The API checks the Origin header,
  // so the proxy makes requests look like they come from the API's own page.
  server: {
    proxy: {
      "/api": {
        target: "http://127.0.0.1:8000",
        changeOrigin: true,
        headers: { origin: "http://127.0.0.1:8000" },
      },
    },
  },
});
