import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [react()],
  build: {
    // The Content-Security-Policy allows files from this origin only: no inline script, no data:.
    modulePreload: { polyfill: false },
    assetsInlineLimit: 0,
    sourcemap: false,
  },
  // Development only. The built console is served by nginx, which proxies the same paths.
  server: {
    host: "127.0.0.1",
    proxy: { "/v1/operator": "http://127.0.0.1:8000" },
  },
  test: {
    environment: "jsdom",
    restoreMocks: true,
    unstubGlobals: true,
  },
});
