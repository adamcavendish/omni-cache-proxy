import path from "node:path";

import react from "@vitejs/plugin-react";
import { defineConfig } from "vite-plus";

export default defineConfig({
  fmt: {},
  lint: {
    plugins: ["react", "typescript", "oxc"],
    rules: {
      "react/rules-of-hooks": "error",
    },
    options: {
      typeAware: true,
      typeCheck: true,
    },
  },
  plugins: [react()],
  resolve: {
    alias: {
      "@": path.resolve(__dirname, "./src"),
    },
  },
  server: {
    proxy: {
      "/admin/api": {
        target: "http://127.0.0.1:9090",
        changeOrigin: true,
      },
      "/healthz": {
        target: "http://127.0.0.1:9090",
        changeOrigin: true,
      },
      "/readyz": {
        target: "http://127.0.0.1:9090",
        changeOrigin: true,
      },
      "/metrics": {
        target: "http://127.0.0.1:9090",
        changeOrigin: true,
      },
    },
  },
});
