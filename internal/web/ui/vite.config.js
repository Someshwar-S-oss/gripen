import { defineConfig } from "vite";
import preact from "@preact/preset-vite";

// Built into dist/ and embedded in the Go binary (internal/web/spa.go).
export default defineConfig({
  base: "/admin/",
  plugins: [preact()],
  build: {
    outDir: "dist",
    emptyOutDir: true,
    assetsInlineLimit: 0, // no data: URLs; CSP allows only same-origin assets
    modulePreload: { polyfill: false },
    cssCodeSplit: false,
    target: "es2020",
    reportCompressedSize: true,
  },
});
