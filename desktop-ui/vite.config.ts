import { fileURLToPath } from "node:url";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

// Catalogues de traduction : SOURCE UNIQUE partagée avec le prototype Tkinter (le texte français est la clé).
const locales = fileURLToPath(new URL("../prototype-python/secsuite/i18n/locales", import.meta.url));

export default defineConfig({
  plugins: [react()],
  resolve: { alias: { "@locales": locales } },
  clearScreen: false,
  server: { port: 1420, strictPort: true, fs: { allow: [".", locales] } },
  build: { outDir: "dist", target: "es2022", sourcemap: false },
  test: { environment: "node" },
});
