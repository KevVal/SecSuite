import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Config Vite pour Tauri mobile (hôte exposé pour les appareils, port fixe).
const host = process.env.TAURI_DEV_HOST;

export default defineConfig({
  plugins: [react()],
  clearScreen: false,
  server: {
    host: host || false,
    port: 1420,
    strictPort: true,
    hmr: host ? { protocol: "ws", host, port: 1421 } : undefined,
  },
});
