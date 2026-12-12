import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
// @ts-expect-error type error without @types/node package
import process from "node:process";
const host = process.env.TAURI_DEV_HOST;

export default defineConfig(() => ({
  plugins: [react()],
  // keep Rust errors visible in `tauri dev`
  clearScreen: false,
  // installer.html is ClamPearl Setup's page (setup-tauri); it shares the theme and Pearl with the app
  build: { rollupOptions: { input: ["index.html", "installer.html"] } },
  // Tauri expects a fixed port; fail if it's taken
  server: {
    port: 1420,
    strictPort: true,
    host: host || false,
    hmr: host ? { protocol: "ws", host, port: 1421 } : undefined,
    watch: { ignored: ["**/src-tauri/**"] },
  },
}));
