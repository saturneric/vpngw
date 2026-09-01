import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The daemon serves the built app itself (assets are embedded in the Rust binary),
// so during `npm run dev` we proxy the JSON API through to a running vpngw instance.
// Point VITE_API at your daemon (default: the dev `--no-kernel` server on :51821).
const API = process.env.VITE_API ?? "http://127.0.0.1:51821";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/api": { target: API, changeOrigin: true },
    },
  },
  build: {
    // Emitted here so build.rs / rust-embed can bake it into the binary.
    outDir: "dist",
    emptyOutDir: true,
  },
});
