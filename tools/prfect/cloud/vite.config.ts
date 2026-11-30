// Builds worker.ts for cf deploy (the plugin reads cloudflare.config.ts).
import { defineConfig } from "vite";
import { cloudflare } from "@cloudflare/vite-plugin";

export default defineConfig({ plugins: [cloudflare()] });
