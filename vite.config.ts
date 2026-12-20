import { defineConfig } from "vite";
import solid from "vite-plugin-solid";
import { version } from "./package.json";

const revision = process.env.BUILD_REVISION || process.env.GITHUB_SHA || "Unavailable";
const built = process.env.BUILD_TIME || new Date().toISOString();
const run = process.env.GITHUB_RUN_ID;
export default defineConfig({
  root: "web",
  plugins: [solid()],
  build: { outDir: "../dist", emptyOutDir: true },
  define: { __BUILD__: JSON.stringify({ version, revision, built, run }) },
});
