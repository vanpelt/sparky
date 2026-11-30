// prfect.cvp.sh: deploy with `pnpm run deploy` (cf deploy) from this directory.
// Docker must be running: cf builds ../Dockerfile and pushes the image.
import { bindings, defineConfig, defineContainer, exports } from "cf/config";
import * as entrypoint from "./worker.ts" with { type: "cf-worker" };

const server = defineContainer({
  name: "prfect-server",
  schedulingPolicy: "durable-object",
  images: { base: { dockerfile: "../Dockerfile", buildContext: ".." } },
  observability: { enabled: true, logs: { enabled: true } },
});

export default defineConfig({
  worker: {
    name: "prfect",
    entrypoint,
    compatibilityDate: "2026-11-01",
    domains: ["prfect.cvp.sh"],
    // Only the real origin: passkeys are bound to prfect.cvp.sh anyway, and no
    // other hostname should serve this code.
    workersDev: false,
    previewUrls: false,
    observability: { enabled: true },
    env: {
      VAULT: bindings.r2({ name: "prfect-vault" }),
      PRFECT: bindings.durableObject({ worker: "prfect", exportName: "Prfect" }),
    },
    exports: {
      Prfect: exports.durableObject({ storage: "sqlite", container: server }),
      R2Gateway: exports.worker(),
    },
  },
  containers: [server],
});
