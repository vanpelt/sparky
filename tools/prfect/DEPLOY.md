# Deploying prfect to Cloudflare

prfect.cvp.sh runs the same Go binary as `go run . serve`, in a **Cloudflare Container**. A small Worker sits in front of it.

```
browser ──► Worker (prfect.cvp.sh) ──► Durable Object "prfect" ──► container :8080 (distroless, no Internet)
                                                  │
container ── http://r2.internal/<key> ──► R2Gateway entrypoint ──► R2 bucket prfect-vault
```

- **One Durable Object, one container.** The server keeps pairings, passkey ceremonies and device challenges in memory, as it does locally, so every request goes to the same instance (`getByName("prfect")`).
- **R2 through a binding, not credentials.** The container has no Internet access and no storage keys. It speaks plain `GET`/`PUT`/`DELETE` to `http://r2.internal`, and the Durable Object routes that hostname to the `R2Gateway` entrypoint, which uses the Worker's R2 binding (`-blobs http://r2.internal`, `HTTPStore` in `blobstore.go`).
- **The database.** The container's disk is scratch, so `-backup-db` keeps a copy of the SQLite file in R2 (`backup.go`):
  - At boot, it restores the copy if there's no local file.
  - After every commit (checked once a second), it uploads a `VACUUM INTO` snapshot if the bytes changed.
  - On `SIGTERM`, it takes one last snapshot.
  - It keeps the first snapshot of each day under `db/daily/`.
  - A crash without `SIGTERM` can lose about the last second of changes. Sealed blobs are written to R2 directly and never wait on this.
- **Lockdown** (`security.go`, every response, locally too):
  - A strict CSP: only our own scripts and styles, no inline code, no eval, `'wasm-unsafe-eval'` for SQLite, Trusted Types, and `connect-src 'self'`.
  - No framing, `COOP`/`COEP`/`CORP` same-origin, `nosniff`, `no-referrer`, and a Permissions-Policy that allows passkeys only from this origin.
  - On https: HSTS and `Secure` cookies.
  - The Worker redirects http to https, serves only the custom domain (no `workers.dev` or preview URLs), and sets `X-Prfect-Client-IP` from `CF-Connecting-IP` after dropping any client-sent copy.
- **The disclaimer banner** on every page says this is unaudited and links to the source.

## Deploy

Prerequisites:

- The account must be on **Workers Paid**, which Containers require.
- Docker (or OrbStack) must be running.

Then:

```sh
cd cloud
pnpm install
cf r2 buckets create --name prfect-vault     # once
pnpm run deploy                              # cf deploy: builds ../Dockerfile, pushes it, deploys the Worker
```

A first deploy can take a few minutes before the container answers.

The CLI uses https://prfect.cvp.sh by default (`productionServer` in `main.go`), so `prfect login` just works against it.

Live logs: `npx wrangler tail prfect`, or the Containers page in the dashboard.

## Trade-offs

- **Cold starts.** The container stops 15 minutes after the last request (`IDLE_MS` in `cloud/worker.ts`). The next request waits a few seconds while it boots and restores the database. An open, unlocked tab long-polls for pairings, so it keeps the container warm.
- **Why not Litestream?** It ships WAL frames to S3 every second. That's also asynchronous, so the window for losing data is about the same. It would also need R2 S3 credentials and Internet access inside the container. The database is a few hundred KB of metadata, so a whole-file snapshot per change costs about the same, and it goes through the binding. If the database grows into the tens of MB, or point-in-time restore matters, switch to Litestream with a bucket-scoped R2 token.
- **Rollouts.** A deploy restarts the Durable Object, but the old container keeps running. The first request afterwards notices the outdated image and sends `SIGTERM`, so the server uploads its final snapshot. Only after it exits does the new container start and restore that snapshot, so the two never overlap. That request waits a few seconds.
- **Why not Workers WebAssembly?** The pure-Go SQLite driver doesn't build for Wasm. The rest of the server (webauthn, HPKE, net/http) builds to about 15 MB, 4 MB gzipped. A port would run the Go code inside the Durable Object, with its built-in SQLite storage and the R2 binding. It's feasible, but it needs a JS↔Go bridge, a second storage backend, and streaming large items through JS under the 128 MB memory cap.
