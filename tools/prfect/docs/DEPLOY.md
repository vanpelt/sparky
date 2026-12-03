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

Live logs: `npx wrangler tail prfect` shows the Worker. The Durable Object's own lines (container start, image swaps) show up in `cf observability tail --worker prfect`, or on the Containers page in the dashboard.

### From GitHub Actions

`.github/workflows/prfect-deploy.yml` runs when `tools/prfect/` changes (Markdown aside):

- **Pull requests:** `go test`, a Worker type-check, and `cf deploy --dry-run`, which builds the container image. No secrets.
- **Pushes to `main`:** the same, then `cf deploy` from the `cloudflare` environment, **after you approve it** (Actions → the run → Review deployments). The approval request appears as soon as the run starts, so you can approve while the tests run. The deploy job then waits for the `check` job and deploys only if it passed. It then waits up to 6 minutes for prfect.cvp.sh to serve this commit's `index.html`.

That last check only notices a stale deploy when `index.html` changed; for Go-only changes it passes immediately.

One-time setup:

1. **Create an API token** at dash.cloudflare.com → My Profile → API Tokens. Start from the **Edit Cloudflare Workers** template, which covers Workers scripts, routes, R2 and account settings. Add **Containers: Edit**, and scope it to this account and the `cvp.sh` zone, which the custom domain needs.
2. **Store it** in the `cloudflare` environment. That environment already exists: only `main` can deploy from it, and each deploy needs a required reviewer (you) to approve it. To recreate it:

   ```sh
   gh api -X PUT repos/vanpelt/sparky/environments/cloudflare --input - <<<'{
     "reviewers": [{"type": "User", "id": 17}],
     "deployment_branch_policy": {"protected_branches": false, "custom_branch_policies": true}}'
   gh api -X POST repos/vanpelt/sparky/environments/cloudflare/deployment-branch-policies -f name=main -f type=branch
   gh secret set CLOUDFLARE_API_TOKEN --env cloudflare -R vanpelt/sparky        # paste the token
   gh secret set CLOUDFLARE_ACCOUNT_ID --env cloudflare -R vanpelt/sparky --body <account id>
   ```

**Why an outside contributor can't trigger a deploy.** Several things would each have to give:

- **The deploy job only runs for pushes to `main`.** Only you can push or merge there.
- **Pull requests never get the secrets.** A fork's PR runs the workflow from its own branch, so it could edit the `if:`. But GitHub withholds secrets from fork PRs, and the environment's branch rule rejects any ref but `main`.
- **Every deploy waits for your approval,** which also covers a mistaken merge.
- **First-time contributors' PR workflows wait for approval** (the repository's current fork setting). The `check` job runs with no secrets either way. "Require approval for all outside collaborators" would gate every outside PR, not just first-timers.

- **Only the newest commit asks for approval.** A run waiting for approval holds the deploy job's concurrency slot, so the workflow's `supersede` job, which isn't in that group and starts at once, cancels older runs that are still waiting. Merge several PRs, approve the last one, and the commits in between are never deployed on their own. A deploy you already approved and that is running is left to finish.

Manual `pnpm run deploy` keeps working; the `deploy` job's `concurrency` group only serializes CI deploys.

## Trade-offs

- **Cold starts.** The container stops 15 minutes after the last request (`IDLE_MS` in `cloud/worker.ts`). The next request waits a few seconds while it boots and restores the database. An open, unlocked tab long-polls for pairings, so it keeps the container warm.
- **Why not Litestream?** It ships WAL frames to S3 every second. That's also asynchronous, so the window for losing data is about the same. It would also need R2 S3 credentials and Internet access inside the container. The database is a few hundred KB of metadata, so a whole-file snapshot per change costs about the same, and it goes through the binding. If the database grows into the tens of MB, or point-in-time restore matters, switch to Litestream with a bucket-scoped R2 token.
- **Rollouts.** A new Worker version reaches the Durable Object within a minute or two of a deploy, so requests in that window still go to the old version. When the object restarts, the old container keeps running. The first request afterwards notices the outdated image (it logs both image names) and sends `SIGTERM`, so the server uploads its final snapshot. Only after it exits does the new container start and restore that snapshot, so the two never overlap. That request waits a few seconds.
- **Why not Workers WebAssembly?** The pure-Go SQLite driver doesn't build for Wasm. The rest of the server (webauthn, HPKE, net/http) builds to about 15 MB, 4 MB gzipped. A port would run the Go code inside the Durable Object, with its built-in SQLite storage and the R2 binding. It's feasible, but it needs a JS↔Go bridge, a second storage backend, and streaming large items through JS under the 128 MB memory cap.

## Web build transparency

The production workflow stamps the vault footer with the source commit's time
(a "Signed build" link to `/build.html`), writes the manifest to `web/build.json`,
then builds the container and checks every static web asset after deployment.
`/build.html` re-downloads every file listed in `/build.json`, hashes it in the
browser, and shows the live CSP and security headers. It also reads GitHub's
signed statement about the build: the Worker fetches the deploy workflow's
Sigstore bundle from the release below and serves it at
`/build/attestation/<commit>.json` (edge-cached; the browser can't fetch release
assets itself, and going through the Worker avoids GitHub's per-IP API limit,
which shared corporate proxies hit). The page checks that it names this
manifest's hash, `prfect-deploy.yml` on main, this commit and a GitHub-hosted
runner; a manual `pnpm run deploy` or any other unsigned build turns it red. No
page, `/build.html` included, connects anywhere but this origin
(`TestEveryPageConnectsOnlyToSelf`). The page doesn't verify the bundle's
signature, and the Worker and page come from the deployment being checked, so
this catches stale caches, half-finished and unsigned deploys, not a hostile
deployment; the page says so and gives the commands for an independent check. The
manifest can't list its own hash, so `web-build.py check` compares `/build.json`
byte for byte with the signed copy. Both jobs run `prepare`, and it uses the commit
time rather than the clock, so their manifests are identical. A
separate job publishes the manifest and its GitHub Actions provenance bundle in
the [web build release](https://github.com/vanpelt/sparky/releases/tag/prfect-web-builds).
Each asset name includes the full commit SHA. The workflow verifies and uploads the bundle
first, publishes the manifest last, and never overwrites an existing asset. It
then deletes all but the newest 50 builds, which keeps the release well under
GitHub's 1,000-asset limit. The release is a convenience copy: the attestations
themselves stay in GitHub's attestation store, so an older build can still be
checked with `gh attestation verify <manifest> --repo vanpelt/sparky …` (no
`--bundle`) from a manifest you kept or regenerate with `web-build.py prepare`.

The separate `prfect web monitor` workflow runs daily at 12:17 UTC and can also
be dispatched manually. It takes the latest manifest from GitHub, verifies its
attestation against the deployment workflow on main and the manifest's source
commit, then hashes the production responses. Failures appear in GitHub Actions.
The monitor needs no Cloudflare credentials and trusts GitHub and the deployment
workflow as its source of release records. Start using it after the first
successful deployment publishes a record. Use a new revert commit on main for
rollbacks so each production change gets a new record.

The footer is a build lookup link. The monitor checks what its own requests
receive. A different response sent only to another browser can escape that
check. Verification before passkey unlock would require a trusted client
outside the page. The manifest covers the embedded web bundle, while API
responses, HTTP headers, and the edge-served installer are outside its scope.
Use the GitHub workflow for production releases so the label, proofs, and
monitored deployment stay aligned.
