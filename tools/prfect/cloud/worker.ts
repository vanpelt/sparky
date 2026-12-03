// prfect on Cloudflare: this Worker is the front door, and the Go server runs
// unchanged in a Container (../Dockerfile).
//
//   browser ──► Worker (prfect.cvp.sh) ──► Durable Object "prfect" ──► container :8080
//                                                     │
//   container ── http://r2.internal/<key> ──► R2Gateway ──► R2 bucket (sealed boxes + DB copy)
//
// There's exactly one Durable Object, so one container: the server keeps
// pairings and passkey ceremonies in memory, like it does locally. The
// container has no Internet access and no storage credentials; R2 is reached
// only through the R2Gateway entrypoint below.
import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";
// The CLI installer, served from the edge so `curl … | sh` never waits for the
// container to start. The Go server embeds the same file for local use.
import installScript from "../install.sh?raw";

interface Env {
  VAULT: R2Bucket;
  PRFECT: DurableObjectNamespace<Prfect>;
}

const HOST = "prfect.cvp.sh";
const PORT = 8080;
const IDLE_MS = 15 * 60 * 1000; // keep the container warm this long after the last request

// /build.html checks the web build against GitHub's signature for it. The
// browser can't fetch release assets itself (no CORS), and the page's CSP stays
// connect-src 'self', so the Worker fetches the Sigstore bundle the deploy
// workflow published and serves it same-origin. A bundle never changes once
// published, so it's cached at the edge; a missing one only briefly (it's
// published a few minutes after each deploy). The page checks what it says.
const BUILD_RELEASES = "https://github.com/vanpelt/sparky/releases/download/prfect-web-builds/";
const BUILD_ATTESTATION = /^\/build\/attestation\/([0-9a-f]{40})\.json$/;
const BUNDLE_MAX = 256 * 1024;

async function buildAttestation(request: Request, sha: string, ctx: ExecutionContext): Promise<Response> {
  if (request.method !== "GET" && request.method !== "HEAD") return new Response(null, { status: 405 });
  const headers = (cache: string, type = "application/json") => ({
    "Content-Type": type,
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": cache,
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
  });
  const key = new Request(`https://${HOST}/build/attestation/${sha}.json`);
  const cached = await caches.default.match(key);
  if (cached) return cached;
  let res: Response;
  try {
    const up = await fetch(`${BUILD_RELEASES}prfect-web-${sha}.sigstore.json`, {
      headers: { "User-Agent": "prfect.cvp.sh build attestation proxy" },
    });
    if (up.status === 404) {
      res = new Response("no signature published for this build yet\n", { status: 404, headers: headers("public, max-age=60", "text/plain; charset=utf-8") });
    } else if (!up.ok) {
      return new Response(`GitHub answered HTTP ${up.status}\n`, { status: 502, headers: headers("no-store", "text/plain; charset=utf-8") });
    } else {
      const body = await up.arrayBuffer();
      if (body.byteLength > BUNDLE_MAX) {
        return new Response("bundle too large\n", { status: 502, headers: headers("no-store", "text/plain; charset=utf-8") });
      }
      res = new Response(body, { headers: headers("public, max-age=86400, immutable") });
    }
  } catch {
    return new Response("GitHub couldn't be reached\n", { status: 502, headers: headers("no-store", "text/plain; charset=utf-8") });
  }
  ctx.waitUntil(caches.default.put(key, res.clone()));
  return res;
}

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);
    if (url.protocol !== "https:") {
      url.protocol = "https:";
      return Response.redirect(url.toString(), 308);
    }
    if (url.pathname === "/install" || url.pathname === "/install.sh") {
      if (request.method !== "GET" && request.method !== "HEAD") return new Response(null, { status: 405 });
      return new Response(request.method === "HEAD" ? null : installScript, {
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
          "X-Content-Type-Options": "nosniff",
          "Cache-Control": "public, max-age=300",
          "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
        },
      });
    }
    const build = BUILD_ATTESTATION.exec(url.pathname);
    if (build) return buildAttestation(request, build[1], ctx);
    // The client's address, for the device-approval screen. Only this Worker
    // can reach the container, so the server can trust this header; anything a
    // client sent under the same name is dropped first.
    const headers = new Headers(request.headers);
    headers.delete("X-Prfect-Client-IP");
    const ip = request.headers.get("CF-Connecting-IP");
    if (ip) headers.set("X-Prfect-Client-IP", ip);
    return env.PRFECT.getByName("prfect").fetch(new Request(request, { headers }));
  },
} satisfies ExportedHandler<Env>;

/** Plain GET/PUT/DELETE on R2, for the Go server's HTTPStore (blobstore.go). */
export class R2Gateway extends WorkerEntrypoint<Env> {
  async fetch(request: Request): Promise<Response> {
    const key = decodeURIComponent(new URL(request.url).pathname.slice(1));
    if (!key || key.includes("..")) return new Response("bad key", { status: 400 });
    switch (request.method) {
      case "GET": {
        const obj = await this.env.VAULT.get(key);
        if (!obj) return new Response("not found", { status: 404 });
        return new Response(obj.body, { headers: { "Content-Length": String(obj.size) } });
      }
      case "PUT": {
        const len = Number(request.headers.get("Content-Length"));
        if (!request.body || !Number.isFinite(len)) return new Response("length required", { status: 411 });
        // R2 needs the length up front; a FixedLengthStream carries it.
        const { readable, writable } = new FixedLengthStream(len);
        request.body.pipeTo(writable);
        await this.env.VAULT.put(key, readable);
        return new Response(null, { status: 204 });
      }
      case "DELETE":
        await this.env.VAULT.delete(key);
        return new Response(null, { status: 204 });
      default:
        return new Response("method not allowed", { status: 405 });
    }
  }
}

/** Owns the one container: starts it on demand and forwards requests to it. */
export class Prfect extends DurableObject<Env> {
  private ready = false; // checked image, intercept and health since this object started
  private starting?: Promise<void>;
  private watching = false;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    // After a deploy restarts this object, a container may still be running.
    if (ctx.container?.running) ctx.blockConcurrencyWhile(() => this.configure());
  }

  async fetch(request: Request): Promise<Response> {
    if (!this.ready) {
      this.starting ??= this.start().finally(() => (this.starting = undefined));
      await this.starting;
    }
    const url = new URL(request.url);
    url.protocol = "http:";
    url.host = "container";
    return this.ctx.container!.getTcpPort(PORT).fetch(new Request(url, request));
  }

  private async configure() {
    const c = this.ctx.container!;
    await c.interceptOutboundHttp("r2.internal", this.ctx.exports.R2Gateway({}));
    await c.setInactivityTimeout(IDLE_MS);
  }

  private watch() {
    if (this.watching) return;
    this.watching = true;
    this.ctx.waitUntil(this.ctx.container!.monitor()
      .then(() => console.log("container exited"), (e) => console.error("container failed:", e))
      .finally(() => { this.watching = false; this.ready = false; }));
  }

  private async start() {
    const c = this.ctx.container!;
    // A deploy restarts this object but leaves the old container running. If
    // it runs an older image, stop it gracefully first: SIGTERM makes the
    // server upload its final database snapshot, and only then does the new
    // container start and restore it, so the two never overlap.
    if (c.running) {
      const info = await c.inspect();
      console.log(`container running ${info?.image ?? "?"}; this version wants ${c.images.base}`);
      if (info?.image && info.image !== c.images.base) {
        console.log(`new image: replacing ${info.image}`);
        const exited = c.monitor().catch(() => {});
        c.signal(15);
        await Promise.race([exited, scheduler.wait(20_000)]);
        if (c.running) await c.destroy("replaced by a new image");
      }
    }
    if (!c.running) {
      await c.interceptOutboundHttp("r2.internal", this.ctx.exports.R2Gateway({}));
      c.start({
        image: c.images.base,
        instance: "basic", // 1 GiB: items are up to 64 MB and handled in memory
        enableInternet: false,
        entrypoint: ["/prfect", "serve", "--addr", `:${PORT}`, "--db", "/tmp/prfect.db",
          "--blobs", "http://r2.internal", "--backup-db", "--client-ip-header", "X-Prfect-Client-IP",
          "--rp-id", HOST, "--origin", `https://${HOST}`],
      });
    }
    this.watch();
    await this.configure();
    const port = c.getTcpPort(PORT);
    for (let i = 0; i < 150; i++) {
      try {
        const r = await port.fetch("http://container/healthz", { signal: AbortSignal.timeout(1000) });
        await r.body?.cancel();
        if (r.ok) {
          this.ready = true;
          return;
        }
      } catch {
        // not listening yet
      }
      await scheduler.wait(200);
    }
    throw new Error("prfect container didn't become ready");
  }
}
