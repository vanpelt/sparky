// /build.html: re-download every web asset, hash it here, and compare with the
// build manifest (/build.json, written by release/web-build.py and identical to
// the Sigstore-signed copy on GitHub). Also shows the live security headers.
// No innerHTML anywhere: the page runs under the same Trusted Types policy.

const REPO = "https://github.com/vanpelt/sparky";
const RELEASES = `${REPO}/releases/download/prfect-web-builds/`;
// The deploy workflow's Sigstore bundle for a build, fetched from the GitHub
// release by this site's Worker (cloud/worker.ts), so the CSP stays 'self'.
// What it must say: the same as the monitor's `gh attestation verify`.
const ATTESTATION = (commit) => `/build/attestation/${commit}.json`;
const WORKFLOW = { repository: REPO, path: ".github/workflows/prfect-deploy.yml", ref: "refs/heads/main" };
// publish-web runs after the deploy, so a new build has no attestation for a few minutes.
const PUBLISH_GRACE_MS = 30 * 60 * 1000;
const $ = (s) => document.querySelector(s);

const h = (tag, attrs = {}, ...kids) => {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (v !== false && v != null) el.setAttribute(k, v === true ? "" : v);
  }
  el.append(...kids.flat().filter((k) => k != null && k !== false));
  return el;
};

const hex = (buf) => Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");
const sha256 = async (buf) => hex(await crypto.subtle.digest("SHA-256", buf));
const size = (n) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(2)} MB`);
// The manifest names index.html; the server serves it at "/" (as web-build.py check fetches it).
const urlFor = (name) => (name === "index.html" ? "/" : "/" + name.split("/").map(encodeURIComponent).join("/"));

function copyable(el, text) {
  el.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(text);
      el.classList.add("copied");
      setTimeout(() => el.classList.remove("copied"), 1200);
    } catch {}
  });
}

// ---- the seal ----

const RING = 2 * Math.PI * 52;
function progress(done, total) {
  $("#ring").style.setProperty("stroke-dashoffset", String(RING * (1 - (total ? done / total : 0))));
  $("#count").textContent = total ? `${done}/${total}` : "…";
}

function verdict(state, eyebrow, headline, lede) {
  $("#hero").dataset.state = state;
  $("#eyebrow").textContent = eyebrow;
  $("#headline").textContent = headline;
  $("#lede").textContent = lede;
}

// ---- files ----

let running = false;
async function verify() {
  if (running) return;
  running = true;
  $("#again").disabled = true;
  progress(0, 0);
  $("#prov").dataset.state = "loading";
  $("#prov").textContent = "Asking GitHub…";
  verdict("loading", "Checking this build", "Hashing every file this server sends you…",
    "Your browser is downloading each file again and computing its SHA-256 here, then comparing it with the build's manifest.");

  let raw, manifest;
  try {
    const r = await fetch("/build.json", { cache: "no-store" });
    if (r.status === 404) {
      verdict("dev", "Development build", "No signed manifest here.",
        "This server wasn't deployed by the release workflow, so there's nothing to check its files against. The security headers below are still live.");
      $("#count").textContent = "dev";
      $("#files").replaceChildren(h("p", { class: "muted empty" }, "Run release/web-build.py prepare to make one locally."));
      command("<commit>", "");
      return;
    }
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    raw = await r.arrayBuffer();
    manifest = JSON.parse(new TextDecoder().decode(raw));
    if (manifest.schema !== 1 || !/^[0-9a-f]{40}$/.test(manifest.commit) || typeof manifest.files !== "object") throw new Error("unexpected manifest");
  } catch (e) {
    verdict("bad", "Couldn't check", "The build manifest didn't load.", String(e.message || e));
    return;
  } finally {
    if (!manifest) { running = false; $("#again").disabled = false; }
  }

  const { commit, files } = manifest;
  const names = Object.keys(files);
  $("#facts").hidden = false;
  $("#actions").hidden = false;
  const c = $("#commit");
  c.textContent = commit.slice(0, 12);
  c.href = `${REPO}/tree/${commit}/tools/prfect/web`;
  $("#when").parentElement.parentElement.hidden = !manifest.committed;
  if (manifest.committed) {
    const when = $("#when");
    when.dateTime = manifest.committed;
    when.textContent = new Date(manifest.committed).toLocaleString(undefined, { dateStyle: "full", timeStyle: "short" });
  }
  $("#nfiles").textContent = String(names.length);
  const msha = await sha256(raw);
  $("#msha").textContent = msha.slice(0, 16) + "…";
  copyable($("#msha"), msha);
  $("#signed").href = `${RELEASES}prfect-web-${commit}.json`;
  $("#bundle").href = `${RELEASES}prfect-web-${commit}.sigstore.json`;
  command(commit, msha);
  const signed = provenance(msha, commit, manifest.committed);

  const rows = new Map();
  const table = $("#files");
  table.replaceChildren(h("div", { class: "row head", role: "row" },
    h("span", { role: "columnheader" }, "File"), h("span", { role: "columnheader" }, "Size"),
    h("span", { role: "columnheader" }, "SHA-256"), h("span", { role: "columnheader" }, "")));
  for (const name of names) {
    const dir = name.includes("/") ? name.slice(0, name.lastIndexOf("/") + 1) : "";
    const row = h("div", { class: "row pending", role: "row" },
      h("span", { class: "name", role: "cell" }, dir && h("span", { class: "dir" }, dir), name.slice(dir.length)),
      h("span", { class: "size", role: "cell" }, "—"),
      h("code", { class: "hash copy", role: "cell", title: "Copy the expected hash" }, files[name]),
      h("span", { class: "status", role: "cell", "aria-label": "checking" }));
    copyable(row.querySelector(".hash"), files[name]);
    rows.set(name, row);
    table.append(row);
  }

  let done = 0, bad = 0;
  progress(0, names.length);
  await Promise.all(names.map(async (name, i) => {
    const row = rows.get(name);
    let state, label;
    try {
      // Stagger the starts a little: it's nicer to watch, and gentler on the server.
      await new Promise((r) => setTimeout(r, i * 35));
      const res = await fetch(urlFor(name), { cache: "no-store", redirect: "error" });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const buf = await res.arrayBuffer();
      const got = await sha256(buf);
      row.querySelector(".size").textContent = size(buf.byteLength);
      if (got === files[name]) { state = "ok"; label = "matches"; }
      else {
        state = "bad"; label = "differs";
        row.append(h("span", { class: "got", role: "cell" }, "received ", h("code", {}, got)));
      }
    } catch (e) {
      state = "bad"; label = String(e.message || e);
    }
    if (state === "bad") bad++;
    row.classList.replace("pending", state);
    row.querySelector(".status").setAttribute("aria-label", label);
    row.querySelector(".status").title = label;
    progress(++done, names.length);
  }));

  const p = await signed;
  showProvenance(p);
  const short = commit.slice(0, 12);
  if (bad) {
    verdict("bad", "Doesn't match", `${bad} of ${names.length} files differ from build ${short}.`,
      "A cache or proxy may still be serving an older deploy: reload in a minute. If it persists, don't unlock your vault on this page, and please open an issue.");
  } else if (p.state === "bad") {
    verdict("bad", "Not GitHub's build", `GitHub didn't sign this manifest as build ${short}.`,
      `The files match the manifest this server sent, but ${p.text}. Don't unlock your vault on this page, and please open an issue.`);
  } else if (p.state === "ok") {
    verdict("ok", "Signed by GitHub Actions · verified here", `All ${names.length} files match build ${short}.`,
      "Every file this server sends is byte for byte what the deploy workflow on main hashed, and GitHub confirms that workflow signed this manifest. Section 03 shows how to check it without trusting this page.");
  } else {
    verdict("warn", "Files match · signature unconfirmed", `All ${names.length} files match build ${short}.`,
      `They match the manifest this server sent, but ${p.text}. Section 03 shows how to check the signature yourself.`);
  }
  running = false;
  $("#again").disabled = false;
}

// Check GitHub's signed statement about this build: that the deploy workflow
// attested exactly this manifest. It reads the statement inside the Sigstore
// bundle; it doesn't check the bundle's signature and certificate chain here.
async function provenance(digest, commit, committed) {
  let res;
  try {
    res = await fetch(ATTESTATION(commit), { cache: "no-store" });
  } catch {
    return { state: "warn", text: "the signature couldn't be fetched" };
  }
  const young = committed && Date.now() - new Date(committed) < PUBLISH_GRACE_MS;
  const missing = young
    ? { state: "warn", text: "GitHub has no signature for it yet: one is published a few minutes after each deploy" }
    : { state: "bad", text: "GitHub has no signature for it from the deploy workflow" };
  if (res.status === 404) return missing;
  if (!res.ok) return { state: "warn", text: `fetching the signature from GitHub failed (HTTP ${res.status})` };
  try {
    const env = (await res.json()).dsseEnvelope;
    if (env.payloadType !== "application/vnd.in-toto+json") throw new Error("payload type");
    const st = JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(env.payload), (c) => c.charCodeAt(0))));
    if (st.predicateType !== "https://slsa.dev/provenance/v1") throw new Error("predicate type");
    const def = st.predicate.buildDefinition;
    const wf = def.externalParameters.workflow;
    const sha = def.resolvedDependencies?.[0]?.digest?.gitCommit;
    const hosted = def.internalParameters?.github?.runner_environment === "github-hosted";
    const covers = st.subject.some((x) => x.digest?.sha256 === digest);
    if (covers && wf.repository === WORKFLOW.repository && wf.path === WORKFLOW.path && wf.ref === WORKFLOW.ref && sha === commit && hosted) {
      return { state: "ok", run: st.predicate.runDetails?.metadata?.invocationId };
    }
    if (!covers) return { state: "bad", text: `GitHub's signature for build ${commit.slice(0, 12)} is for a different manifest` };
    return { state: "bad", text: `GitHub's signature is from ${wf.path}@${wf.ref}, commit ${String(sha).slice(0, 12)}${hosted ? "" : ", self-hosted runner"}` };
  } catch {
    return { state: "warn", text: "the signature from GitHub couldn't be read" };
  }
}

function showProvenance(p) {
  const el = $("#prov");
  el.dataset.state = p.state;
  el.title = "";
  if (p.state === "ok") {
    const ok = /^https:\/\/github\.com\/vanpelt\/sparky\/actions\/runs\/\d+/.test(p.run || "");
    el.replaceChildren(ok ? h("a", { href: p.run }, "prfect-deploy.yml on main") : "prfect-deploy.yml on main");
  } else {
    el.textContent = p.state === "bad" ? "No" : "Unconfirmed";
    el.title = p.text;
  }
}

function command(commit, msha) {
  const name = `prfect-web-${commit}`;
  $("#cmd").replaceChildren(h("code", {},
    `# 1. Download the signed manifest and its Sigstore bundle\n`,
    `curl -fsSLO ${RELEASES}${name}.json\n`,
    `curl -fsSLO ${RELEASES}${name}.sigstore.json\n\n`,
    `# 2. Check GitHub's signature: this workflow, this commit, main, GitHub's runners\n`,
    `gh attestation verify ${name}.json --bundle ${name}.sigstore.json \\\n`,
    `  --repo vanpelt/sparky --signer-workflow vanpelt/sparky/.github/workflows/prfect-deploy.yml \\\n`,
    `  --source-ref refs/heads/main --source-digest ${commit} --deny-self-hosted-runners\n\n`,
    `# 3. It should be the manifest this page used${msha ? ` (${msha.slice(0, 12)}…)` : ""}\n`,
    `shasum -a 256 ${name}.json\n\n`,
    `# 4. Hash what production serves, from your machine (in a checkout of vanpelt/sparky)\n`,
    `python3 tools/prfect/release/web-build.py check ${commit} ${name}.json`));
  copyable($("#cmd"), $("#cmd").textContent);
}

// ---- headers ----

const CSP_NOTES = {
  "default-src": "Anything not allowed by a rule below doesn't load at all.",
  "script-src": "Only this site's own script files run: no inline script, no eval, no other origin. 'wasm-unsafe-eval' lets WebAssembly compile, for the SQLite editor.",
  "style-src": "Only this site's stylesheets. No inline style attributes.",
  "img-src": "Images from this site, or ones the page makes itself (data: and blob: URLs, e.g. previews of your decrypted files).",
  "connect-src": "fetch() can reach this server only. Even injected markup couldn't send your data anywhere else.",
  "manifest-src": "The web app manifest comes from this site.",
  "base-uri": "No <base> tag, so relative links can't be pointed elsewhere.",
  "form-action": "No form can submit anywhere.",
  "frame-ancestors": "No other site can put this page in a frame (no clickjacking).",
  "require-trusted-types-for": "The browser refuses to turn a plain string into HTML or script…",
  "trusted-types": "…and no policy may be created to get around that. Every element is built with createElement.",
  "upgrade-insecure-requests": "Any http:// request is upgraded to https://.",
};
const HEADER_NOTES = {
  "strict-transport-security": "HTTPS only, for two years, subdomains included.",
  "cross-origin-opener-policy": "Windows from other sites get no handle to this one.",
  "cross-origin-embedder-policy": "Nothing loads from another origin unless it opts in.",
  "cross-origin-resource-policy": "Other sites can't embed this site's files.",
  "x-content-type-options": "Files are never guessed to be a different type.",
  "x-frame-options": "No framing (for browsers that predate frame-ancestors).",
  "referrer-policy": "Links out never say they came from here.",
  "permissions-policy": "Camera, microphone, location, payment and USB are off; passkeys work only here.",
  "cache-control": "Always revalidate, so a deploy is never mixed with a stale script; no-transform stops proxies rewriting files.",
};

async function headers() {
  let res;
  try {
    res = await fetch("/build.html", { cache: "no-store", method: "HEAD" });
  } catch {
    $("#csp").replaceChildren(h("p", { class: "muted" }, "Couldn't read the headers."));
    return;
  }
  const csp = res.headers.get("content-security-policy");
  const box = $("#csp");
  if (!csp) {
    box.replaceChildren(h("p", { class: "muted" }, "No Content-Security-Policy header on this response."));
  } else {
    box.replaceChildren(...csp.split(";").map((d) => d.trim()).filter(Boolean).map((d) => {
      const [name, ...vals] = d.split(/\s+/);
      return h("div", { class: "directive" },
        h("code", { class: "dname" }, name),
        h("span", { class: "vals" }, vals.length ? vals.map((v) => h("code", { class: v === "'none'" ? "v none" : "v" }, v)) : h("code", { class: "v" }, "on")),
        h("p", { class: "note" }, CSP_NOTES[name] || ""));
    }), h("details", {}, h("summary", {}, "Raw header"), h("pre", { class: "raw" }, csp)));
  }
  const rows = Object.keys(HEADER_NOTES).filter((k) => res.headers.has(k)).map((k) =>
    h("div", { class: "hdr" },
      h("code", { class: "dname" }, k),
      h("code", { class: "hval" }, res.headers.get(k)),
      h("p", { class: "note" }, HEADER_NOTES[k])));
  $("#headers").replaceChildren(...(rows.length ? rows : [h("p", { class: "muted" }, "None found.")]));
}

$("#again").addEventListener("click", verify);
verify();
headers();
