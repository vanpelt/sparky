import * as C from "./crypto.js";
import { b64u } from "./crypto.js";
import * as W from "./webauthn.js";
import * as P from "./pair.js";
import { provider, independence } from "./providers.js";
import { writeTarGz, readTarAny } from "./tar.js";
import { Database, isSQLite, quote } from "./db.js";

const $ = (s, el = document) => el.querySelector(s);
// The CLI talks to prfect.cvp.sh unless told otherwise (defaultServer in main.go).
const serverFlag = () => (location.origin === "https://prfect.cvp.sh" ? "" : ` --server ${location.origin}`);

const h = (tag, attrs = {}, ...kids) => {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "style") el.style.cssText = v; // CSSOM, which the CSP allows (style attributes it doesn't)
    else if (v !== false && v != null) el.setAttribute(k, v === true ? "" : v);
  }
  el.append(...kids.flat().filter((k) => k != null && k !== false));
  return el;
};

const state = {
  me: null, amk: null,
  priv: null, pub: null, // the default write key: what devices and ingest pin, and what the pairing handshake proves
  ring: null,            // the whole keyring, opened: [{ kid, suite, pub, priv, retired }] in C.keyOrder (crypto.js)
  openId: null, openUrls: [], // what the preview is showing, so Close/Lock can drop it
  dbEdit: null, // the open database: { b, db, title, name, version, saved (mark), table }
  macKey: null,      // HMAC key from the master key: vouches for trusted devices
  pairs: new Map(),  // live CLI connections, by pairing id
  runs: [],          // `prfect run`s reported by trusted devices (runreg.go), decrypted
  enroll: null,      // a pending `prfect login` approval from the URL
  listening: false,  // long-polling /api/pair/incoming
  autofill: null,    // AbortController for the passkey-autofill request
};

// ---- activity trace: what just happened, cryptographically ----
function trace(msg, kind = "") {
  const li = h("li", { class: kind }, h("time", {}, new Date().toLocaleTimeString()), msg);
  $("#trace").prepend(li);
}
function toast(msg, bad) {
  const t = $("#toast");
  t.textContent = msg;
  t.className = bad ? "show bad" : "show";
  clearTimeout(toast.t);
  toast.t = setTimeout(() => (t.className = ""), 4000);
}
async function guard(btn, fn) {
  btn && (btn.disabled = true);
  try { await fn(); }
  catch (e) {
    if (e.name === "NotAllowedError") toast("Passkey prompt was cancelled or timed out", true);
    else { toast(e.message, true); trace(e.message, "bad"); }
    console.error(e);
  } finally { btn && (btn.disabled = false); }
}

async function get(path) {
  const r = await fetch(path);
  if (r.status === 401) return null;
  const j = await r.json();
  if (!r.ok) throw new Error(j.error);
  return j;
}
async function send(method, path, body) {
  const r = await fetch(path, { method, headers: { "Content-Type": "application/json" }, body: body && JSON.stringify(body) });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || r.status);
  return j;
}

// ---- the core moves ----

/** Get a PRF output for a just-created passkey: from create() if the platform gave one, else one more Touch ID. */
async function prfForNewPasskey(reg) {
  if (reg.prf.enabled === false) throw new Error(W.NO_PRF);
  if (reg.prf.first) { trace("PRF returned during create() — no second prompt needed"); return reg.prf.first; }
  trace("PRF not returned by create(); asking the new passkey once more");
  const a = await W.authenticate(reg.credentialId);
  if (!a.prf) throw new Error("Passkey didn't return a PRF result.");
  return a.prf;
}

async function createAccount(username) {
  stopAutofill();
  const reg = await W.register({ username, label: "first passkey" });
  trace(`Passkey created for ${username}`);
  const prf = await prfForNewPasskey(reg);
  trace(`PRF evaluated: ${prf.length} secret bytes, kept in this tab`, "key");

  const acct = await C.newAccount();
  const code = C.newRecoveryCode();
  const rk = await C.recoveryKeys(code);
  const kek = await C.kekFromPRF(prf).finally(() => C.wipe(prf));
  const slot = await C.wrapAMK(acct.amk, kek);
  const recoverySlot = await C.wrapAMK(acct.amk, rk.kek);
  trace("Generated master key + P-256 account keypair; wrapped master key twice (passkey slot, recovery slot)", "key");

  await send("POST", "/api/setup", {
    suite: acct.suite, publicKey: b64u.encode(acct.pub), wrappedPriv: b64u.encode(acct.wrappedPriv),
    credentialId: reg.credentialId, slot: b64u.encode(slot),
    recoverySlot: b64u.encode(recoverySlot), recoveryAuth: b64u.encode(rk.auth),
  });
  trace("Uploaded: public key, wrapped private key, two wrapped slots. No secrets.");
  await adopt(username, acct.amk, newRing(acct));
  await showRecoveryCode(code, "Save your recovery code");
}

/** Unlock with any of this account's passkeys (or sign in, if signed out). */
function stopAutofill() { state.autofill?.abort(); state.autofill = null; } // one WebAuthn request at a time

async function unlockWithPasskey(opts = {}) {
  stopAutofill();
  return finishUnlock(await W.authenticate(undefined, opts));
}

/**
 * Passkey autofill: while signed out, the browser offers saved passkeys right
 * in the username field (WebAuthn conditional mediation). Picking one signs in
 * and unlocks in a single step, with no button press.
 */
async function startAutofill() {
  if (state.autofill || state.me || localStorage.getItem("prfect.autofill") === "off" || !(await W.conditionalAvailable())) return;
  const ac = new AbortController();
  state.autofill = ac;
  try {
    const res = await W.authenticate(undefined, { mediation: "conditional", signal: ac.signal });
    if (state.autofill === ac) state.autofill = null;
    await finishUnlock(res);
  } catch (e) {
    if (state.autofill === ac) state.autofill = null;
    // Aborted by us, superseded by another passkey prompt (Chrome reports that
    // as NotAllowedError), or dismissed: none of these are worth a toast.
    if (ac.signal.aborted || e.name === "AbortError" || e.name === "NotAllowedError") return;
    if (/ceremony/.test(e.message)) return startAutofill(); // the server-side challenge expired; offer a fresh one
    toast(e.message, true);
  }
}

function renderSignedOut() {
  const last = localStorage.getItem("prfect.lastUser");
  $("#remembered").hidden = !last;
  $("#remembered-name").textContent = last || "";
  $("#btn-signin").textContent = last ? `Unlock as ${last}` : "Sign in & unlock with passkey";
  startAutofill();
}

async function finishUnlock(res) {
  trace(`Signed in as ${res.user} with “${res.label}”`);
  try {
    if (!res.prf) throw new Error("Signed in, but this passkey returned no PRF output, so it can't unlock.");
    trace(`PRF evaluated: ${res.prf.length} secret bytes`, "key");
    if (!res.account) {
      // Created the passkey but never finished setup (e.g. tab closed). Finish now.
      trace("Account has no keys yet — finishing setup");
      return await finishSetup(res);
    }
    if (!res.slot) throw new Error(`“${res.label}” is registered but holds no key slot. Unlock with another method and re-add it.`);
    const amk = await unwrapSlot(res); // upgrades a slot on an older PRF salt (rotation, below)
    trace("Master key unwrapped with the passkey's PRF", "key");
    await adopt(res.user, amk, await openRing(amk, res.account));
  } finally { C.wipe(res.prf, res.prfSecond); } // both PRF outputs: done with once the slot is open
  maybeAutoRotate(); // not awaited: its notice counts down while you carry on
}

async function finishSetup(res) {
  const acct = await C.newAccount();
  const code = C.newRecoveryCode();
  const rk = await C.recoveryKeys(code);
  await send("POST", "/api/setup", {
    suite: acct.suite, publicKey: b64u.encode(acct.pub), wrappedPriv: b64u.encode(acct.wrappedPriv), credentialId: res.credentialId,
    slot: b64u.encode(await C.wrapAMK(acct.amk, await C.kekFromPRF(res.prf))),
    recoverySlot: b64u.encode(await C.wrapAMK(acct.amk, rk.kek)), recoveryAuth: b64u.encode(rk.auth),
  });
  await adopt(res.user, acct.amk, newRing(acct));
  await showRecoveryCode(code, "Save your recovery code");
}

async function recoverWithCode(username, code) {
  const rk = await C.recoveryKeys(code);
  const res = await send("POST", "/api/recover", { username, auth: b64u.encode(rk.auth) });
  const amk = await C.unwrapAMK(b64u.decode(res.slot), rk.kek);
  trace("Master key unwrapped with the recovery code", "key");
  await adopt(res.user, amk, await openRing(amk, res.account));
  maybeAutoRotate(); // not awaited: its notice counts down while you carry on
  toast("Recovered. Add a new passkey, then rotate your recovery code.");
}

/** A brand-new account's keyring: kid 1, which /api/setup also writes. */
const newRing = (acct) => ({ ring: [{ kid: 1, suite: acct.suite, pub: acct.pub, priv: acct.privateKey, retired: null }], pub: acct.pub });

/** Open every keyring private key with the AMK. account.keys is absent from servers older than the keyring. */
async function openRing(amk, account) {
  const pub = b64u.decode(account.publicKey);
  const keys = account.keys?.length ? account.keys
    : [{ kid: 1, suite: account.suite, pub: account.publicKey, wrappedPriv: account.wrappedPriv, retired: null }];
  const ring = await C.openKeyring(amk, keys, pub);
  if (ring.length > 1) trace(`Opened ${ring.length} account keys (${ring.filter((k) => k.retired).length} retired, kept for older items)`, "key");
  return { ring, pub };
}

/** Hold the AMK in memory; cache the non-extractable private keys for this device. */
async function adopt(user, amk, { ring, pub }) {
  const def = C.ringKey(ring, pub);
  state.amk = amk; state.ring = ring; state.priv = def.priv; state.pub = def.pub;
  state.macKey = await C.deviceMacKey(amk);
  // priv/pub: the default key, as caches before the keyring held it. ring: every key.
  await C.cache.put(user, { priv: def.priv, pub: def.pub, ring, macKey: state.macKey });
  localStorage.setItem("prfect.lastUser", user);
  trace(`Private key${ring.length > 1 ? "s" : ""} (and the device-check key) cached in IndexedDB as non-extractable CryptoKeys`);
  await refresh();
}

/**
 * The cached keyring, checked against what the server lists now. Caches from
 * before the keyring hold one key. If the default key isn't in the cache (it
 * was rotated on another device), the cache is stale: unlock again.
 */
function restoreRing(c, account) {
  const legacyKid = account?.keys?.find((k) => k.pub === account.publicKey)?.kid ?? 1;
  let ring = c.ring || [{ kid: legacyKid, suite: account?.suite ?? C.DEFAULT_SUITE, pub: c.pub, priv: c.priv, retired: null }];
  if (account?.keys) {
    // The server is the record of which keys are retired; the cache only holds the private halves.
    const retired = new Map(account.keys.map((k) => [k.kid, k.retired ?? null]));
    ring = ring.map((k) => ({ ...k, retired: retired.has(k.kid) ? retired.get(k.kid) : k.retired }));
  }
  if (account && !C.ringKey(ring, b64u.decode(account.publicKey))) return null;
  if (pqMissing(ring, account)) return null; // post-quantum enabled elsewhere since this cache was written
  return C.keyOrder(ring);
}

async function addPasskey(label) {
  if (!state.amk) {
    // Step 1 of 2: the new passkey needs the master key, which isn't kept across reloads.
    toast("Step 1 of 2: confirm with your current passkey. Then choose where to save the new one.");
    await unlockWithPasskey({ username: state.me.user });
  }
  const reg = await W.register({ label });
  let prf;
  try { prf = await prfForNewPasskey(reg); }
  catch (e) {
    // It registered but turned out unable to unlock anything: take it back out.
    await send("DELETE", `/api/credentials/${reg.credentialId}`).catch(() => {});
    W.signalGone(reg.credentialId);
    await refresh();
    throw e.message.includes("PRF") ? new Error(W.NO_PRF) : e;
  }
  const kek = await C.kekFromPRF(prf).finally(() => C.wipe(prf));
  const slot = await C.wrapAMK(state.amk, kek);
  await send("POST", "/api/slots", { credentialId: reg.credentialId, slot: b64u.encode(slot) });
  trace(`Added key slot for “${label}”: same master key, wrapped under a new PRF`, "key");
  await refresh();
}

async function rotateRecovery() {
  if (!state.amk) await unlockWithPasskey({ username: state.me.user });
  const code = C.newRecoveryCode();
  const rk = await C.recoveryKeys(code);
  await send("POST", "/api/recovery", { slot: b64u.encode(await C.wrapAMK(state.amk, rk.kek)), auth: b64u.encode(rk.auth) });
  trace("Recovery slot replaced; the old code no longer works", "key");
  await showRecoveryCode(code, "Your new recovery code");
}

async function lock() {
  if (!(await leaveDatabase("lock"))) return;
  if (state.me) await C.cache.del(state.me.user);
  state.amk = state.priv = state.pub = state.ring = state.macKey = null;
  closePreview();
  for (const pair of [...state.pairs.values()]) await endPairing(pair, "tab locked");
  trace("Locked: dropped master key from memory and the private key from IndexedDB");
  await refresh();
}

// ---- vault ----
// An item is one file, or one folder sealed as a .tar.gz (folder.go, tar.js).
// Its title lives in a separate small sealed box (the label), so the list can
// show names as soon as you unlock, and renaming never re-encrypts the item.

const MAX_ITEM = 64 << 20; // must match maxBlob in server.go
const SQLITE_TYPE = "application/vnd.sqlite3";
const accountPub = () => state.pub || (state.me?.account && b64u.decode(state.me.account.publicKey));
const suiteId = () => state.me?.account?.suite ?? C.DEFAULT_SUITE;

/** Read a dropped directory entry recursively: [{ path, file }]. */
async function walkEntry(entry, prefix = "") {
  if (entry.isFile) return [{ path: prefix + entry.name, file: await new Promise((res, rej) => entry.file(res, rej)) }];
  const reader = entry.createReader();
  const out = [];
  for (;;) { // readEntries returns batches until an empty one
    const batch = await new Promise((res, rej) => reader.readEntries(res, rej));
    if (!batch.length) break;
    for (const e of batch) out.push(...(await walkEntry(e, `${prefix}${entry.name}/`)));
  }
  return out;
}

/** Top-level dropped things -> items: { kind: "file", file } | { kind: "folder", name, files }. */
async function itemsFromDrop(dt) {
  const entries = [...dt.items].map((i) => ({ entry: i.webkitGetAsEntry?.(), file: i.getAsFile() }));
  const items = [];
  for (const { entry, file } of entries) {
    if (entry?.isDirectory) {
      const files = (await walkEntry(entry)).map((f) => ({ ...f, path: f.path.slice(entry.name.length + 1) }));
      items.push({ kind: "folder", name: entry.name, files });
    } else if (file) items.push({ kind: "file", file });
  }
  return items;
}

/** <input webkitdirectory> gives a flat list with relative paths; group by top folder. */
function itemsFromFolderInput(fileList) {
  const folders = new Map();
  for (const file of fileList) {
    const [top, ...rest] = file.webkitRelativePath.split("/");
    if (!folders.has(top)) folders.set(top, []);
    folders.get(top).push({ path: rest.join("/"), file });
  }
  return [...folders].map(([name, files]) => ({ kind: "folder", name, files }));
}

async function sealItem(item) {
  const pub = accountPub();
  if (item.kind === "db") {
    const name = `${item.title.replace(/[\/:]/g, "-")}.sqlite`;
    return { title: item.title, content: item.bytes, meta: { name, type: SQLITE_TYPE, size: item.bytes.length, kind: "database", source: "browser", modified: Math.floor(Date.now() / 1000) }, label: { title: item.title, kind: "database" }, pub };
  }
  if (item.kind === "credset") {
    const content = new TextEncoder().encode(JSON.stringify({ v: 1, members: item.members }));
    const meta = { name: item.title, type: CRED_SET_TYPE, size: content.length, kind: CRED_SET_KIND, source: "browser", modified: Math.floor(Date.now() / 1000) };
    return { title: item.title, content, meta, label: { title: item.title, kind: CRED_SET_KIND, files: item.members.length }, pub };
  }
  if (item.kind === "cred") {
    const content = new TextEncoder().encode(JSON.stringify(item.cred));
    const meta = { name: item.title, type: CRED_TYPE, size: content.length, kind: "credential", source: "browser", modified: Math.floor(Date.now() / 1000) };
    return { title: item.title, content, meta, label: { title: item.title, kind: "credential" }, pub };
  }
  if (item.kind === "folder") {
    const files = [];
    for (const f of item.files) files.push({ path: f.path, data: new Uint8Array(await f.file.arrayBuffer()), mtime: f.file.lastModified / 1000 });
    const tgz = await writeTarGz(files);
    const meta = { name: item.name, type: "application/gzip", size: tgz.length, kind: "folder", files: files.length, source: "browser", modified: Math.floor(Date.now() / 1000) };
    return { title: item.name, content: tgz, meta, label: { title: item.name, kind: "folder", files: files.length }, pub };
  }
  const f = item.file;
  const content = new Uint8Array(await f.arrayBuffer());
  const meta = { name: f.name, type: f.type, size: f.size, source: "browser", modified: Math.floor(f.lastModified / 1000) };
  const kind = isSQLite(content) ? "database" : "file"; // SQLite files open in the database editor
  if (kind === "database") Object.assign(meta, { type: SQLITE_TYPE, kind });
  return { title: f.name, content, meta, label: { title: f.name, kind }, pub };
}

async function upload(items) {
  for (const item of items) {
    const it = await sealItem(item);
    if (it.content.length > MAX_ITEM) throw new Error(`${it.title} is ${fmtBytes(it.content.length)}${item.kind === "folder" ? " compressed" : ""}: over the ${MAX_ITEM >> 20} MB per-item limit`);
    const suite = item.suite ?? uploadSuite(); // the item's own choice, else the upload form's (post-quantum section)
    const pub = writePub(suite);
    const box = await C.seal(pub, it.meta, it.content, suite);
    const label = await C.sealLabel(pub, it.label, suite);
    const r = await fetch("/api/blobs", { method: "POST", body: box, headers: { "Content-Type": "application/octet-stream", "X-Prfect-Label": b64u.encode(label) } });
    if (!r.ok) throw new Error((await r.json()).error);
    item.id = (await r.json()).id;
    trace(`Sealed ${item.kind === "folder" ? `folder “${it.title}” (${it.label.files} files, gzipped tar)` : it.title} to the account ${suite === PQ ? "post-quantum (X-Wing) " : ""}public key${state.priv ? "" : " (while locked: sealing needs no secret)"}`);
  }
  await renderVault();
}

// Decrypted labels, keyed by the sealed bytes so a rename shows up.
const labels = new Map();
async function labelOf(b) {
  if (!b.label || !state.priv) return null;
  if (!labels.has(b.label)) labels.set(b.label, await C.openLabelAny(state.ring, b64u.decode(b.label)).catch(() => null));
  return labels.get(b.label);
}

/** suite: the item's own (a label is sealed with its item's suite; the server checks). */
async function relabel(id, label, suite = suiteId()) {
  const sealed = await C.sealLabel(writePub(suite), label, suite);
  await send("PATCH", `/api/blobs/${id}`, { label: b64u.encode(sealed) });
}

const MIME = { txt: "text/plain", md: "text/plain", csv: "text/plain", json: "application/json", js: "text/plain", go: "text/plain", py: "text/plain",
  html: "text/plain", css: "text/plain", yml: "text/plain", yaml: "text/plain", png: "image/png", jpg: "image/jpeg", jpeg: "image/jpeg",
  gif: "image/gif", webp: "image/webp", svg: "image/svg+xml", heic: "image/heic", mp4: "video/mp4", mov: "video/quicktime", webm: "video/webm", pdf: "application/pdf" };
const mimeOf = (name) => MIME[name.split(".").pop().toLowerCase()] || "";

/** Image, video or text preview of decrypted bytes (or nothing). */
function previewNode(url, type, content) {
  if (type?.startsWith("image/") && type !== "image/svg+xml") return h("img", { src: url });
  if (type?.startsWith("video/")) return h("video", { src: url, controls: true });
  if (!type || type.startsWith("text/") || /json|xml|javascript|svg/.test(type)) return h("pre", {}, dec.decode(content.slice(0, 64 * 1024)));
  return null;
}
const dec = new TextDecoder();

function objectURL(bytes, type) {
  const url = URL.createObjectURL(new Blob([bytes], { type: type || "application/octet-stream" }));
  state.openUrls.push(url);
  return url;
}

async function openBlob(b) {
  if (!state.priv) { toast("Locked: unlock with a passkey to decrypt", true); return; }
  if (!(await leaveDatabase())) return;
  const resp = await fetch(`/api/blobs/${b.id}`);
  const version = Number(resp.headers.get("X-Prfect-Version") || 1);
  const box = await resp.arrayBuffer();
  b.suite = C.boxSuite(box); // saves and renames keep it
  const { meta, content } = await C.openAny(state.ring, box);
  const label = await labelOf(b);
  const title = label?.title || meta.name;
  trace(`Opened #${b.id} (${title}) locally`, "key");
  if (!b.label && new Uint8Array(box)[0] !== 1) { // older item: give it a title now that we know its name
    await relabel(b.id, { title: meta.name, kind: meta.kind === "folder" ? "folder" : "file", files: meta.files }, b.suite);
    renderVault();
  }
  closePreview();
  state.openId = b.id;
  const pv = $("#preview");
  if (meta.kind === "database") return openDatabase(b, meta, content, title, version);
  if (meta.kind === "credential") return openCredential(b, content, title);
  if (meta.kind === CRED_SET_KIND) return openCredentialSet(b, content, title, version);
  if (meta.kind === "folder") {
    const files = await readTarAny(content);
    const total = files.reduce((n, f) => n + f.data.length, 0);
    const shown = h("div", { class: "pv-file" });
    pv.replaceChildren(
      h("div", { class: "pv-head" }, h("strong", {}, `📁 ${title}`),
        h("span", { class: "muted" }, ` ${files.length} files · ${fmtBytes(total)} · from ${meta.source || "?"}`), suiteTag(b.suite),
        h("a", { href: objectURL(content, "application/gzip"), download: `${meta.name}.tar.gz`, class: "btn small" }, "Download .tar.gz"),
        h("button", { class: "small ghost", onclick: closePreview }, "Close")),
      h("ul", { class: "list files" }, ...files.map((f) => {
        const type = mimeOf(f.path);
        const url = objectURL(f.data, type);
        return h("li", { class: "item" }, h("span", { class: "dot" }),
          h("div", {}, h("button", { class: "linkish", onclick: () => shown.replaceChildren(previewNode(url, type, f.data) || h("p", { class: "muted" }, "No preview for this type.")) }, f.path),
            h("div", { class: "meta" }, fmtBytes(f.data.length))),
          h("div", { class: "acts" }, h("a", { href: url, download: f.path.split("/").pop(), class: "btn small ghost" }, "Download")));
      })),
      shown);
  } else {
    const url = objectURL(content, meta.type);
    pv.replaceChildren(h("div", { class: "pv-head" },
      h("strong", {}, title),
      h("span", { class: "muted" }, ` ${fmtBytes(meta.size)} · from ${meta.source || "?"}`), suiteTag(b.suite),
      h("a", { href: url, download: meta.name, class: "btn small" }, "Download"),
      h("button", { class: "small ghost", onclick: closePreview }, "Close")));
    const node = previewNode(url, meta.type, content);
    if (node) pv.append(node);
  }
  pv.hidden = false;
}

/** Drop decrypted plaintext from the page: the DOM nodes and every blob: URL. */
function closePreview() {
  if (state.dbEdit) { state.dbEdit.db.close(); state.dbEdit = null; }
  const pv = $("#preview");
  pv.replaceChildren();
  pv.hidden = true;
  for (const u of state.openUrls) URL.revokeObjectURL(u);
  state.openUrls = [];
  state.openId = null;
}

// ---- credentials: secrets `prfect run` adds to requests (run.go) ----

const CRED_TYPE = "application/vnd.prfect.credential+json";
const HOST_RE = /^(\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*(:[0-9]{1,5})?$/;
const ENV_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const CRED_PRESETS = {
  // header: for requests that carry no key (plain curl). gh and the SDKs send
  // their own, with the placeholder, so it's never added on top of theirs.
  GitHub: { hosts: "api.github.com, github.com, uploads.github.com", env: "GH_TOKEN", header: "Authorization: Bearer {secret}" },
  OpenAI: { hosts: "api.openai.com", env: "OPENAI_API_KEY", header: "Authorization: Bearer {secret}" },
  Anthropic: { hosts: "api.anthropic.com", env: "ANTHROPIC_API_KEY", header: "x-api-key: {secret}" },
};

/** The same checks as parseCredential in run.go, so mistakes show up here. */
function checkCredential(c) {
  if (!c.secret) throw new Error("Paste the secret");
  if (/[\r\n\0]/.test(c.secret)) throw new Error("The secret can't contain line breaks");
  if (!c.hosts.length) throw new Error("Add at least one host the secret may be sent to");
  for (const host of c.hosts) {
    if (!HOST_RE.test(host) || /^[0-9.]+(:\d+)?$/.test(host)) throw new Error(`“${host}” isn't a host name: no https://, path or IP address`);
  }
  if (c.env && !ENV_RE.test(c.env)) throw new Error(`“${c.env}” isn't a variable name`);
  if (c.header && !/^[A-Za-z0-9-]+:.*\{secret\}/.test(c.header)) throw new Error("A header looks like “Authorization: Bearer {secret}”");
  if (!c.env && !c.header) throw new Error("Give an env variable, a header, or both");
  return c;
}

async function newCredential() {
  const field = (label, input, hint) => h("label", { class: "field" }, h("span", {}, label), input, hint && h("span", { class: "muted" }, hint));
  const name = h("input", { placeholder: "e.g. GitHub (work)", maxlength: 120 });
  const secret = h("input", { type: "password", autocomplete: "off", spellcheck: "false", placeholder: "the API key or token" });
  const hosts = h("input", { placeholder: "api.example.com, *.example.com", spellcheck: "false" });
  const env = h("input", { placeholder: "e.g. GH_TOKEN", spellcheck: "false" });
  const header = h("input", { placeholder: "optional, e.g. Authorization: Bearer {secret}", spellcheck: "false" });
  const pq = pqChoice();
  const presets = h("div", { class: "row wrap" }, h("span", { class: "muted" }, "Presets:"),
    ...Object.entries(CRED_PRESETS).map(([k, v]) => h("button", { type: "button", class: "small ghost", onclick: () => {
      hosts.value = v.hosts; env.value = v.env; header.value = v.header;
      if (!name.value) name.value = k;
    } }, k)));
  const cred = await modal({
    title: "New credential",
    body: [
      h("p", { class: "muted" }, "Sealed into your vault like any item. ", h("code", {}, "prfect run"), " gives the command a placeholder, and adds the real secret only to HTTPS requests to these hosts."),
      presets,
      field("Name", name),
      field("Secret", secret),
      field("Hosts", hosts, "Where the secret may go. Nowhere else ever gets it."),
      field("Env variable", env, "The command reads its key from here; it gets the placeholder."),
      field("Header", header, "Optional. Added only when a request has no such header, so plain curl works too. Tools that read the env variable send their own."),
      pq.el,
    ],
    actions: [{ label: "Cancel", value: null }, { label: "Seal credential", kind: "", run: async () => {
      const c = { v: 1, secret: secret.value.trim(), hosts: hosts.value.toLowerCase().split(/[\s,]+/).filter(Boolean) };
      if (env.value.trim()) c.env = env.value.trim();
      if (header.value.trim()) c.header = header.value.trim();
      return { title: name.value.trim() || c.hosts[0] || "Credential", cred: checkCredential(c) };
    } }],
    onOpen: () => name.focus(),
    cancel: null,
  });
  if (!cred) return;
  const item = { kind: "cred", ...cred, suite: pq.suite() };
  await upload([item]);
  toast(`Sealed. Use it with: prfect run --cred ${item.id} -- <command>`);
}

function openCredential(b, content, title) {
  let c;
  try { c = JSON.parse(dec.decode(content)); } catch { throw new Error(`“${title}” isn't a valid credential`); }
  const shown = h("code", {}, "•".repeat(Math.min(24, c.secret.length)));
  let revealed = false;
  const cmd = h("code", { id: "cred-cmd" }, `prfect run${serverFlag()} --cred ${b.id} -- ${c.env === "GH_TOKEN" ? "gh api user" : "your-command"}`);
  $("#preview").replaceChildren(
    h("div", { class: "pv-head" }, h("strong", {}, `🔑 ${title}`), h("span", { class: "muted" }, ` credential #${b.id}`), suiteTag(b.suite),
      h("button", { class: "small ghost push", onclick: closePreview }, "Close")),
    facts([
      ["Sent only to", c.hosts.join(", ")],
      c.env && ["Env variable", h("code", {}, c.env), "gets a placeholder"],
      c.header && ["Header", h("code", {}, c.header)],
      ["Secret", h("span", {}, shown, " ", h("button", { class: "linkish", onclick: (e) => {
        revealed = !revealed;
        shown.textContent = revealed ? c.secret : "•".repeat(Math.min(24, c.secret.length));
        e.target.textContent = revealed ? "Hide" : "Reveal";
      } }, "Reveal"))],
    ]),
    runCmds(b.id, c.env === "GH_TOKEN" ? "gh api user" : "your-command"));
  $("#preview").hidden = false;
}

/** The Use and In Docker lines for a credential or set. */
function runCmds(id, example) {
  const line = (step, elId, text) => h("li", {}, h("span", { class: "step" }, step), h("code", { id: elId }, text),
    h("button", { type: "button", class: "small ghost", "data-copy": elId }, "Copy"));
  return h("ol", { class: "cmds mt12" },
    line("Use", "cred-cmd", `prfect run${serverFlag()} --cred ${id} -- ${example}`),
    line("In Docker", "cred-docker", `prfect run${serverFlag()} --cred ${id} --docker -- docker run --rm your-image`));
}

// A credential set: several credentials approved together (run.go).
const CRED_SET_KIND = "credential-set";
const CRED_SET_TYPE = "application/vnd.prfect.credential-set+json";

/** Every credential in the vault, by title. */
async function vaultCredentials() {
  const blobs = (await get("/api/blobs")) || [];
  const out = [];
  for (const b of blobs) {
    const label = await labelOf(b);
    if (label?.kind === "credential") out.push({ id: b.id, title: label.title });
  }
  return out;
}

/** The form for a new set, or for editing one ({ b, title, members, version }). */
async function credentialSetForm(existing) {
  const creds = await vaultCredentials();
  if (!creds.length) throw new Error("Make a credential first: a set groups credentials");
  const name = h("input", { value: existing?.title || "", placeholder: "e.g. Agent tools", maxlength: 120 });
  const boxes = creds.map((c) => h("input", { type: "checkbox", value: c.id, checked: !!existing?.members.includes(c.id) }));
  const missing = existing?.members.filter((m) => !creds.some((c) => c.id === m)) || [];
  const pq = existing ? null : pqChoice(); // an edit keeps the set's suite
  return modal({
    title: existing ? `Edit “${existing.title}”` : "New credential set",
    body: [
      h("p", { class: "muted" }, h("code", {}, "prfect run --cred <set>"), " asks for all of these at once, in one approval. Each secret still goes only to its own hosts."),
      h("label", { class: "field" }, h("span", {}, "Name"), name),
      h("div", { class: "field" }, h("span", {}, "Credentials"),
        h("ul", { class: "checks" }, ...creds.map((c, i) => h("li", {}, h("label", {}, boxes[i], ` 🔑 ${c.title} `, h("span", { class: "muted" }, `#${c.id}`)))))),
      missing.length > 0 && h("p", { class: "muted" }, `Saving drops ${missing.map((m) => `#${m}`).join(", ")}: no longer in the vault.`),
      pq?.el,
    ],
    actions: [{ label: "Cancel", value: null }, { label: existing ? "Save" : "Seal set", kind: "", run: async () => {
      const members = boxes.filter((x) => x.checked).map((x) => Number(x.value));
      if (!members.length) throw new Error("Pick at least one credential");
      return { title: name.value.trim() || "Credential set", members, ...(pq && { suite: pq.suite() }) };
    } }],
    onOpen: () => name.focus(),
    cancel: null,
  });
}

async function newCredentialSet() {
  const set = await credentialSetForm();
  if (!set) return;
  const item = { kind: "credset", ...set };
  await upload([item]);
  toast(`Sealed. Use it with: prfect run --cred ${item.id} -- <command>`);
}

async function openCredentialSet(b, content, title, version) {
  let members;
  try { members = JSON.parse(dec.decode(content)).members; } catch { throw new Error(`“${title}” isn't a valid credential set`); }
  const rows = [];
  for (const m of members) {
    const o = await openForRequest(m);
    let c = null;
    try { c = !o.error && o.meta.kind === "credential" && JSON.parse(dec.decode(o.content)); } catch {}
    rows.push(c
      ? h("li", {}, h("strong", {}, `🔑 ${o.meta.name}`), h("span", { class: "muted" }, ` #${m} → `), c.hosts.join(", "))
      : h("li", { class: "muted" }, `#${m}: missing or not a credential`));
  }
  const edit = async () => {
    const set = await credentialSetForm({ b, title, members, version });
    if (!set) return;
    const it = await sealItem({ kind: "credset", ...set });
    const suite = b.suite ?? suiteId(); // a new version keeps the item's suite
    const box = await C.seal(writePub(suite), it.meta, it.content, suite);
    const r = await fetch(`/api/blobs/${b.id}`, { method: "PUT", body: box, headers: { "Content-Type": "application/octet-stream", "If-Match": String(version) } });
    const j = await r.json().catch(() => ({}));
    if (r.status === 409) throw new Error("This set changed in another tab: close it and open it again");
    if (!r.ok) throw new Error(j.error || `save failed (${r.status})`);
    await relabel(b.id, it.label, suite);
    trace(`Re-sealed credential set “${set.title}” (${set.members.length} credentials)`, "key");
    await renderVault();
    const fresh = ((await get("/api/blobs")) || []).find((x) => x.id === b.id);
    if (fresh) await openBlob(fresh);
  };
  $("#preview").replaceChildren(
    h("div", { class: "pv-head" }, h("strong", {}, `🗝️ ${title}`), h("span", { class: "muted" }, ` credential set #${b.id}`), suiteTag(b.suite),
      h("button", { class: "small ghost push", onclick: (e) => guard(e.target, edit) }, "Edit"),
      h("button", { class: "small ghost", onclick: closePreview }, "Close")),
    h("ul", { class: "credlist" }, ...rows),
    runCmds(b.id, "your-command"));
  $("#preview").hidden = false;
}

// ---- database editor (db.js) ----

const dirty = () => !!state.dbEdit && state.dbEdit.db.mark() !== state.dbEdit.saved;

async function newDatabase() {
  if (!state.priv) throw new Error("Unlock first to create a database");
  const input = h("input", { value: "Untitled database", maxlength: 120 });
  const pq = pqChoice();
  const title = await modal({
    title: "New database",
    body: [h("p", { class: "muted" }, "An empty SQLite database, sealed into your vault. You edit it here, in memory; Save re-seals it."), input, pq.el],
    actions: [{ label: "Cancel", value: null }, { label: "Create", kind: "", run: async () => input.value.trim() || "Untitled database" }],
    onOpen: () => { input.focus(); input.select(); input.addEventListener("keydown", (e) => { if (e.key === "Enter") e.target.closest("dialog").querySelector("button:last-child").click(); }); },
    cancel: null,
  });
  if (!title) return;
  const db = await Database.open(null);
  const bytes = db.export();
  db.close();
  const item = { kind: "db", title, bytes, suite: pq.suite() };
  await upload([item]);
  const blobs = await get("/api/blobs");
  const b = blobs.find((x) => x.id === item.id);
  if (b) await openBlob(b);
}

async function openDatabase(b, meta, content, title, version) {
  let db;
  try { db = await Database.open(content); }
  catch (e) { throw new Error(`Couldn't open “${title}” as a database: ${e.message}`); }
  state.dbEdit = { b, db, title, name: meta.name, version, saved: db.mark(), table: null, result: null };
  trace(`Opened database “${title}” (v${version}) in this tab's memory with SQLite ${db.sqlite3.version.libVersion} (WebAssembly)`, "key");
  const tables = db.tables();
  state.dbEdit.table = tables[0]?.name || null;
  renderDatabase();
}

function cellText(v) {
  if (v === null || v === undefined) return h("span", { class: "null" }, "NULL");
  if (v instanceof Uint8Array) return h("span", { class: "null" }, `<blob ${v.length} B>`);
  return String(v);
}
const parseCell = (s) => s === "NULL" ? null : /^-?\d+(\.\d+)?(e-?\d+)?$/i.test(s.trim()) ? Number(s) : s;

function resultTable(columns, rows, { rowids, onEdit, onDelete } = {}) {
  if (!columns.length) return h("p", { class: "muted" }, "No columns.");
  return h("div", { class: "grid-wrap" }, h("table", { class: "dbgrid" },
    h("thead", {}, h("tr", {}, ...columns.map((c) => h("th", {}, c)), onDelete && h("th", {}))),
    h("tbody", {}, ...rows.map((r, i) => h("tr", {},
      ...r.map((v, j) => h("td", {
        title: onEdit ? "Double-click to edit" : "",
        ondblclick: onEdit && ((e) => editCell(e.currentTarget, v, (nv) => onEdit(rowids[i], columns[j], nv))),
      }, cellText(v))),
      onDelete && h("td", { class: "rowdel" }, h("button", { class: "x", title: "Delete row (click twice)", onclick: (e) => confirmThen(e.target, () => onDelete(rowids[i])) }, "×")))))));
}

function editCell(td, value, commit) {
  const input = h("input", { value: value === null ? "NULL" : value instanceof Uint8Array ? "" : String(value), class: "cell" });
  const finish = (save) => {
    if (save) guard(null, async () => { commit(parseCell(input.value)); renderDatabase(); });
    else renderDatabase();
  };
  input.addEventListener("keydown", (e) => { if (e.key === "Enter") finish(true); if (e.key === "Escape") finish(false); });
  input.addEventListener("blur", () => finish(true), { once: true });
  td.replaceChildren(input);
  input.focus();
  input.select();
}

function renderDatabase() {
  const d = state.dbEdit;
  if (!d) return;
  const { db } = d;
  const tables = db.tables();
  const isDirty = dirty();
  const pv = $("#preview");
  let main;
  if (d.result) {
    const r = d.result;
    main = [h("div", { class: "row" }, h("strong", {}, "Result"), h("span", { class: "muted" }, r.error ? "" : ` ${r.rows.length} row${r.rows.length === 1 ? "" : "s"}${r.changed ? ` · ${r.changed} changed` : ""}`),
      h("button", { class: "small ghost", style: "margin-left:auto", onclick: () => { d.result = null; renderDatabase(); } }, "Back to table")),
      r.error ? h("pre", { class: "err" }, r.error) : r.columns.length ? resultTable(r.columns, r.rows) : h("p", { class: "muted" }, "Done.")];
  } else if (d.table) {
    const t = tables.find((x) => x.name === d.table);
    const data = db.browse(d.table);
    const editable = t?.type === "table" && data.rowids;
    const total = db.count(d.table);
    main = [h("div", { class: "row" }, h("strong", {}, d.table), h("span", { class: "muted" }, ` ${total} row${total === 1 ? "" : "s"}${total > data.rows.length ? `, first ${data.rows.length} shown` : ""}${editable ? " · double-click a cell to edit" : " · read-only"}`),
      editable && h("button", { class: "small ghost", style: "margin-left:auto", onclick: () => guard(null, async () => { db.insert(d.table); renderDatabase(); }) }, "+ Row")),
      resultTable(data.columns, data.rows, editable ? {
        rowids: data.rowids,
        onEdit: (rowid, col, v) => db.update(d.table, rowid, col, v),
        onDelete: (rowid) => { db.remove(d.table, rowid); renderDatabase(); },
      } : {})];
  } else main = [h("p", { class: "muted" }, "No tables yet. Create one in the console below, e.g. ", h("code", {}, "CREATE TABLE notes (title TEXT, body TEXT);"))];

  const sql = h("textarea", { class: "sql", rows: 3, placeholder: "SQL… (⌘/Ctrl + Enter to run)", spellcheck: "false" }, d.sql || "");
  const run = () => guard(null, async () => {
    d.sql = sql.value;
    try { d.result = db.run(sql.value); }
    catch (e) { d.result = { error: e.message.replace(/^SQLITE_\w+: sqlite3 result code \d+: /, "") }; }
    const after = db.tables();
    if (d.table && !after.some((x) => x.name === d.table)) d.table = after[0]?.name || null;
    if (!d.table && after[0]) d.table = after[0].name;
    renderDatabase();
  });
  sql.addEventListener("keydown", (e) => { if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) { e.preventDefault(); run(); } });

  pv.replaceChildren(
    h("div", { class: "pv-head" }, h("strong", {}, `🗄️ ${d.title}`),
      h("span", { class: "pill " + (isDirty ? "warn" : "ok"), id: "db-state" }, isDirty ? "unsaved changes" : `saved · v${d.version}`), suiteTag(d.b.suite),
      h("button", { class: "small" + (isDirty ? "" : " ghost"), id: "db-save", style: "margin-left:auto", onclick: (e) => guard(e.target, saveDatabase) }, "Save"),
      h("button", { class: "small ghost", onclick: () => { // export only when asked: it copies the whole database
        const a = h("a", { href: objectURL(db.export(), SQLITE_TYPE), download: /\.(sqlite3?|db)$/i.test(d.name) ? d.name : `${d.title}.sqlite` });
        a.click();
      } }, "Download .sqlite"),
      h("button", { class: "small ghost", onclick: () => guard(null, async () => { if (await leaveDatabase()) closePreview(); }) }, "Close")),
    h("div", { class: "dbwrap" },
      h("ul", { class: "dbtables" }, ...tables.map((t) => h("li", { class: t.name === d.table && !d.result ? "on" : "" },
        h("button", { class: "linkish", onclick: () => { d.table = t.name; d.result = null; renderDatabase(); } }, `${t.type === "view" ? "👁 " : ""}${t.name}`))),
        !tables.length && h("li", { class: "muted" }, "no tables")),
      h("div", { class: "dbmain" }, ...main)),
    h("div", { class: "row sqlrow" }, sql, h("button", { class: "small", onclick: run }, "Run")));
  pv.hidden = false;
}

/** Seal the whole database as a new version of the item (Stage 1: snapshots). */
async function saveDatabase(force = false) {
  const d = state.dbEdit;
  if (!d) return;
  const bytes = d.db.export();
  if (bytes.length > MAX_ITEM) throw new Error(`The database is ${fmtBytes(bytes.length)}: over the ${MAX_ITEM >> 20} MB per-item limit`);
  const mark = d.db.mark();
  const suite = d.b.suite ?? suiteId(); // a new version keeps the item's suite
  const box = await C.seal(writePub(suite), { name: d.name, type: SQLITE_TYPE, size: bytes.length, kind: "database", source: "browser", modified: Math.floor(Date.now() / 1000) }, bytes, suite);
  const r = await fetch(`/api/blobs/${d.b.id}`, { method: "PUT", body: box, headers: { "Content-Type": "application/octet-stream", "If-Match": force ? "*" : String(d.version) } });
  const j = await r.json().catch(() => ({}));
  if (r.status === 409) {
    const choice = await modal({
      tone: "warn", title: `“${d.title}” changed somewhere else`,
      body: h("p", {}, `It's at v${j.version} now; you opened v${d.version}. Saving here would replace those changes.`),
      actions: [{ label: "Cancel", value: null }, { label: "Save as a copy", value: "copy" }, { label: "Overwrite theirs", value: "overwrite", kind: "" }],
      cancel: null,
    });
    if (choice === "overwrite") return saveDatabase(true);
    if (choice === "copy") {
      const item = { kind: "db", title: `${d.title} (copy)`, bytes, suite };
      await upload([item]);
      Object.assign(d, { b: { ...d.b, id: item.id, suite }, title: item.title, version: 1, saved: mark });
      trace(`Saved a copy as “${item.title}”`);
      return renderDatabase();
    }
    return;
  }
  if (!r.ok) throw new Error(j.error || `save failed (${r.status})`);
  d.version = j.version;
  d.saved = mark;
  trace(`Saved “${d.title}” as v${d.version}: the whole database re-sealed to your public key (${fmtBytes(bytes.length)})`, "key");
  renderDatabase();
  renderVault();
}

/** Before closing/locking/switching away from a database with unsaved changes, ask. */
async function leaveDatabase(action = "close") {
  if (!dirty()) return true;
  const d = state.dbEdit;
  const choice = await modal({
    tone: "warn", title: `Unsaved changes in “${d.title}”`,
    body: h("p", {}, action === "lock" ? "Locking drops the database from memory." : "Your changes exist only in this tab until you save."),
    actions: [{ label: "Cancel", value: null }, { label: "Discard", value: "discard" }, { label: action === "lock" ? "Save & lock" : "Save", value: "save", kind: "", focus: true }],
    cancel: null,
  });
  if (choice === "save") { await saveDatabase(); return !dirty(); }
  return choice === "discard";
}

/** Swap an item's title for an input; Enter saves, Esc cancels. */
function startRename(row, b, label) {
  const titleEl = row.querySelector("button.linkish");
  const input = h("input", { value: label.title, maxlength: 120, class: "rename" });
  const done = async (save) => {
    const t = input.value.trim();
    if (save && t && t !== label.title) {
      await relabel(b.id, { ...label, title: t }, labelSuite(b));
      trace(`Renamed #${b.id}: only its small sealed label was replaced`);
    }
    renderVault();
  };
  input.addEventListener("keydown", (e) => { if (e.key === "Enter") guard(null, () => done(true)); if (e.key === "Escape") done(false); });
  input.addEventListener("blur", () => guard(null, () => done(true)));
  titleEl.replaceWith(input);
  input.focus();
  input.select();
}

/** Destructive buttons need a second click within 3s. */
function confirmThen(btn, fn) {
  if (btn.dataset.armed) return guard(btn, fn);
  btn.dataset.armed = "1";
  const prev = btn.textContent;
  btn.textContent = "Delete?";
  btn.classList.add("armed");
  setTimeout(() => { delete btn.dataset.armed; btn.textContent = prev; btn.classList.remove("armed"); }, 3000);
}

/** A list row: dot, name with details under it, then actions on the right. */
const item = (dot, name, meta, ...acts) => h("li", { class: "item" },
  h("span", { class: "dot " + dot }),
  h("div", {}, h("strong", {}, name), meta && h("div", { class: "meta" }, meta)),
  h("div", { class: "acts" }, ...acts));

const fmtBytes = (n) => n < 1024 ? `${n} B` : n < 1 << 20 ? `${(n / 1024).toFixed(1)} KB` : `${(n / (1 << 20)).toFixed(1)} MB`;
const ago = (t) => {
  const s = Date.now() / 1000 - t;
  return s < 60 ? "just now" : s < 3600 ? `${Math.floor(s / 60)}m ago` : s < 86400 ? `${Math.floor(s / 3600)}h ago` : new Date(t * 1000).toLocaleDateString();
};

async function renderVault() {
  const blobs = (await get("/api/blobs")) || [];
  const list = $("#blobs");
  const rows = await Promise.all(blobs.map(async (b) => {
    const label = await labelOf(b);
    const icon = !state.priv ? "🔒" : { folder: "📁", database: "🗄️", credential: "🔑", [CRED_SET_KIND]: "🗝️" }[label?.kind] || "📄";
    const title = label?.title || (state.priv ? `#${b.id} (untitled: open it to name it)` : `Sealed item #${b.id}`);
    const what = label?.kind === "folder" ? `${label.files} file${label.files === 1 ? "" : "s"} · ` : label?.kind === "database" ? `database · v${b.version} · ` : label?.kind === "credential" ? "credential · " : label?.kind === CRED_SET_KIND ? `credential set · ${label.files} credential${label.files === 1 ? "" : "s"} · ` : "";
    const row = h("li", { class: "item vault" },
      h("span", { class: "icon" }, icon),
      h("div", {},
        h("button", { class: "linkish", onclick: (e) => guard(e.target, () => openBlob(b)) }, title), pqMark(b),
        h("div", { class: "meta" }, h("span", { class: "id", title: `prfect download ${b.id}` }, `#${b.id}`), ` · ${what}${fmtBytes(b.size)} sealed · via ${b.source} · ${ago(b.createdAt)}`)),
      h("div", { class: "acts" },
        label && h("button", { class: "x edit", title: "Rename", onclick: () => startRename(row, b, label) }, "✎"),
        h("button", { class: "x", title: "Delete (click twice)", onclick: (e) => confirmThen(e.target, async () => {
          await send("DELETE", `/api/blobs/${b.id}`);
          if (state.openId === b.id) closePreview();
          trace(`Deleted sealed item #${b.id}`);
          renderVault();
        }) }, "×")));
    return row;
  }));
  list.replaceChildren(...rows);
  if (!blobs.length) list.append(h("li", { class: "muted" }, "Nothing yet. Drop files or folders here, or use prfect upload."));
  $("#blob-hint").textContent = state.priv ? "Click an item to decrypt it in this tab. ✎ renames it." : "Locked: titles and contents are sealed. Uploading still works.";
}

// ---- post-quantum boxes: suite 3 (X-Wing), opt-in per item (docs/POST-QUANTUM.md) ----
// The default stays suite 2 (P-256). "Enable post-quantum boxes" adds one
// X-Wing key to the keyring, once; after that, every place an item is made
// offers "Post-quantum (X-Wing)". Saves and renames keep an item's suite
// (b.suite, read from the box), and the server checks that too.

const PQ = 3;
const PQ_COST = "About 1.1 KB bigger per item, and its key sits in this page's memory while unlocked (browsers have no ML-KEM yet).";
const pqPrefKey = () => `prfect.pqDefault.${state.me?.user}`;
/** The account's active suite-3 key as the server lists it ({ kid, pub }), or undefined. */
const pqListed = () => state.me?.account?.keys?.find((k) => k.suite === PQ && !k.retired);
const pqEnabled = () => !!pqListed();
const pqDefault = () => pqEnabled() && !!state.settings?.pqDefault; // synced settings (rotation section); was localStorage
/** The suite an item's label (and so the item) is sealed with, from its first byte. */
const labelSuite = (b) => (b.label ? C.boxSuite(b64u.decode(b.label)) : suiteId());
/** A cached ring without an active key the server lists (enabled on another device): unlock again. */
const pqMissing = (ring, account) =>
  !!account?.keys?.some((k) => k.suite === PQ && !k.retired && !C.ringKey(ring, b64u.decode(k.pub)));

/**
 * The public key to seal a suite to. Unlocked, the suite-3 key comes from the
 * keyring (opened with the master key, its seed checked against it); locked,
 * from the server's listing, as the default key does.
 */
function writePub(suite) {
  if (suite !== PQ) return accountPub();
  const k = C.activeKey(state.ring, PQ);
  if (k) return k.pub;
  const l = pqListed();
  if (!l) throw new Error("Post-quantum boxes aren't enabled for this account");
  return b64u.decode(l.pub);
}

/** The upload form's choice. */
const uploadSuite = () => ($("#pq-upload")?.checked && pqEnabled() ? PQ : suiteId());

/** Make the account's suite-3 key: once, while unlocked, never the default. */
async function enablePQ() {
  if (!state.amk) {
    toast("Confirm with your passkey: the post-quantum key is wrapped under your master key.");
    await unlockWithPasskey({ username: state.me.user }); // also reopens the keyring
  }
  if (C.activeKey(state.ring, PQ)) return;
  const k = await C.newAccountKey(state.amk, PQ);
  const { kid, fingerprint } = await send("POST", "/api/account/keys",
    { suite: PQ, pub: b64u.encode(k.pub), wrappedPriv: b64u.encode(k.wrappedPriv), makeDefault: false });
  state.ring = C.keyOrder([...state.ring, { kid, suite: PQ, pub: k.pub, priv: k.privateKey, retired: null }]);
  await C.cache.put(state.me.user, { priv: state.priv, pub: state.pub, ring: state.ring, macKey: state.macKey });
  trace(`Post-quantum boxes enabled: made an X-Wing (ML-KEM-768 + X25519) key ${fingerprint}, wrapped under your master key. Your default stays P-256.`, "key");
  toast("Post-quantum boxes enabled");
  await refresh();
}

/** A "Post-quantum (X-Wing)" checkbox for a form. Ticking it the first time enables the suite-3 key. */
function pqChoice(input = h("input", { type: "checkbox", checked: pqDefault() })) {
  input.classList.add("pq-box");
  input.addEventListener("change", () => {
    if (input.checked && !pqEnabled()) guard(null, async () => {
      try { await enablePQ(); } finally { input.checked = pqEnabled(); }
    });
  });
  const el = input.closest("label") || h("label", { class: "pq-choice" }, input, " Post-quantum (X-Wing) ", h("span", { class: "muted" }, PQ_COST));
  return { el, suite: () => (input.checked && pqEnabled() ? PQ : suiteId()) };
}

/** The small marker on suite-3 items in the list. */
const pqMark = (b) => labelSuite(b) === PQ && h("span", { class: "pill pq", title: "Post-quantum: sealed with X-Wing (ML-KEM-768 + X25519)" }, "PQ");

/** The suite, in an item's details. */
const suiteTag = (suite) => suite && h("span", { class: "pill " + (suite === PQ ? "pq" : "classic"), title: C.SUITES[suite] ? `box suite ${suite}` : "" },
  suite === PQ ? "post-quantum · X-Wing" : "P-256");

/** The account's Post-quantum boxes card. */
async function renderPQ() {
  const el = $("#pq-account");
  if (!el) return;
  const l = pqListed();
  if (!l) {
    el.replaceChildren(
      h("p", { class: "sub" }, "Seal chosen items with X-Wing (ML-KEM-768 + X25519), so a copy of them taken today stays closed even to a future quantum computer."),
      h("p", { class: "muted" }, PQ_COST),
      h("button", { id: "btn-pq-enable", class: "small", onclick: (e) => guard(e.target, enablePQ) }, "Enable post-quantum boxes"));
    return;
  }
  const fp = await C.fingerprint(b64u.decode(l.pub));
  const pref = h("input", { type: "checkbox", id: "pq-default", checked: pqDefault() });
  pref.disabled = !state.settings; // locked: the synced settings can't be read or sealed
  pref.addEventListener("change", () => guard(null, async () => {
    try { await saveSettings({ pqDefault: pref.checked }); } catch (e) { pref.checked = pqDefault(); throw e; }
    $("#pq-upload").checked = pref.checked;
  }));
  el.replaceChildren(
    h("p", { class: "sub" }, h("span", { class: "pill pq" }, "on"), " New items can be sealed post-quantum: tick ", h("em", {}, "Post-quantum (X-Wing)"), " when you add one. Your default stays P-256."),
    h("label", { class: "pq-choice" }, pref, " Default new items to post-quantum (synced, sealed to your account)"),
    h("p", { class: "muted mt6" }, "Post-quantum key ", h("code", { id: "pq-fp" }, fp), ". From a trusted device: ", h("code", {}, "prfect upload --pq"),
      "; with a token add ", h("code", {}, `--pq-pin ${fp}`), "."));
  if (!renderPQ.synced && state.settings) { $("#pq-upload").checked = pqDefault(); renderPQ.synced = true; }
}

/** `prfect upload --pq` asks for the suite-3 key over the pairing channel (pq.go). */
async function pairPQKey(pair) {
  const k = C.activeKey(state.ring, PQ);
  if (!k) {
    const reason = pqEnabled() ? "this tab's keys predate post-quantum boxes: lock and unlock it, then try again" : "post-quantum boxes aren't enabled in this vault";
    trace(`“${pair.device.label}” asked for the post-quantum key: ${reason}`, "bad");
    return pair.send({ type: "deny", reason });
  }
  await pair.send({ type: "pqkey", suite: PQ, pub: b64u.encode(k.pub) });
  trace(`Confirmed the post-quantum key ${await C.fingerprint(k.pub)} to “${pair.device.label}” for prfect upload --pq`, "key");
}

$("#pq-upload")?.parentElement?.append(h("span", { class: "muted" }, ` ${PQ_COST}`));
pqChoice($("#pq-upload"));

// ---- modals: anything that grants access gets the whole screen ----

let modalQueue = Promise.resolve();
/**
 * Show a modal; resolves with the clicked action's value (or `cancel` on Esc).
 * Modals queue, so two CLIs asking at once get two prompts, one after another.
 */
function modal({ tone = "", title, body, actions, cancel = false, onOpen, skip }) {
  const run = () => new Promise((resolve) => {
    if (skip?.()) return resolve(cancel); // e.g. the CLI left while an earlier prompt was up
    const dlg = $("#modal");
    dlg.className = tone;
    const done = (v) => { dlg.close(); resolve(v); };
    dlg.replaceChildren(
      h("h2", { class: "m-title" }, title),
      h("div", { class: "m-body" }, body),
      h("div", { class: "m-actions" }, ...actions.map((a) => h("button", {
        class: a.kind ?? "ghost", autofocus: a.focus || false, title: a.title || false, // kind "" = the filled primary button
        onclick: async (e) => {
          if (!a.run) return done(a.value);
          e.target.disabled = true;
          try { done(await a.run()); } catch (err) { e.target.disabled = false; toast(err.name === "NotAllowedError" ? "Passkey prompt cancelled" : err.message, true); }
        },
      }, a.label))));
    dlg.oncancel = (e) => { e.preventDefault(); done(cancel); };
    dlg.dismiss = () => done(cancel);
    dlg.showModal();
    onOpen?.(dlg);
  });
  const p = modalQueue.then(run);
  modalQueue = p.catch(() => {});
  return p;
}

const facts = (rows) => h("dl", { class: "facts" }, ...rows.filter(Boolean).flatMap(([k, v, note]) => [
  h("dt", {}, k), h("dd", {}, v, note && h("span", { class: "note" }, ` ${note}`)),
]));
const chip = (good, text) => h("span", { class: "chip " + (good ? "good" : "warn") }, text);
const storageChip = (st) => st === "secure-enclave"
  ? chip(true, "Secure Enclave · can't be copied off the device")
  : chip(false, "software key file · anyone who copies it can act as this device");
const netChip = (same) => same ? chip(true, "same network as this browser") : chip(false, "different network from this browser");
const spaced = (fp) => fp.match(/.{1,4}/g).join(" ");

// ---- trusted devices: `prfect login` enrolls, the vault holder approves ----

function takeEnrollLink() {
  const link = P.parseEnrollLink(location.hash);
  if (!link) return;
  history.replaceState(null, "", location.pathname + location.search);
  state.enroll = link;
}

/** Show the approval modal for a pending `prfect login`, once signed in. */
async function reviewEnrollment() {
  const link = state.enroll;
  if (!link || !state.me) return;
  state.enroll = null;
  let req;
  try { req = await get(`/api/enroll/${link.id}`); }
  catch (e) { return toast(`That device request is gone (${e.message}). Run prfect login again.`, true); }
  const r = req.request;
  const pub = b64u.decode(r.pub);
  const fp = await C.fingerprint(pub);
  if (fp !== link.fingerprint) {
    trace("Enrollment REFUSED: the server returned a different device key than the terminal created", "bad");
    await send("POST", `/api/enroll/${link.id}/deny`);
    return modal({ tone: "danger", title: "Don't trust this request",
      body: h("p", {}, "The device key the server returned doesn't match the fingerprint your terminal put in the link. Someone may be trying to add their own device. It has been denied."),
      actions: [{ label: "Close", value: false, kind: "" }] });
  }
  const name = h("input", { value: r.info.host?.replace(/\.local$/, "") || "my device", maxlength: 60 });
  const ok = await modal({
    tone: "danger",
    title: "⚠ A new device wants access to your vault",
    body: [
      h("p", {}, "If you approve, ", h("strong", {}, "programs on this device can ask this browser to decrypt your files"),
        " and can upload to your vault without a token. Only approve a device where you just ran ", h("code", {}, "prfect login"), " yourself."),
      h("div", { class: "fp" }, h("div", { class: "muted" }, "Device key fingerprint — must match your terminal"), h("code", {}, spaced(fp))),
      facts([
        ["Name", name],
        ["Computer", [r.info.host, r.info.os, r.info.arch].filter(Boolean).join(" · ") || "?", r.info.user && `user ${r.info.user}`],
        ["Key", storageChip(r.storage), "(as reported by the device)"],
        ["Network", h("span", {}, h("code", {}, r.ip), " ", netChip(req.sameIP)), "(seen by the server)"],
        ["Client", h("code", {}, r.userAgent || "?")],
        ["Requested", ago(r.createdAt)],
      ]),
      h("p", { class: "muted" }, "Approving needs your passkey. Each file still needs your OK here unless you trust the device for a while."),
    ],
    actions: [
      { label: "Deny", value: false, focus: true },
      { label: "Approve with passkey", kind: "danger", run: async () => {
        await unlockWithPasskey({ username: state.me.user }); // fresh Touch ID → master key → device-check key
        const label = name.value.trim() || "my device";
        const mac = await C.deviceMac(state.macKey, { id: r.id, label, storage: r.storage, pub });
        await send("POST", `/api/enroll/${r.id}/approve`, { label, mac: b64u.encode(mac), pin: await enrollPin(r.id, link.secret) });
        trace(`Trusted device “${label}” added: its record is MAC'd with a key only your vault holds`, "key");
        return true;
      } },
    ],
  });
  if (!ok) { await send("POST", `/api/enroll/${link.id}/deny`).catch(() => {}); trace("Device enrollment denied"); }
  await refresh();
}

const trustKey = (id) => `prfect.trust.${id}`;
const trustedUntil = (id) => Number(localStorage.getItem(trustKey(id)) || 0);

function renderDevices() {
  const devs = state.me?.devices || [];
  $("#devices").replaceChildren(...devs.flatMap((d) => [deviceRow(d), ...state.runs.filter((r) => r.device === d.id).map(runRow)]));
  if (!devs.length) $("#devices").append(h("li", { class: "muted" }, "No trusted devices yet."));
  $("#install-cmd").textContent = `curl -fsSL ${location.origin}/install | sh`;
  $("#login-cmd").textContent = `prfect login${serverFlag()}`;
  renderConnections();
}

function deviceRow(d) {
  const until = trustedUntil(d.id);
  const live = [...state.pairs.values()].some((p) => p.device.id === d.id);
  return item(live ? "ok" : "", d.label,
    `${d.storage === "secure-enclave" ? "Secure Enclave" : "software key ⚠"} · ${d.info.os || "?"} · ${live ? "connected" : `seen ${d.lastSeen ? ago(d.lastSeen) : "never"}`} · added ${ago(d.createdAt)}`,
    until > Date.now() && h("button", { class: "small ghost", title: "Stop auto-approving", onclick: () => { localStorage.removeItem(trustKey(d.id)); renderDevices(); } },
      `auto-approving until ${new Date(until).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })} ✕`),
    h("button", { class: "x", title: "Remove device (click twice)", onclick: (e) => confirmThen(e.target, async () => {
      await send("DELETE", `/api/devices/${d.id}`);
      localStorage.removeItem(trustKey(d.id));
      trace(`Removed trusted device “${d.label}”: its key no longer signs in`);
      refresh();
    }) }, "×"));
}

// ---- runs: `prfect run`s on trusted devices, which the tab can stop ----

const RUN_STALE = 20; // seconds without a check-in before a run reads as "not checking in"
const runReports = new Map(); // sealed report -> decrypted, so polling doesn't re-decrypt

async function refreshRuns() {
  if (!state.me) return;
  const r = await get("/api/runs");
  if (!r) return;
  const runs = [];
  for (const x of r.runs) {
    let rep = null;
    if (state.priv) {
      if (!runReports.has(x.sealed)) {
        runReports.set(x.sealed, await C.openAny(state.ring, b64u.decode(x.sealed))
          .then(({ meta, content }) => (meta.kind === "run" ? JSON.parse(dec.decode(content)) : null)).catch(() => null));
      }
      rep = runReports.get(x.sealed);
    }
    runs.push({ ...x, rep, stale: r.now - x.lastSeen > RUN_STALE });
  }
  runs.sort((a, b) => a.created - b.created);
  const before = JSON.stringify(state.runs.map((x) => [x.id, x.sealed, x.stale, x.stop]));
  state.runs = runs;
  if (JSON.stringify(runs.map((x) => [x.id, x.sealed, x.stale, x.stop])) !== before) renderDevices();
}

function runRow(run) {
  const rep = run.rep;
  const used = rep ? Object.values(rep.used || {}).reduce((a, b) => a + b, 0) : 0;
  const what = !rep ? (state.priv ? "a run (its report didn't open)" : "a run: unlock to see which credentials")
    : rep.mode === "serve" ? "serving exports (no command)" : rep.command;
  const until = !rep ? "" : !rep.expires ? "until the command exits" : `until ${new Date(rep.expires).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })}${rep.mode === "detached" ? " (detached)" : ""}`;
  const meta = [
    rep && rep.creds.map((c) => `${c.name} #${c.id}`).join(", "),
    until,
    rep && `${used} request${used === 1 ? "" : "s"}`,
    `started ${ago(run.created)}`,
    run.stale && `not checking in (last ${ago(run.lastSeen)})`,
  ].filter(Boolean).join(" · ");
  const li = h("li", { class: "item run" },
    h("span", { class: "dot " + (run.stale ? "warn" : "ok") }),
    h("div", {}, h("code", { class: "runcmd" }, `▸ ${what}`), h("div", { class: "meta" }, meta)),
    h("div", { class: "acts" }, run.stop
      ? h("span", { class: "muted" }, run.stale ? "asked to stop" : "stopping…")
      : h("button", { class: "small ghost", title: "Stop this run, and the command it wraps", onclick: (e) => guard(e.target, async () => {
        await send("POST", `/api/runs/${run.id}/stop`);
        trace(`Asked a run on “${(state.me.devices.find((d) => d.id === run.device) || {}).label}” to stop${rep ? ` (${what})` : ""}`);
        await refreshRuns();
      }) }, "Stop")));
  return li;
}

// Copy buttons for the commands above (data-copy names the element to copy).
document.addEventListener("click", (e) => {
  const id = e.target.closest?.("[data-copy]")?.dataset.copy;
  if (id) navigator.clipboard.writeText($("#" + id).textContent).then(() => toast("Copied"), () => toast("Couldn't copy", true));
});

// ---- pairing: trusted devices ask this tab to open files (pair.go, pair.js) ----

/** While unlocked, listen for CLIs; trusted ones connect without a click. */
async function listen() {
  if (state.listening) return;
  state.listening = true;
  const seen = new Set();
  try {
    while (state.priv && state.me) {
      const r = await fetch("/api/pair/incoming").catch(() => null);
      if (!r?.ok) { await sleep(3000); continue; }
      for (const raw of await r.json()) {
        if (seen.has(raw.id)) continue;
        seen.add(raw.id);
        accept(P.decodeIncoming(raw)).catch((e) => { trace(`Pairing failed: ${e.message}`, "bad"); });
      }
    }
  } finally { state.listening = false; }
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function accept(x) {
  if (!state.macKey) {
    toast(`${x.device.label} is trying to connect: unlock with your passkey to verify it`, true);
    return;
  }
  const problem = await P.verifyIncoming(state.macKey, x);
  if (problem) {
    trace(`Ignored a pairing claiming to be “${x.device.label}”: ${problem}`, "bad");
    toast(`Ignored an unverified device connection: ${problem}`, true);
    return;
  }
  // Answer with the key the device pinned: a retired one if it hasn't followed a rotation yet.
  const pinned = x.pinned && C.ringKey(state.ring, x.pinned);
  const pair = new P.Pairing(x, pinned ? { priv: pinned.priv, pub: pinned.pub } : { priv: state.priv, pub: state.pub });
  pair.reqs = [];
  try { await pair.connect(); }
  catch (e) { if (e.status === 409) return; throw e; } // another tab got it
  state.pairs.set(pair.id, pair);
  trace(`“${x.device.label}” connected: its signature checked out, and only your account key could answer it`, "key");
  renderDevices();
  try {
    for await (const m of pair.messages()) {
      if (m.type === "info") { pair.info = m; renderConnections(); }
      else if (m.type === "open") await pairOpen(pair, m.id, m.ttl);
      else if (m.type === "pqkey") await pairPQKey(pair);
      else if (m.type === "pin") await pairPin(pair);
      else if (m.type === "bye") break;
    }
  } finally { await endPairing(pair); }
}

/** Opens a box for the approval dialog, or says why it can't. */
async function openForRequest(id) {
  const r = await fetch(`/api/blobs/${id}`);
  if (!r.ok) return { error: "no such item" };
  const box = new Uint8Array(await r.arrayBuffer());
  try { return { box, ...(await C.openAny(state.ring, box)) }; } // key: the ring entry that opened it
  catch (e) { return { error: e.message }; }
}

async function pairOpen(pair, id, ttl) {
  const deny = (reason) => { trace(`Denied #${id} to “${pair.device.label}”: ${reason}`, "bad"); return pair.send({ type: "deny", id, reason }); };
  if (!state.priv) return deny("the tab is locked");
  const { box, meta, content, key, error } = await openForRequest(id);
  if (error) return deny(error);
  if (box[0] === 1) return deny("it's a legacy v1 item: open it in the browser and upload it again");
  const req = { id, name: meta.kind === "folder" ? `📁 ${meta.name} (folder, ${meta.files} files)` : meta.kind === "credential" ? `🔑 ${meta.name}` : meta.kind === CRED_SET_KIND ? `🗝️ ${meta.name}` : meta.name, size: meta.size, status: "asking" };
  const isCred = meta.kind === "credential" || meta.kind === CRED_SET_KIND;
  if (meta.kind === "credential") {
    try { req.creds = [{ id, name: meta.name, ...JSON.parse(dec.decode(content)) }]; } catch { return deny("not a valid credential"); }
  } else if (meta.kind === CRED_SET_KIND) {
    // Show every member, with where its secret goes: one approval covers them all.
    let ids;
    try { ids = JSON.parse(dec.decode(content)).members; } catch { return deny("not a valid credential set"); }
    req.set = true;
    req.creds = [];
    for (const m of ids) {
      const o = await openForRequest(m);
      if (o.error || o.meta.kind !== "credential") return deny(`#${m} in the set isn't a credential${o.error ? `: ${o.error}` : ""}`);
      req.creds.push({ id: m, name: o.meta.name, ...JSON.parse(dec.decode(o.content)) });
    }
  }
  pair.reqs.push(req);
  renderConnections();
  let ok;
  if (pair.approvedViaSet?.has(id) && meta.kind === "credential") {
    ok = true;
    trace(`Gave #${id} to “${pair.device.label}” as part of a set you approved`);
  } else if (trustedUntil(pair.device.id) > Date.now()) {
    ok = true;
    trace(`Auto-approved #${id} for “${pair.device.label}” (auto-approving until ${new Date(trustedUntil(pair.device.id)).toLocaleTimeString()})`);
  } else {
    ok = await askToOpen(pair, req, ttl);
  }
  if (ok && !state.priv) ok = false;
  req.status = ok ? "allowed" : "denied";
  renderConnections();
  if (!ok) return deny("denied in the browser");
  if (req.set) {
    pair.approvedViaSet ??= new Set();
    for (const c of req.creds) pair.approvedViaSet.add(c.id);
  }
  // The key that opened the box: decapsulating with any other gives a wrong secret, not an error.
  const { suite, secret } = await C.boxSecret(key.priv, key.pub, box);
  await pair.grant(id);
  await pair.send({ type: "key", id, suite, secret: b64u.encode(secret) });
  trace(`Gave “${pair.device.label}” the secret for #${id} (${meta.name}) only${isCred ? `, ${usableFor(ttl)}` : "; it downloads and decrypts the box itself"}`, "key");
}

/** How long a run asks to use credentials (--for), in words. 0: as long as its command runs. */
function usableFor(ttl) {
  if (!ttl) return "until the command exits";
  const d = Math.floor(ttl / 86400), h = Math.floor((ttl % 86400) / 3600), m = Math.round((ttl % 3600) / 60);
  return "for " + [d && `${d} day${d === 1 ? "" : "s"}`, h && `${h} hour${h === 1 ? "" : "s"}`, m && `${m} minute${m === 1 ? "" : "s"}`].filter(Boolean).join(" ");
}

function askToOpen(pair, req, ttl) {
  const d = pair.device;
  const creds = req.creds;
  return modal({
    tone: "warn",
    title: !creds ? `${d.label} wants to decrypt a file` : creds.length > 1 || req.set ? `${d.label} wants to use ${creds.length} credential${creds.length === 1 ? "" : "s"}` : `${d.label} wants to use a credential`,
    body: [
      h("div", { class: "req" }, h("strong", {}, `#${req.id}`), ` ${req.name} `, h("span", { class: "muted" }, req.set ? "credential set" : creds ? "credential" : fmtBytes(req.size))),
      facts([
        ["Command", h("code", {}, pair.info?.cmd || "prfect download")],
        creds && !req.set && ["Sent only to", h("strong", {}, creds[0].hosts.join(", "))],
        req.set && ["Credentials", h("ul", { class: "credlist" }, ...creds.map((c) => h("li", {}, h("strong", {}, `🔑 ${c.name}`), h("span", { class: "muted" }, ` #${c.id} → `), c.hosts.join(", "))))],
        creds && ["This run", h("strong", {}, `can use ${creds.length > 1 ? "them" : "it"} ${usableFor(ttl)}`)],
        ["Device", [d.info.host, d.info.os].filter(Boolean).join(" · "), `trusted since ${new Date(d.createdAt * 1000).toLocaleDateString()}`],
        ["Key", storageChip(d.storage)],
        ["Network", h("span", {}, h("code", {}, pair.ip), " ", netChip(pair.sameIP))],
      ]),
      creds
        ? h("p", { class: "muted" }, `Allowing gives prfect on this device ${creds.length > 1 ? "these secrets" : "the secret"}, in memory, for this run. The command it runs gets a placeholder; a secret is added only to HTTPS requests to its hosts, and only ${usableFor(ttl)}.`)
        : h("p", { class: "muted" }, "Allowing sends a secret that opens this one file. Your private key never leaves this tab."),
    ],
    actions: [
      { label: "Deny", value: false },
      { label: "Allow & auto-approve for 15 min", value: "trust",
        title: `Allows this, and approves ${d.label}'s requests for the next 15 minutes without asking. It doesn't change how long this run lasts.` },
      { label: "Allow once", value: true, kind: "", focus: true },
    ],
    onOpen: (dlg) => { req.dismiss = dlg.dismiss; },
    skip: () => pair.closed,
  }).then((v) => {
    if (v === "trust") { localStorage.setItem(trustKey(d.id), String(Date.now() + 15 * 60e3)); renderDevices(); v = true; }
    return v;
  });
}

async function endPairing(pair, reason) {
  if (!state.pairs.has(pair.id) && pair.closed) return;
  state.pairs.delete(pair.id);
  for (const r of pair.reqs) if (r.status === "asking") r.dismiss?.();
  await pair.end();
  trace(`“${pair.device.label}” disconnected${reason ? ` (${reason})` : ""}`);
  renderDevices();
}

function renderConnections() {
  const card = $("#pair-card");
  card.hidden = !state.pairs.size;
  card.replaceChildren(...[...state.pairs.values()].map((pair) => h("div", { class: "conn" },
    h("div", { class: "row" },
      h("span", { class: "dot ok" }),
      h("strong", {}, pair.device.label),
      h("span", { class: "pill ok" }, "connected · end-to-end"),
      pair.info && h("code", { class: "muted" }, pair.info.cmd),
      h("button", { class: "small ghost", style: "margin-left:auto", onclick: () => guard(null, () => endPairing(pair, "disconnected here")) }, "Disconnect")),
    pair.reqs.length > 0 && h("ul", { class: "list" }, ...pair.reqs.map((r) => h("li", {},
      h("strong", {}, `#${r.id}`), ` ${r.name} `, h("span", { class: "muted" }, fmtBytes(r.size)),
      h("span", { class: "acts" }, h("span", { class: "pill " + (r.status === "allowed" ? "ok" : r.status === "denied" ? "bad" : "warn") }, r.status))))))));
}

// ---- rotation: PRF salt, account key, re-sealing, tokens (docs/ROTATION.md) ----

const DAY = 86400;
const ROTATE_AFTER_DAYS = 365; // the default key is replaced on the first passkey unlock after this
const RESEAL_WORKERS = 3;

/**
 * Unwrap a passkey's slot. Sign-in asks for a second PRF output, under the
 * older salt, while some slot still uses it. If the slot only opens with that
 * one, re-wrap it under the current salt now: same Touch ID, no prompt.
 */
async function unwrapSlot(res) {
  const slot = b64u.decode(res.slot);
  try { return await C.unwrapAMK(slot, await C.kekFromPRF(res.prf)); }
  catch (e) {
    if (!res.prfSecond) throw e;
    const amk = await C.unwrapAMK(slot, await C.kekFromPRF(res.prfSecond));
    const fresh = await C.wrapAMK(amk, await C.kekFromPRF(res.prf));
    await send("POST", "/api/slots", { credentialId: res.credentialId, slot: b64u.encode(fresh), saltVersion: res.prfSaltVersion });
    trace(`“${res.label}” used an older PRF salt: its slot is re-wrapped under salt v${res.prfSaltVersion}, in the same Touch ID`, "key");
    return amk;
  }
}

/** The server's record of a ring key (created, retired), by kid. */
const keyRecord = (kid) => state.me?.account?.keys?.find((k) => k.kid === kid);
const defaultRingKey = () => state.ring && state.pub && C.ringKey(state.ring, state.pub);

/**
 * At a passkey unlock, once the default key is about a year old: a notice that
 * rotates after a short countdown unless you say Not now or turn it off
 * (synced settings). Never a blocking dialog.
 */
async function maybeAutoRotate() {
  const def = defaultRingKey();
  const rec = def && keyRecord(def.kid);
  if (!rec || state.rotating || !state.amk || $("#rotate-notice")) return;
  const age = Math.floor((Date.now() / 1000 - rec.created) / DAY);
  if (age < ROTATE_AFTER_DAYS || state.settings?.autoRotate === false) return;
  const choice = await rotationNotice(age);
  try {
    if (choice === "off") return await setAutoRotate(false);
    if (choice === "later") return trace("Key rotation put off until your next passkey unlock");
    if (!state.amk) return;
    await rotateAccountKey();
    toast("New account key in place. Old items still open; your devices follow it.");
  } catch (e) { trace(`Automatic key rotation didn't happen (it will ask again next unlock): ${e.message}`, "bad"); }
}

/**
 * Make a new key pair for the default suite and make it the default. The old
 * key stays in the ring, retired, so every old box still opens. Each trusted
 * device and token gets a statement "old → new" MAC'd under its hand-off key,
 * so it follows without a re-login, and the server can't fake one.
 */
async function rotateAccountKey() {
  state.rotating = true;
  try {
    if (!state.amk) await unlockWithPasskey({ username: state.me.user }); // the new private key is wrapped under the master key
    const old = defaultRingKey();
    const k = await C.newAccountKey(state.amk, old.suite);
    const at = Math.floor(Date.now() / 1000);
    const macs = {};
    // Vouch for "old → new" only if the old public key really is this private key's.
    if (state.macKey && (old.suite !== 2 || await C.keyMatches(old.priv, old.pub))) {
      const st = C.rotationStatement(old.suite, old.pub, k.suite, k.pub, at);
      const followers = [...(state.me.devices || []).map((d) => `device:${d.id}`), ...(state.me.tokens || []).map((t) => `token:${t.id}`)];
      for (const f of followers) macs[f] = b64u.encode(await C.rotationMac(await C.followKey(state.macKey, f), st));
    }
    const r = await send("POST", "/api/account/keys", {
      suite: k.suite, pub: b64u.encode(k.pub), wrappedPriv: b64u.encode(k.wrappedPriv), makeDefault: true,
      rotation: { oldPub: b64u.encode(old.pub), at, macs },
    });
    const ring = C.keyOrder([{ kid: r.kid, suite: k.suite, pub: k.pub, priv: k.privateKey, retired: null },
      ...state.ring.map((x) => (x.kid === old.kid ? { ...x, retired: at } : x))]);
    await adoptRing(ring, k.pub);
    trace(`Rotated the account key: kid ${r.kid} (${r.fingerprint}) is the default now. Kid ${old.kid} is retired and still opens older items. ` +
      `${Object.keys(macs).length} device${Object.keys(macs).length === 1 ? "" : "s"}/tokens got a hand-off statement only this vault could make`, "key");
    await refresh();
    await resealSettings();
    return r;
  } finally { state.rotating = false; }
}

/** Swap in a changed ring (rotation, a deleted key) and re-cache it. */
async function adoptRing(ring, pub) {
  const def = C.ringKey(ring, pub);
  state.ring = ring; state.priv = def.priv; state.pub = def.pub;
  await C.cache.put(state.me.user, { priv: def.priv, pub: def.pub, ring, macKey: state.macKey });
}

async function confirmRotate() {
  const n = (state.me.devices?.length || 0) + (state.me.tokens?.length || 0);
  const ok = await modal({
    tone: "warn", title: "Rotate your account key?",
    body: [
      h("p", {}, "prfect makes a new key pair, and everything new is sealed to it. Your old key is kept, retired, so ",
        h("strong", {}, "every item you already have still opens"), "."),
      h("p", {}, n ? `Your ${n} trusted device${n === 1 ? "" : "s"} and upload token${n === 1 ? "" : "s"} get a signed hand-off, so they follow the new key without logging in again. ` +
        "A device that never connected to a tab since it was added confirms the new key once, through an unlocked tab." : "No devices or tokens need telling."),
      h("p", {}, "Afterwards you can re-seal older items to the new key. Rotating limits what a key that leaked ", h("em", {}, "later"),
        " could open; it can't take back copies someone already took."),
      h("p", { class: "muted" }, "Needs your passkey, if this tab hasn't asked for it since it loaded."),
    ],
    actions: [{ label: "Cancel", value: false }, { label: "Rotate now", value: true, kind: "" }],
  });
  if (ok) { await rotateAccountKey(); toast("New account key in place. Old items still open."); }
}

// Re-sealing: open an item with the retired key that sealed it, seal it to
// the active key of the same suite, and replace it (If-Match, like database
// saves). Progress is kept per item version in localStorage, so it resumes.

const resealStore = () => `prfect.reseal.${state.me.user}`;
const resealDone = () => new Set(JSON.parse(localStorage.getItem(resealStore()) || "[]"));
function markResealed(b, version) {
  const s = resealDone();
  s.add(`${b.id}:${version}`);
  localStorage.setItem(resealStore(), JSON.stringify([...s].slice(-5000)));
}

/** Items that may still need a retired key: older than the newest active key, or titled with a retired key. */
async function resealCandidates() {
  const keys = state.me?.account?.keys || [];
  if (!state.ring || !keys.some((k) => k.retired)) return [];
  const newest = Math.max(...keys.filter((k) => !k.retired).map((k) => k.created));
  const done = resealDone();
  const out = [];
  for (const b of (await get("/api/blobs")) || []) {
    if (done.has(`${b.id}:${b.version}`)) continue;
    let labelOld = false;
    if (b.label) labelOld = !!(await C.openAny(state.ring, b64u.decode(b.label)).then((r) => r.key.retired, () => false));
    if (labelOld || b.createdAt <= newest) out.push(b);
  }
  return out;
}

/** The active key for a box's suite (legacy v1 boxes are P-256, so suite 2's). */
const activeFor = (box) => state.ring.find((k) => k.suite === (box[0] === 1 ? 2 : box[0]) && !k.retired);

async function resealOne(b, job) {
  if (state.dbEdit?.b.id === b.id) { job.skipped++; return; } // open in the editor: its own save will re-seal it
  const resp = await fetch(`/api/blobs/${b.id}`);
  if (!resp.ok) { job.skipped++; return; }
  const version = Number(resp.headers.get("X-Prfect-Version") || 1);
  const box = new Uint8Array(await resp.arrayBuffer());
  const opened = await C.openAny(state.ring, box);
  let label = null; // a re-sealed title, if its key is retired too
  if (b.label) {
    const lb = b64u.decode(b.label);
    const l = await C.openAny(state.ring, lb).catch(() => null);
    const lt = l?.key.retired && activeFor(lb);
    if (lt) label = await C.seal(lt.pub, l.meta, l.content, lt.suite);
  }
  const target = opened.key.retired && activeFor(box);
  if (opened.key.retired && !target) { job.stuck++; return; } // no active key for that suite: leave it be
  if (target) {
    const sealed = await C.seal(target.pub, opened.meta, opened.content, target.suite);
    const headers = { "Content-Type": "application/octet-stream", "If-Match": String(version) };
    if (label) headers["X-Prfect-Label"] = b64u.encode(label);
    const r = await fetch(`/api/blobs/${b.id}`, { method: "PUT", body: sealed, headers });
    if (r.status === 409) { job.skipped++; return; } // changed meanwhile: the next pass looks again
    if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || `re-seal #${b.id}: ${r.status}`);
    markResealed(b, (await r.json()).version);
    job.resealed++;
  } else {
    if (label) await send("PATCH", `/api/blobs/${b.id}`, { label: b64u.encode(label) });
    markResealed(b, version);
    if (label) job.resealed++; else job.current++;
  }
}

async function reseal() {
  if (state.reseal?.running) return;
  const queue = await resealCandidates();
  const job = state.reseal = { running: true, total: queue.length, done: 0, resealed: 0, current: 0, skipped: 0, stuck: 0, failed: 0 };
  renderAccountKey();
  const worker = async () => {
    while (queue.length && state.priv && job.running) {
      const b = queue.shift();
      try { await resealOne(b, job); }
      catch (e) { job.failed++; trace(`Re-sealing #${b.id} failed: ${e.message}`, "bad"); }
      job.done++;
      renderAccountKey();
    }
  };
  await Promise.all(Array.from({ length: RESEAL_WORKERS }, worker));
  job.running = false;
  trace(`Re-sealed ${job.resealed} item${job.resealed === 1 ? "" : "s"} to the active key; ${job.current} already were${job.skipped ? `, ${job.skipped} changed meanwhile or open (run it again)` : ""}${job.stuck ? `, ${job.stuck} have no active key for their suite` : ""}${job.failed ? `, ${job.failed} failed` : ""}`, "key");
  await resealSettings().catch((e) => trace(`Re-sealing your settings failed: ${e.message}`, "bad"));
  labels.clear();
  await renderVault();
  renderAccountKey();
}

async function deleteRetiredKey(kid) {
  const ok = await modal({
    tone: "danger", title: `Delete retired key ${kid}?`,
    body: [
      h("p", {}, "Nothing in your vault needs it any more: every item opened with a newer key on the last check."),
      h("p", {}, h("strong", {}, "This doesn't undo exposure. "), "Anyone who copied your sealed items before you re-sealed them still has those copies, and this key would open them. Deleting it only matters if the key itself might leak later."),
      h("p", {}, "Keep it unless you have a reason: it costs nothing, and it still opens anything a device sealed to it before it followed the rotation."),
    ],
    actions: [{ label: "Keep it", value: false, focus: true }, { label: "Delete for good", value: true, kind: "danger" }],
  });
  if (!ok) return;
  if ((await resealCandidates()).length) throw new Error("Some items may still need it: re-seal first");
  await resealSettings();
  await send("DELETE", `/api/account/keys/${kid}`);
  await adoptRing(state.ring.filter((k) => k.kid !== kid), state.pub);
  trace(`Deleted retired account key ${kid} from the keyring`, "key");
  await refresh();
}

/** The account key: fingerprint, age, retired keys, Rotate now and re-sealing. */
async function renderAccountKey() {
  const el = $("#account-key");
  const acct = state.me?.account;
  if (!el || !acct) return;
  const keys = acct.keys || [];
  const def = keys.find((k) => k.pub === acct.publicKey) || keys[0];
  const fp = state.me.fingerprint || "(no key yet)";
  const age = def ? Math.floor((Date.now() / 1000 - def.created) / DAY) : 0;
  const retired = keys.filter((k) => k.retired);
  const job = state.reseal;
  const cands = state.priv && retired.length && !job?.running ? await resealCandidates().catch(() => []) : [];
  const rows = await Promise.all(retired.map(async (k) => h("li", { class: "item" }, h("span", { class: "dot" }),
    h("div", {}, h("strong", {}, `key ${k.kid}`), h("div", { class: "meta" }, `${await C.fingerprint(b64u.decode(k.pub))} · retired ${ago(k.retired)} · opens older items`)),
    h("div", { class: "acts" }, state.priv && !cands.length && !job?.running && h("button", { class: "small ghost", title: "Nothing needs this key any more",
      onclick: (e) => guard(e.target, () => deleteRetiredKey(k.kid)) }, "Delete…")))));
  el.replaceChildren(
    h("p", { class: "muted" }, "Account key ", h("code", { id: "fp" }, fp), def ? ` · key ${def.kid} · made ${age < 1 ? "today" : `${age} day${age === 1 ? "" : "s"} ago`}` : "",
      ", pinned by every device."),
    h("label", { class: "pq-choice" }, (() => {
      const box = h("input", { type: "checkbox", id: "auto-rotate", checked: state.settings?.autoRotate !== false, disabled: !state.settings });
      box.addEventListener("change", () => guard(null, async () => {
        try { await setAutoRotate(box.checked); } catch (e) { box.checked = !box.checked; throw e; }
      }));
      return box;
    })(), " Rotate it yearly ", h("span", { class: "muted" }, "(you get a notice with a 15 s countdown at the unlock it's due; synced)")),
    retired.length ? h("ul", { class: "list" }, ...rows) : null,
    h("div", { class: "row mt6 wrap" },
      h("button", { class: "small ghost", id: "btn-rotate-key", disabled: !state.priv || state.rotating, onclick: (e) => guard(e.target, confirmRotate) }, "Rotate now…"),
      job?.running ? h("span", { class: "muted", id: "reseal-progress" }, `Re-sealing ${job.done}/${job.total}…`) :
        cands.length ? h("button", { class: "small", id: "btn-reseal", onclick: (e) => guard(e.target, reseal) }, `Re-seal ${cands.length} older item${cands.length === 1 ? "" : "s"}`) :
        retired.length && state.priv ? h("span", { class: "muted", id: "reseal-progress" }, job ? `Done: ${job.resealed} re-sealed. Nothing needs a retired key.` : "Nothing needs a retired key.") : null),
  );
}

/** A token's rotation hand-off key goes after a dot; the CLI never sends it. */
async function tokenWithHandoff(token, id) {
  if (!state.macKey) { toast("Unlock first for a token that can follow key rotations", true); return token; }
  return `${token}.${b64u.encode(await C.followKey(state.macKey, `token:${id}`))}`;
}

const tokenDot = (t) => (t.expiresAt && t.expiresAt < Date.now() / 1000 ? "warn" : t.lastUsed && Date.now() / 1000 - t.lastUsed < 90 * DAY ? "ok" : "");
function tokenMeta(t) {
  const now = Date.now() / 1000;
  const exp = !t.expiresAt ? "never expires" : t.expiresAt < now ? `expired ${new Date(t.expiresAt * 1000).toLocaleDateString()}` : `expires ${new Date(t.expiresAt * 1000).toLocaleDateString()}`;
  const used = t.lastUsed ? `used ${ago(t.lastUsed)}` : "never used";
  const idle = (t.lastUsed || t.createdAt) < now - 90 * DAY ? " · idle 90+ days: revoke it?" : "";
  return `${t.id.toLowerCase()} · made ${ago(t.createdAt)} · ${used} · ${exp}${idle}`;
}

/** A device asks for the current key and its hand-off key, over a channel answered with the key it pinned. */
async function pairPin(pair) {
  const def = defaultRingKey();
  if (!def || !state.macKey || (def.suite === 2 && !(await C.keyMatches(def.priv, def.pub)))) {
    trace(`Didn't confirm the account key to “${pair.device.label}”: this tab can't vouch for it`, "bad");
    return pair.send({ type: "deny", reason: "the tab can't vouch for the account key" });
  }
  const follow = await C.followKey(state.macKey, `device:${pair.device.id}`);
  await pair.send({ type: "pin", pub: b64u.encode(def.pub), suite: def.suite, follow: b64u.encode(follow) });
  const moved = pair.account.pub && !C.ringKey([def], pair.account.pub);
  trace(moved ? `“${pair.device.label}” had pinned a retired key: told it the new one, over a channel only that old key could open`
    : `Gave “${pair.device.label}” its rotation hand-off key, so it can follow a future key rotation by itself`, "key");
}

/**
 * The account keys a new device should pin, MAC'd with the secret in its
 * enrollment link (which the server never sees), so a server that lies about
 * the account key gets refused by `prfect login` (checkEnrollPin in login.go).
 */
async function enrollPin(id, secret) {
  if (!secret) return undefined; // an older CLI: it pins what the server says, as before
  const def = defaultRingKey();
  if (!def || (def.suite === 2 && !(await C.keyMatches(def.priv, def.pub)))) throw new Error("This tab can't vouch for the account key: reload it and approve again");
  const pq = C.activeKey(state.ring, PQ); // its public key was checked against its seed when the ring opened
  const mac = await C.rotationMac(b64u.decode(secret), C.enrollPinStatement(id, def.suite, def.pub, pq?.pub));
  return { suite: def.suite, pub: b64u.encode(def.pub), ...(pq && { pqPub: b64u.encode(pq.pub) }), mac: b64u.encode(mac) };
}

// ---- synced settings: one sealed box per account (settings.go) ----
// Sealed to the default key like any item, opened with the ring, so the
// server learns only that settings exist and their size.

const SETTINGS_DEFAULTS = { v: 1, pqDefault: false, autoRotate: true };
const SETTINGS_NAME = "prfect-settings";

async function loadSettings() {
  if (!state.ring) return;
  const r = await get("/api/settings");
  if (!r) return;
  let saved = {};
  state.settingsKey = null;
  if (r.sealed) {
    try {
      const o = await C.openAny(state.ring, b64u.decode(r.sealed));
      if (o.meta.name !== SETTINGS_NAME) throw new Error("not a settings box");
      saved = JSON.parse(dec.decode(o.content));
      state.settingsKey = o.key;
    } catch (e) { trace(`Couldn't open your synced settings (${e.message}): using the defaults`, "bad"); }
  }
  state.settingsSaved = saved; // only what was set: defaults aren't written, so they can change later
  state.settings = { ...SETTINGS_DEFAULTS, ...saved };
  state.settingsVersion = r.version;
  // Once: "default new items to post-quantum" used to live in this browser's localStorage.
  const legacy = localStorage.getItem(pqPrefKey());
  if (legacy !== null) {
    if (saved.pqDefault === undefined) await saveSettings({ pqDefault: legacy === "1" });
    localStorage.removeItem(pqPrefKey());
    trace("Moved “default new items to post-quantum” from this browser into your synced settings");
  }
}

/** Merge patch into the settings and save them, sealed to the current default key. */
async function saveSettings(patch, retry = true) {
  const next = { ...state.settingsSaved, ...patch, v: 1 };
  const body = new TextEncoder().encode(JSON.stringify(next));
  const box = await C.seal(accountPub(), { name: SETTINGS_NAME, type: "application/json", size: body.length }, body, suiteId());
  const r = await fetch("/api/settings", { method: "PUT", body: box,
    headers: { "Content-Type": "application/octet-stream", "If-Match": String(state.settingsVersion || 0) } });
  if (r.status === 409 && retry) { await loadSettings(); return saveSettings(patch, false); } // another tab saved: apply ours on top
  if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || `saving settings: ${r.status}`);
  state.settingsVersion = (await r.json()).version;
  state.settingsSaved = next;
  state.settings = { ...SETTINGS_DEFAULTS, ...next };
  state.settingsKey = defaultRingKey();
}

/** After a rotation, or before a retired key goes: re-seal the settings to the active key. */
async function resealSettings() {
  const k = state.settingsKey; // the ring key that opened them (null: none saved yet)
  if (state.settings && k && state.pub && !C.ringKey([k], state.pub)) {
    await saveSettings({});
    trace("Re-sealed your synced settings to the new account key");
  }
}

// ---- the yearly rotation notice ----
// When a rotation is due at unlock, a notice (not a dialog) counts down and
// then rotates: the master key is in memory now, and waiting for "the next
// unlock" would put it off forever for anyone who mostly reloads from the
// device cache. "Not now" skips it until the next passkey unlock; "Turn off
// yearly rotation" saves autoRotate: false in the synced settings.

const ROTATE_COUNTDOWN = 15; // seconds

function rotationNotice(ageDays) {
  return new Promise((resolve) => {
    $("#rotate-notice")?.remove();
    let left = ROTATE_COUNTDOWN;
    const count = h("strong", {}, `${left}s`);
    const done = (v) => { clearInterval(timer); el.remove(); resolve(v); };
    const el = h("div", { id: "rotate-notice", class: "card wide check warn", role: "status" },
      h("span", { class: "ico" }, "↻"),
      h("div", {},
        h("p", {}, h("strong", {}, `Your account key is ${ageDays} days old.`), " prfect replaces it once a year, so a key that leaked later can't open what you add from now on. Old items keep opening, and your devices follow by themselves."),
        h("p", {}, "Rotating in ", count, ".  ",
          h("button", { class: "small", id: "rotate-notice-now", onclick: () => done("rotate") }, "Rotate now"), " ",
          h("button", { class: "small ghost", id: "rotate-notice-later", onclick: () => done("later") }, "Not now"), " ",
          h("button", { class: "small ghost", id: "rotate-notice-off", onclick: () => done("off") }, "Turn off yearly rotation"))));
    const timer = setInterval(() => {
      if (!state.amk) return done("later"); // locked meanwhile
      left -= 1;
      count.textContent = `${left}s`;
      if (left <= 0) done("rotate");
    }, 1000);
    $("#signed-in .grid").prepend(el);
  });
}

// ---- the master key leaves with the page ----
// Leaving the page (closing it, navigating away, or the browser keeping it in
// its back/forward cache) drops the master key from memory. The device cache
// stays, so coming back, or a reload, is still unlocked without a Touch ID,
// the same as after a reload. Anything that needs the master key (rotating,
// a new passkey, post-quantum, a new recovery code) asks for the passkey
// again, as those already do when state.amk is empty. A yearly-rotation
// countdown that was running sees the key gone and waits for the next unlock.

window.addEventListener("pagehide", () => {
  if (!state.amk) return;
  state.amk = null; // Lock also drops the ring and the cache; this keeps them
  trace("Left the page: dropped the master key from memory (the device cache stays)");
});
window.addEventListener("pageshow", (e) => {
  if (e.persisted && state.me) refresh().catch(() => {}); // back from the back/forward cache: show "unlocked · device cache"
});

async function setAutoRotate(on) {
  await saveSettings({ autoRotate: on });
  trace(on ? "Yearly key rotation is on (synced to your other browsers)" : "Yearly key rotation is off: use Rotate now when you want a new key", on ? "" : "bad");
  renderAccountKey();
}

// ---- render ----

async function refresh() {
  state.me = await get("/api/me");
  const signedIn = !!state.me;
  $("#signed-out").hidden = signedIn;
  $("#signed-in").hidden = !signedIn;
  $("#who").hidden = !signedIn;
  if (!signedIn) return renderSignedOut();
  const me = state.me;

  if (!state.priv) {
    const c = await C.cache.get(me.user);
    const ring = c && restoreRing(c, me.account);
    if (ring) {
      const def = me.account ? C.ringKey(ring, b64u.decode(me.account.publicKey)) : ring[0];
      state.ring = ring; state.priv = def.priv; state.pub = def.pub; state.macKey = c.macKey || null;
      trace(`Restored non-extractable private key${ring.length > 1 ? "s" : ""} from IndexedDB`);
    } else if (c) {
      trace("This device's cached keys are out of date (the account key changed elsewhere): unlock again", "bad");
      await C.cache.del(me.user);
    }
  }
  $("#who-name").textContent = me.user;
  const pill = $("#lock-pill");
  pill.textContent = state.priv ? (state.amk ? "unlocked" : "unlocked · device cache") : "locked";
  pill.className = "pill " + (state.priv ? "ok" : "warn");
  $("#btn-lock").hidden = !state.priv;
  $("#btn-unlock").hidden = !!state.priv;
  $("#fp").textContent = me.fingerprint || "(no key yet)";

  $("#creds").replaceChildren(...me.credentials.map((c) => item(c.hasSlot ? "ok" : "warn", c.label,
    `${provider(c).name} · ${c.synced ? "synced" : "device-bound"} · ${c.hasSlot ? "holds a key slot" : "no key slot"} · ${ago(c.createdAt)}`,
    h("button", { class: "x", title: "Remove passkey (click twice)", onclick: (e) => confirmThen(e.target, async () => {
      await send("DELETE", `/api/credentials/${c.id}`);
      W.signalGone(c.id);
      trace(`Removed “${c.label}” and its key slot`);
      refresh();
    }) }, "×"))));
  $("#recovery-state").textContent = me.hasRecovery ? "Recovery code is set." : "No recovery code!";
  renderRecoveryCheck(me);

  $("#tokens").replaceChildren(...me.tokens.map((t) => item(tokenDot(t), t.label, tokenMeta(t),
    h("button", { class: "x", title: "Revoke (click twice)", onclick: (e) => confirmThen(e.target, async () => { await send("DELETE", `/api/tokens/${t.id}`); refresh(); }) }, "×"))));

  renderDevices();
  if (state.priv) await loadSettings().catch((e) => trace(`Synced settings: ${e.message}`, "bad")); // rotation section
  else state.settings = null;
  await renderPQ();
  renderAccountKey().catch((e) => trace(`Account key panel: ${e.message}`, "bad"));
  await refreshRuns().catch(() => {});
  await renderVault();
  if ($("#server-details").open) await renderServerView();
  if (state.priv) listen();
  reviewEnrollment();
}

/**
 * Passkeys from two independent providers are the best recovery: losing an
 * Apple Account (say) still leaves the Google or 1Password passkey. The code
 * is the last resort.
 */
function renderRecoveryCheck(me) {
  const slots = me.credentials.filter((c) => c.hasSlot);
  const names = [...new Set(slots.map((c) => provider(c).name))];
  const n = independence(me.credentials);
  const device = slots.length > 0 && provider(slots[0]).family.startsWith("device:");
  const where = slots.length === 1
    ? (device ? "Your only passkey is a single device (a security key, or this computer)." : `Your only passkey is in ${names[0]}.`)
    : `All your passkeys are in ${names[0] || "one provider"}.`;
  const lose = device ? "If you lose it" : "If you lose access to that account";
  const box = (good, ...kids) => h("div", { class: "check " + (good ? "good" : "warn") }, h("span", { class: "ico" }, good ? "✓" : "⚠"), h("div", {}, ...kids));
  $("#recovery-check").replaceChildren(...[
    n >= 2
      ? box(true, h("p", {}, h("strong", {}, `${n} independent providers`), ` (${names.join(", ")}): losing one won't lock you out.`))
      : box(false,
          h("p", {}, h("strong", {}, where),
            ` ${lose}, ${me.hasRecovery ? "only your recovery code gets you back in" : "nothing gets you back in"}.`),
          h("p", {}, "Add a backup passkey with another provider: Google, 1Password, Bitwarden, or a security key."),
          h("button", { class: "small", onclick: (e) => guard(e.target, () => addPasskey("backup passkey")) }, "Add a backup passkey"),
          h("details", { class: "how" }, h("summary", {}, "How do I pick another provider?"), h("ul", {},
            h("li", {}, h("strong", {}, "Google Password Manager: "), "do this in Chrome, signed in to Chrome."),
            h("li", {}, h("strong", {}, "1Password, Bitwarden…: "), "install the app and turn it on in System Settings → General → AutoFill & Passwords. Safari then offers it when saving."),
            h("li", {}, h("strong", {}, "Security key: "), "choose ", h("em", {}, "Other Options"), " or ", h("em", {}, "Security key"), " in the save prompt.")))),
    !me.hasRecovery && box(false, h("p", {}, h("strong", {}, "No recovery code."), " Make one below as a last resort.")),
  ].filter(Boolean)); // replaceChildren would print a literal "false"
}

// What the server holds, field by field. kind: public | sealed | hash | random | meta;
// b = the value is bytes (shown as length + first bytes).
const FIELDS = {
  user: {
    name: ["meta", "your username"],
    handle: ["random", "random WebAuthn user id, so your name isn't inside the passkey", 1],
    account_suite: ["meta", "default box suite: what new items are sealed with"],
    account_pub: ["public", "default account public key (a copy of its account_keys row): anyone may encrypt to it", 1],
    wrapped_priv: ["sealed", "its private key, AES-GCM under your master key (a copy of its account_keys row)", 1],
    recovery_slot: ["sealed", "master key, wrapped by a key from your recovery code", 1],
    recovery_auth: ["hash", "checks a recovery code without revealing it", 1],
  },
  account_keys: {
    kid: ["meta", "key number, counting up"], suite: ["meta", "box suite of this key"],
    pub: ["public", "public key: anyone may encrypt to it", 1],
    wrapped_priv: ["sealed", "private key, AES-GCM under your master key", 1],
    created_at: ["meta"], retired_at: ["meta", "retired keys only open older items"],
  },
  credentials: {
    label: ["meta"], id: ["random", "credential id", 1],
    publicKey: ["public", "passkey's public key: verifies sign-ins only", 1],
    slot: ["sealed", "master key, wrapped under this passkey's PRF", 1],
    backedUp: ["meta", "synced by the provider"],
  },
  devices: {
    label: ["meta"], storage: ["meta", "where the device says its key lives"],
    pub: ["public", "device's signing key", 1],
    mac: ["hash", "MAC from your vault: the server can't forge one", 1],
    last_ip: ["meta"],
  },
  ingest_tokens: { label: ["meta"], id: ["hash", "start of the token's hash"], createdAt: ["meta"], expiresAt: ["meta", "0: never"], lastUsed: ["meta"] },
  settings: { sealed: ["sealed", "your synced settings, sealed to your account key: the server sees only the size", 1], version: ["meta"] },
  blobs: {
    id: ["meta"], source: ["meta"], bytes: ["meta", "size"],
    object_key: ["random", "random object name: no owner or filename in it"],
    head: ["sealed", "first bytes of the ciphertext, as stored", 1],
  },
};

function bytesCell(v) {
  if (!v) return h("span", { class: "muted" }, "—");
  let bin;
  try { bin = atob(v.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(v.length / 4) * 4, "=")); }
  catch { return v; }
  const hex = [...bin].map((c) => c.charCodeAt(0).toString(16).padStart(2, "0")).join("");
  return h("span", { class: "bytes", title: hex }, h("b", {}, `${bin.length} B`), hex.slice(0, 24).replace(/(.{4})/g, "$1 ") + (hex.length > 24 ? "…" : ""));
}

function cell(table, field, v) {
  const [, , isBytes] = FIELDS[table]?.[field] || [];
  if (isBytes) return bytesCell(v);
  if (typeof v === "boolean") return v ? "yes" : "no";
  if ((field === "createdAt" || field === "created_at" || field === "retired_at") && v) return ago(v);
  if (v === "" || v == null) return h("span", { class: "muted" }, "—");
  return String(v);
}
const kindDot = (kind) => h("i", { class: `k k-${kind}` });

async function renderServerView() {
  const rows = await get("/api/debug/rows");
  if (!rows) return;
  const sections = [];
  // users: one row, so show it as field / value / what it is
  sections.push(h("h3", {}, "users"), h("div", { class: "scroll" }, h("table", { class: "kv" }, h("tbody", {},
    ...Object.entries(FIELDS.user).map(([f, [kind, note]]) => h("tr", {},
      h("td", { class: "f" }, kindDot(kind), " ", f),
      h("td", {}, cell("user", f, rows.user[f])),
      h("td", { class: "note" }, note || "")))))));
  for (const [table, title] of [["account_keys", "account_keys"], ["credentials", "credentials"], ["devices", "devices"], ["ingest_tokens", "ingest_tokens"], ["settings", "settings"], ["blobs", `blobs`]]) {
    const list = rows[table] || [];
    const cols = Object.entries(FIELDS[table]);
    const extra = table === "blobs"
      ? ` · ${rows.blobCount > list.length ? `newest ${list.length} of ${rows.blobCount}` : rows.blobCount} · in ${rows.blobStore}`
      : ` · ${list.length}`;
    sections.push(h("h3", {}, title, h("span", { class: "muted" }, extra)));
    if (!list.length) { sections.push(h("p", { class: "muted" }, "none")); continue; }
    sections.push(h("div", { class: "scroll" }, h("table", {},
      h("thead", {}, h("tr", {}, ...cols.map(([f, [kind, note]]) => h("th", { title: note || "" }, kindDot(kind), " ", f)))),
      h("tbody", {}, ...list.map((r) => h("tr", {}, ...cols.map(([f]) => h("td", {}, cell(table, f, r[f])))))))));
  }
  sections.push(h("p", { class: "muted", style: "margin-top:14px" }, `Plus ${rows.sessions} active session${rows.sessions === 1 ? "" : "s"} (stored as hashes). Hover a column for what it holds.`));
  $("#server-view").replaceChildren(h("div", { class: "sv" }, ...sections));
  const n = 1 + (rows.account_keys?.length || 0) + rows.credentials.length + rows.devices.length + rows.ingest_tokens.length + rows.blobCount;
  $("#sv-summary").textContent = `${n} rows · public keys, wrapped keys, hashes and ciphertext. Nothing here can decrypt anything.`;
}

function showRecoveryCode(code, title) {
  return new Promise((resolve) => {
    const dlg = $("#recovery-dialog");
    $("#rc-title").textContent = title;
    $("#rc-code").textContent = code;
    $("#rc-ack").checked = false;
    $("#rc-done").disabled = true;
    $("#rc-ack").onchange = (e) => ($("#rc-done").disabled = !e.target.checked);
    $("#rc-copy").onclick = () => navigator.clipboard.writeText(code).then(() => toast("Copied"));
    $("#rc-download").onclick = () => {
      const user = state.me?.user || "(your username)";
      const text = `prfect recovery code\n\nAccount: ${user}\nSite:    ${location.origin}\nMade:    ${new Date().toLocaleString()}\n\n    ${code}\n\n` +
        `If you ever lose every passkey: open ${location.origin}, choose "Lost every passkey? Use your recovery code",\n` +
        `and enter your username and this code. Anyone with both can open your vault, so keep this private.\n` +
        `Making a new code in prfect makes this one stop working.\n`;
      const a = h("a", { href: URL.createObjectURL(new Blob([text], { type: "text/plain" })), download: `prfect-recovery-${user}.txt` });
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    };
    $("#rc-done").onclick = () => { dlg.close(); resolve(); };
    dlg.showModal();
  });
}

// ---- wire up ----

$("#form-create").addEventListener("submit", (e) => { e.preventDefault(); guard(e.submitter, () => createAccount($("#username").value)); });
$("#btn-signin").addEventListener("click", (e) => guard(e.target, () => {
  const last = localStorage.getItem("prfect.lastUser");
  return unlockWithPasskey(last ? { username: last } : {});
}));
$("#forget-user").addEventListener("click", (e) => { e.preventDefault(); localStorage.removeItem("prfect.lastUser"); renderSignedOut(); });
$("#form-recover").addEventListener("submit", (e) => { e.preventDefault(); guard(e.submitter, () => recoverWithCode($("#rec-user").value, $("#rec-code").value)); });
$("#btn-unlock").addEventListener("click", (e) => guard(e.target, () => unlockWithPasskey({ username: state.me?.user })));
$("#btn-lock").addEventListener("click", (e) => guard(e.target, lock));
$("#btn-signout").addEventListener("click", (e) => guard(e.target, async () => {
  await lock();
  await send("POST", "/api/logout");
  refresh();
}));
$("#form-addkey").addEventListener("submit", (e) => { e.preventDefault(); guard(e.submitter, () => addPasskey($("#addkey-label").value || "another passkey")); });
$("#btn-rotate").addEventListener("click", (e) => guard(e.target, rotateRecovery));
$("#form-token").addEventListener("submit", (e) => { e.preventDefault(); guard(e.submitter, async () => {
  const { token, id } = await send("POST", "/api/tokens", { label: $("#token-label").value || "ingest", days: Number($("#token-days").value) });
  const full = await tokenWithHandoff(token, id); // rotation, below
  $("#token-out").hidden = false;
  $("#token-cmd").textContent = `prfect upload${serverFlag()} --token ${full} --pin ${state.me.fingerprint} ~/some/file.txt`;
  trace(`Token created: it can fetch the public key and upload sealed boxes, nothing else${full !== token ? ". The part after the dot is its rotation hand-off key, which never leaves the machine running it" : ""}`);
  refresh();
}); });
$("#btn-server-view").addEventListener("click", (e) => guard(e.target, renderServerView));
$("#server-details").addEventListener("toggle", (e) => { if (e.target.open) guard(null, renderServerView); });

const drop = $("#drop");
$("#file").addEventListener("change", (e) => guard(null, () => upload([...e.target.files].map((file) => ({ kind: "file", file })))));
$("#btn-newdb").addEventListener("click", (e) => guard(e.target, newDatabase));
$("#btn-newcred").addEventListener("click", (e) => guard(e.target, () => {
  if (!state.priv) throw new Error("Unlock first to add a credential");
  return newCredential();
}));
$("#btn-newset").addEventListener("click", (e) => guard(e.target, () => {
  if (!state.priv) throw new Error("Unlock first to make a credential set");
  return newCredentialSet();
}));
document.addEventListener("keydown", (e) => {
  if (state.dbEdit && e.key === "s" && (e.metaKey || e.ctrlKey)) { e.preventDefault(); guard($("#db-save"), saveDatabase); }
});
window.addEventListener("beforeunload", (e) => { if (dirty()) e.preventDefault(); });
$("#folder").addEventListener("change", (e) => guard(null, () => upload(itemsFromFolderInput(e.target.files))));
drop.addEventListener("dragover", (e) => { e.preventDefault(); drop.classList.add("over"); });
drop.addEventListener("dragleave", () => drop.classList.remove("over"));
drop.addEventListener("drop", (e) => { e.preventDefault(); drop.classList.remove("over"); const dt = e.dataTransfer; guard(null, async () => upload(await itemsFromDrop(dt))); });

W.capabilities().then((c) => {
  $("#caps").textContent = !c.webauthn ? "This browser has no WebAuthn." :
    `Platform authenticator: ${c.platform ? "yes" : "no"} · PRF extension: ${c.prf}`;
});
takeEnrollLink();
window.addEventListener("hashchange", () => { takeEnrollLink(); reviewEnrollment(); });
// Closing the tab ends its pairings, so CLIs stop waiting.
window.addEventListener("pagehide", () => { for (const id of state.pairs.keys()) fetch(`/api/pair/${id}/tab`, { method: "DELETE", keepalive: true }); });
// Items can arrive from other devices (prfect upload): refresh the list when the
// tab comes back into view, and now and then while it's visible.
const refreshVault = () => { if (state.me && !document.hidden && !$("#blobs input.rename")) renderVault().catch(() => {}); };
// (a background refresh never touches an open database: renderVault only redraws the list)
window.addEventListener("focus", refreshVault);
document.addEventListener("visibilitychange", refreshVault);
setInterval(refreshVault, 20_000);
setInterval(() => { if (state.me && !document.hidden) refreshRuns().catch(() => {}); }, 5_000); // runs come and go
refresh().catch((e) => toast(e.message, true));
