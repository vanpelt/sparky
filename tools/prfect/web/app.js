import * as C from "./crypto.js";
import { b64u } from "./crypto.js";
import qrcode from "./vendor/qrcode.mjs";
import * as W from "./webauthn.js";
import * as P from "./pair.js";
import * as G from "./github.js";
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

// The footer's build link carries the commit time in UTC (release/web-build.py);
// show it in the reader's own time zone.
for (const t of document.querySelectorAll(".disclaimer time[datetime]")) {
  const d = new Date(t.dateTime);
  if (!isNaN(d)) t.textContent = d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

// ---- icons: drawn here, so the CSP needs nothing new. Icon-only buttons carry
// aria-label and a matching title.
const ICONS = {
  lock: [["rect", { x: 4, y: 11, width: 16, height: 10, rx: 2 }], ["path", { d: "M8 11V7a4 4 0 0 1 8 0v4" }]],
  unlock: [["rect", { x: 4, y: 11, width: 16, height: 10, rx: 2 }], ["path", { d: "M8 11V7a4 4 0 0 1 7.75-1.4" }]],
  signout: [["path", { d: "M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4" }], ["path", { d: "M16 17l5-5-5-5" }], ["path", { d: "M21 12H9" }]],
  share: [["path", { d: "M4 12v7a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-7" }], ["path", { d: "M16 6l-4-4-4 4" }], ["path", { d: "M12 2v13" }]],
  userplus: [["circle", { cx: 9, cy: 8, r: 4 }], ["path", { d: "M2 21v-1a5 5 0 0 1 5-5h4a5 5 0 0 1 5 5v1" }], ["path", { d: "M19 8v6M16 11h6" }]],
  trash: [["path", { d: "M3 6h18" }], ["path", { d: "M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2" }], ["path", { d: "M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6" }]],
  copy: [["rect", { x: 9, y: 9, width: 12, height: 12, rx: 2 }], ["path", { d: "M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" }]],
  pencil: [["path", { d: "M17 3a2.8 2.8 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5Z" }]],
  x: [["path", { d: "M18 6 6 18M6 6l12 12" }]],
  qr: [["rect", { x: 3, y: 3, width: 7, height: 7, rx: 1 }], ["rect", { x: 14, y: 3, width: 7, height: 7, rx: 1 }], ["rect", { x: 3, y: 14, width: 7, height: 7, rx: 1 }],
    ["path", { d: "M14 14h3v3h-3zM21 14v.01M14 21h.01M18 18h3v3h-3z" }]],
};
function icon(name) {
  const NS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(NS, "svg");
  for (const [k, v] of Object.entries({ class: "i", viewBox: "0 0 24 24", "aria-hidden": "true", focusable: "false" })) svg.setAttribute(k, v);
  for (const [tag, attrs] of ICONS[name]) {
    const e = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
    svg.append(e);
  }
  return svg;
}
/** A button that shows only an icon. label is what screen readers say and the tooltip shows. */
const iconButton = (name, label, attrs = {}) => h("button", { type: "button", ...attrs, class: `icon ${attrs.class || ""}`.trim(), "aria-label": label, title: label }, icon(name));

const state = {
  me: null, amk: null,
  priv: null, pub: null, // the default write key: what devices and ingest pin, and what the pairing handshake proves
  ring: null,            // the whole keyring, opened: [{ kid, suite, pub, priv, retired }] in C.keyOrder (crypto.js)
  openId: null, openUrls: [], // what the preview is showing, so Close/Lock can drop it
  dbEdit: null, // the open database: { b, db, title, name, version, saved (mark), table }
  macKey: null,      // HMAC key from the master key: vouches for trusted devices
  cacheKey: null,    // K that seals this browser's device cache, and the sealed MAC key identifying this generation (C.cacheWrapKey)
  cacheMac: null,
  lockedHere: false, // never restore a cache after explicit Lock in this tab
  retryLock: false,
  pairs: new Map(),  // live CLI connections, by pairing id
  runs: [],          // `prfect run`s reported by trusted devices (runreg.go), decrypted
  enroll: null,      // a pending `prfect login` approval from the URL
  listening: false,  // long-polling /api/pair/incoming
  outdated: false,   // the server serves a newer web build than this page
  autofill: null,    // AbortController for the passkey-autofill request
  teams: [],         // team vaults this account is in, each with its opened ring (teams section)
  items: new Map(),  // team and shared items by id, as last listed: pairing needs to know how to open one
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
async function send(method, path, body, signal) {
  const r = await fetch(path, { method, signal, headers: { "Content-Type": "application/json" }, body: body && JSON.stringify(body) });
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
  await stopAutofill();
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
/**
 * One WebAuthn request at a time: abort the autofill request, and wait until
 * it has settled. Starting another before then fails with "A request is
 * already pending".
 */
async function stopAutofill() {
  const pending = state.autofillDone;
  state.autofill?.abort();
  state.autofill = null;
  await pending;
}

async function unlockWithPasskey(opts = {}) {
  await stopAutofill();
  return finishUnlock(await W.authenticate(undefined, opts));
}

/**
 * Passkey autofill: while signed out, the browser offers saved passkeys right
 * in the username field (WebAuthn conditional mediation). Picking one signs in
 * and unlocks in a single step, with no button press.
 */
async function startAutofill() {
  if (state.autofill || state.me || localStorage.getItem("prfect.autofill") === "off") return;
  // Claimed before the first await, so a click meanwhile (stopAutofill) sees it and waits.
  const ac = new AbortController();
  state.autofill = ac;
  let settled;
  state.autofillDone = new Promise((r) => (settled = r));
  if (!(await W.conditionalAvailable()) || ac.signal.aborted) {
    if (state.autofill === ac) state.autofill = null;
    return settled();
  }
  try {
    const res = await W.authenticate(undefined, { mediation: "conditional", signal: ac.signal }).finally(settled); // the request is over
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

/** A brand-new account's keyring: kid 1, which /api/setup also writes. raw: for the device cache (adopt wipes it). */
const newRing = (acct) => ({ ring: [{ kid: 1, suite: acct.suite, pub: acct.pub, priv: acct.privateKey, retired: null, raw: acct.raw }], pub: acct.pub });

/** Open every keyring private key with the AMK. account.keys is absent from servers older than the keyring. */
async function openRing(amk, account) {
  const pub = b64u.decode(account.publicKey);
  const keys = account.keys?.length ? account.keys
    : [{ kid: 1, suite: account.suite, pub: account.publicKey, wrappedPriv: account.wrappedPriv, retired: null }];
  const ring = await C.openKeyring(amk, keys, pub, { raw: true }); // raw: adopt seals it into the device cache, then wipes it
  if (ring.length > 1) trace(`Opened ${ring.length} account keys (${ring.filter((k) => k.retired).length} retired, kept for older items)`, "key");
  return { ring, pub };
}

/** Hold the AMK in memory; seal the keys into this browser's device cache. */
async function adopt(user, amk, { ring, pub }) {
  const def = C.ringKey(ring, pub);
  state.lockedHere = state.retryLock = false;
  state.amk = amk; state.ring = ring; state.priv = def.priv; state.pub = def.pub;
  const macBits = await C.deviceMacBits(amk);
  try {
    state.macKey = await C.importMacKey(macBits);
    await cacheKeys(user, ring, pub, macBits);
  } finally { C.wipe(macBits); C.dropRaw(ring); }
  localStorage.setItem("prfect.lastUser", user);
  await refresh();
  await ensurePQ().catch((e) => trace(`Couldn't make the post-quantum key (${e.message}): new items can't be sealed until it's made (Post-quantum boxes, or the next unlock)`, "bad"));
}

// ---- the device cache (docs/DEVICE-CACHE.md, crypto.js, cacheshare.go) ----

/**
 * Seal the keys just opened with the master key into this browser's cache,
 * under K = HKDF(half ‖ the server's share for this session). ring entries
 * carry raw (their private key's bytes), which only exist right after an
 * unlock. If the server can't give a share, nothing is cached: a reload asks
 * for the passkey again, rather than keys landing on disk as plain bytes.
 */
async function cacheKeys(user, ring, pub, macBits) {
  state.cacheKey = state.cacheMac = null;
  try {
    const { share } = await send("POST", "/api/cache-share");
    // Keep this browser's half if it has one: every tab of it then derives the same K.
    const old = await C.cache.get(user).catch(() => null);
    const half = old?.v === C.CACHE_VERSION && old.half?.length === 32 ? old.half : C.newCacheHalf();
    const K = await C.cacheWrapKey(half, b64u.decode(share), user);
    const keys = [];
    for (const k of ring) keys.push(await C.sealCacheEntry(K, user, k));
    const mac = await C.sealCacheMac(K, user, macBits);
    if (state.lockedHere) return;
    await C.cache.put(user, { v: C.CACHE_VERSION, half, pub, keys, mac });
    if (state.lockedHere) return;
    state.cacheKey = K; state.cacheMac = mac;
    trace(`Private key${ring.length > 1 ? "s" : ""} (and the device-check key) sealed into this browser's cache, under a key split with the server: a copy of the browser profile can't open it without your session`, "key");
  } catch (e) {
    await C.cache.del(user).catch(() => {});
    trace(`Didn't cache your keys in this browser (${e.message}): a reload will ask for your passkey`, "bad");
  }
}

/**
 * Bring the cache in line with a changed ring (a new or rotated key, a
 * deleted one). fresh: entries with raw, for keys the cache doesn't hold yet.
 * Keys already sealed stay as they are; nothing here needs the master key.
 */
async function recache(ring, pub, fresh = []) {
  const user = state.me?.user;
  try {
    const K = state.cacheKey, mac = state.cacheMac;
    if (!user || !K) return;
    const rec = await C.cache.get(user);
    if (!C.sameCache(rec, mac)) return; // locked, or replaced, in another tab
    const have = new Map(rec.keys.map((k) => [k.kid, k]));
    for (const k of fresh) have.set(k.kid, await C.sealCacheEntry(K, user, k));
    const keys = ring.filter((k) => have.has(k.kid)).map((k) => ({ ...have.get(k.kid), retired: k.retired ?? null }));
    if (state.cacheKey === K) await C.cache.put(user, { ...rec, pub, keys }, rec);
  } catch (e) {
    trace(`Couldn't update this browser's key cache (${e.message}): a reload may ask for your passkey`, "bad");
  } finally { for (const k of fresh) C.wipe(k.raw); }
}

/**
 * Open this browser's cache with the server's share: { ring, pub, macKey },
 * or null when there's nothing to open. A cache from before v2 held the keys
 * as CryptoKeys, which Chrome keeps on disk as plain bytes: it's deleted.
 */
async function openDeviceCache(user) {
  const rec = await C.cache.get(user).catch(() => null);
  if (!rec) return null;
  if (rec.v !== C.CACHE_VERSION) {
    await C.cache.del(user);
    trace("Deleted this browser's old key cache: it kept your private keys in the browser profile as plain bytes. Unlock with your passkey once to cache them sealed.", "bad");
    return null;
  }
  let share;
  try { share = (await get("/api/cache-share"))?.share; }
  catch (e) { trace(`This browser's cached keys can't be opened (${e.message})`, "bad"); }
  if (!share) { await C.cache.del(user); return null; }
  try {
    const K = await C.cacheWrapKey(rec.half, b64u.decode(share), user);
    const opened = await C.openCache(K, user, rec);
    if (state.lockedHere) return null;
    state.cacheKey = K; state.cacheMac = rec.mac;
    return opened;
  } catch {
    await C.cache.del(user);
    trace("This browser's cached keys don't open with the server's share any more: unlock with your passkey", "bad");
    return null;
  }
}

/** Forget the cache in every browser: each asks for the passkey at its next reload. This one keeps its keys until then. */
async function forgetCachesEverywhere() {
  const { forgotten } = await send("DELETE", "/api/cache-shares");
  state.cacheKey = state.cacheMac = null;
  trace(`Forgot the cached keys of ${forgotten} browser${forgotten === 1 ? "" : "s"}, this one included: each asks for your passkey at its next reload`, "key");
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

function renderLockState() {
  const pill = $("#lock-pill");
  pill.textContent = state.priv ? "unlocked" : "locked";
  pill.dataset.via = state.priv ? (state.amk ? "passkey" : "cache") : "";
  pill.title = !state.priv ? "Titles and contents stay sealed" : state.amk ? "Unlocked with your passkey" : "Unlocked from this device's cached key, without Touch ID";
  pill.className = "pill " + (state.priv ? "ok" : "warn");
  $("#btn-lock").hidden = !state.priv && !state.retryLock;
  $("#btn-lock").title = state.retryLock ? "Retry Lock" : "Lock";
  $("#btn-unlock").hidden = !!state.priv;
}

async function lock() {
  if (!(await leaveDatabase("lock"))) return false;
  const user = state.me?.user;
  state.lockedHere = true;
  state.amk = state.priv = state.pub = state.ring = state.macKey = state.cacheKey = state.cacheMac = null;
  state.teams = []; state.items.clear(); teamKeyCache.clear(); shareCache.clear(); labels.clear(); ghKeys.clear(); ghLeases.clear();
  closePreview();
  $("#blobs").replaceChildren();
  renderLockState();
  $("#btn-unlock").disabled = true;
  const disconnect = [...state.pairs.values()].map(pair => endPairing(pair, "tab locked"));
  const [local, remote] = await Promise.allSettled([
    user && C.cache.del(user), user && send("DELETE", "/api/cache-share", undefined, AbortSignal.timeout(15000)), ...disconnect,
  ]);
  $("#btn-unlock").disabled = false;
  const failed = [];
  if (local.status === "rejected") failed.push("browser cache");
  if (remote.status === "rejected" || (user && !remote.value?.ok)) failed.push("server share");
  state.retryLock = failed.length > 0;
  renderLockState();
  if (state.retryLock) {
    const message = "Locked this tab. Could not confirm deletion of the " + failed.join(" and ") +
      ". Cached copies may still open. Reconnect and click Lock again.";
    trace(message, "bad");
    toast(message, true);
    return true;
  }
  trace("Locked: dropped the keys from memory, the sealed cache from IndexedDB, and the server's half of its key");
  await refresh();
  return true;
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

/** Seal items into the vault, or into a team's vault (team: an entry of state.teams). */
async function upload(items, team = null) {
  for (const item of items) {
    const it = await sealItem(item);
    if (it.content.length > MAX_ITEM) throw new Error(`${it.title} is ${fmtBytes(it.content.length)}${item.kind === "folder" ? " compressed" : ""}: over the ${MAX_ITEM >> 20} MB per-item limit`);
    // A team item goes to the team's key; anything else is sealed post-quantum.
    const tk = team && teamWriteKey(team);
    const suite = tk ? tk.suite : PQ;
    const pub = tk ? tk.pub : writePub(suite);
    const box = await C.seal(pub, it.meta, it.content, suite);
    const label = await C.sealLabel(pub, it.label, suite);
    const r = await fetch(team ? `/api/teams/${team.id}/blobs` : "/api/blobs", { method: "POST", body: box, headers: { "Content-Type": "application/octet-stream", "X-Prfect-Label": b64u.encode(label) } });
    if (!r.ok) throw new Error((await r.json()).error);
    item.id = (await r.json()).id;
    trace(`Sealed ${item.kind === "folder" ? `folder “${it.title}” (${it.label.files} files, gzipped tar)` : it.title} to ${team ? `team “${team.name}”'s key: every member can open it` : `the account ${suite === PQ ? "post-quantum (X-Wing) " : ""}public key`}${state.priv ? "" : " (while locked: sealing needs no secret)"}`);
  }
  await renderVault();
}

// Decrypted labels, keyed by the sealed bytes so a rename shows up.
const labels = new Map();
async function labelOf(b) {
  if (!b.label || !state.priv) return null;
  if (!labels.has(b.label)) labels.set(b.label, await openLabelOf(b).catch(() => null));
  return labels.get(b.label);
}

/** A label opens with the item's ring (the account's or its team's), or a share's label secret. */
async function openLabelOf(b) {
  const box = b64u.decode(b.label);
  if (!b.share) return C.openLabelAny(ringOf(b), box);
  if (!b.share.label) throw new Error("no label secret");
  const { meta, content } = await C.openWithSecret(b.share.label, box);
  if (meta.name !== "prfect-label") throw new Error("not a label");
  return JSON.parse(dec.decode(content));
}

/** suite: the item's own (a label is sealed with its item's suite; the server checks). */
async function relabel(b, label, suite = suiteId()) {
  if (b.team && suite !== teamWriteKey(b.team).suite) { // the label must match its item's suite: move the item too
    if (!(await moveTeamItem(b, label))) throw new Error("It changed meanwhile: reload and rename it again");
    return;
  }
  const sealed = await C.sealLabel(pubFor(b, suite), label, suite);
  await send("PATCH", `/api/blobs/${b.id}`, { label: b64u.encode(sealed) });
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
  const { meta, content } = await openBox(b, box);
  const label = await labelOf(b);
  const title = label?.title || meta.name;
  trace(`Opened #${b.id} (${title}) locally${b.share ? ` with the secret ${b.owner} shared: it opens this item only` : b.team ? ` with team “${b.team.name}”'s key` : ""}`, "key");
  if (!b.label && !b.share && new Uint8Array(box)[0] !== 1) { // older item: give it a title now that we know its name
    await relabel(b, { title: meta.name, kind: meta.kind === "folder" ? "folder" : "file", files: meta.files }, b.suite);
    renderVault();
  }
  closePreview();
  state.openId = b.id;
  const pv = $("#preview");
  if (meta.kind === "database") return openDatabase(b, meta, content, title, version);
  if (meta.kind === "credential") return openCredential(b, content, title, version);
  if (meta.kind === GH_APP_KIND) return openGithubApp(b, content, title);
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
  // base_url: their SDKs take one, so prfect lends them that way, with no CA (run.go intercepted).
  OpenAI: { hosts: "api.openai.com", env: "OPENAI_API_KEY", header: "Authorization: Bearer {secret}", base_url: "https://api.openai.com/v1", base_url_env: "OPENAI_BASE_URL" },
  Anthropic: { hosts: "api.anthropic.com", env: "ANTHROPIC_API_KEY", header: "x-api-key: {secret}", base_url: "https://api.anthropic.com", base_url_env: "ANTHROPIC_BASE_URL" },
  Cloudflare: { hosts: "api.cloudflare.com", env: "CLOUDFLARE_API_TOKEN", header: "Authorization: Bearer {secret}", base_url: "https://api.cloudflare.com/client/v4", base_url_env: "CLOUDFLARE_API_BASE_URL" },
  "Hugging Face": { hosts: "huggingface.co", env: "HF_TOKEN", header: "Authorization: Bearer {secret}" },
  npm: { hosts: "registry.npmjs.org", env: "NPM_TOKEN", header: "Authorization: Bearer {secret}" },
};

// What a credential may be used for, one rule a line (limits.go: parseRule,
// which has the last word). A credential with limits is version 2: a prfect
// that doesn't know limits refuses it.
const RULE_METHODS = /^(\*|[A-Z]+(,[A-Z]+)*)$/;
const RULE_PATH = /^\/[A-Za-z0-9._~!$&'()+,;=:@/*-]*$/;
const RULE_TOOLS = /^[A-Za-z0-9_./*-]+(,[A-Za-z0-9_./*-]+)*$/;
function checkRule(s) {
  const f = s.split(/\s+/);
  if (f.length === 1 && f[0] === "read") return s;
  const [method, path, tools] = f;
  const ok = f.length === (method === "MCP" ? 3 : 2) && s.length <= 512 && RULE_METHODS.test(method) && RULE_PATH.test(path)
    && !path.includes("//") && !path.split("/").some((p) => /^\.\.?(;|$)/.test(p))
    && (method === "MCP" ? RULE_TOOLS.test(tools) : method === "GRAPHQL" || !method.split(",").some((m) => m === "MCP" || m === "GRAPHQL"));
  if (!ok) throw new Error(`“${s}” isn't a limit: use “read”, “GET,HEAD /path/**”, “MCP /mcp tool_a,tool_b” or “GRAPHQL /graphql”`);
  return s;
}
/** c with the limits in text, one a line (none: any request to its hosts). */
function withLimits(c, text) {
  const { allow: _, ...next } = c;
  const allow = text.split("\n").map((l) => l.trim().replace(/\s+/g, " ")).filter(Boolean).map(checkRule);
  if (allow.length > 64) throw new Error("At most 64 limits");
  if (allow.length && c.sign === "google") throw new Error("A Google credential can't have limits: commands get its access tokens themselves");
  return { ...next, v: allow.length ? 2 : 1, ...(allow.length && { allow }) };
}
const LIMITS_HINT = "“read” looks but doesn't change anything: GET requests, git fetches and GraphQL queries. Or one rule a line: “GET /repos/**”, “POST /repos/*/*/issues”, “MCP /mcp search_*,get_issue”.";
const limitsInput = (value = "") => h("textarea", { rows: 3, spellcheck: "false", placeholder: "optional: any request to its hosts" }, value);
/** The limits, for a dialog or a preview: nothing if there are none. */
const limitsNode = (c) => c.allow?.length ? h("span", {}, ...c.allow.flatMap((a, i) => [i ? " " : "", h("code", {}, a)])) : null;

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
  if (!c.base_url !== !c.base_url_env) throw new Error("A base URL needs the variable tools read it from, and the other way round");
  if (c.base_url_env && !ENV_RE.test(c.base_url_env)) throw new Error(`“${c.base_url_env}” isn't a variable name`);
  if (c.base_url) {
    let u;
    try { u = new URL(c.base_url); } catch {}
    const host = u && (u.port ? `${u.hostname}:${u.port}` : u.hostname);
    const covered = host && c.hosts.some((p) => p === host || (!u.port && p === `${host}:443`) || (p.startsWith("*.") && !host.includes(":") && host.endsWith(p.slice(1))));
    if (!u || u.protocol !== "https:" || u.username || u.search || !covered) throw new Error("The base URL must be an https:// URL on one of the hosts");
  }
  return c;
}

async function newCredential(team = null) {
  const field = (label, input, hint) => h("label", { class: "field" }, h("span", {}, label), input, hint && h("span", { class: "muted" }, hint));
  const name = h("input", { placeholder: "e.g. GitHub (work)", maxlength: 120 });
  const secret = h("input", { type: "password", autocomplete: "off", spellcheck: "false", placeholder: "the API key or token" });
  const hosts = h("input", { placeholder: "api.example.com, *.example.com", spellcheck: "false" });
  const env = h("input", { placeholder: "e.g. GH_TOKEN", spellcheck: "false" });
  const header = h("input", { placeholder: "optional, e.g. Authorization: Bearer {secret}", spellcheck: "false" });
  const baseURL = h("input", { placeholder: "optional, e.g. https://api.openai.com/v1", spellcheck: "false" });
  const baseURLEnv = h("input", { placeholder: "e.g. OPENAI_BASE_URL", spellcheck: "false" });
  const ask = h("input", { type: "checkbox" });
  const limits = limitsInput();
  const presets = h("div", { class: "row wrap" }, h("span", { class: "muted" }, "Presets:"),
    ...Object.entries(CRED_PRESETS).map(([k, v]) => h("button", { type: "button", class: "small ghost", onclick: () => {
      hosts.value = v.hosts; env.value = v.env; header.value = v.header;
      baseURL.value = v.base_url || ""; baseURLEnv.value = v.base_url_env || "";
      if (!name.value) name.value = k;
    } }, k)));
  const cred = await modal({
    title: team ? `New credential for “${team.name}”` : "New credential",
    body: [
      h("p", { class: "muted" }, team ? "Sealed to the team's key: every member can use it, and see it. " : "Sealed into your vault like any item. ", h("code", {}, "prfect run"), " gives the command a placeholder, and adds the real secret only to HTTPS requests to these hosts."),
      presets,
      field("Name", name),
      field("Secret", secret),
      field("Hosts", hosts, "Where the secret may go. Nowhere else ever gets it."),
      field("Env variable", env, "The command reads its key from here; it gets the placeholder."),
      field("Header", header, "Optional. Added only when a request has no such header, so plain curl works too. Tools that read the env variable send their own."),
      field("Base URL", baseURL, "Tools that support this use prfect's local address. Cloudflare API tokens also enable HTTPS proxying for other clients."),
      field("Base URL variable", baseURLEnv, "Where those tools read the base URL from."),
      field("Limit to", limits, LIMITS_HINT),
      h("label", { class: "row" }, ask, h("span", {}, "Require approval"), h("span", { class: "muted" }, REQUIRE_APPROVAL_HINT)),
    ],
    actions: [{ label: "Cancel", value: null }, { label: "Seal credential", kind: "", run: async () => {
      const c = { v: 1, secret: secret.value.trim(), hosts: hosts.value.toLowerCase().split(/[\s,]+/).filter(Boolean) };
      if (env.value.trim()) c.env = env.value.trim();
      if (header.value.trim()) c.header = header.value.trim();
      if (baseURL.value.trim()) c.base_url = baseURL.value.trim();
      if (baseURLEnv.value.trim()) c.base_url_env = baseURLEnv.value.trim();
      // Plain Cloudflare tokens also serve curl and other clients that ignore the Wrangler URL.
      if (c.base_url === CRED_PRESETS.Cloudflare.base_url && c.base_url_env === CRED_PRESETS.Cloudflare.base_url_env &&
          c.hosts.includes("api.cloudflare.com")) c.intercept = true;
      if (ask.checked) c.require_approval = true;
      return { title: name.value.trim() || c.hosts[0] || "Credential", cred: checkCredential(withLimits(c, limits.value)) };
    } }],
    onOpen: () => name.focus(),
    cancel: null,
  });
  if (!cred) return;
  const item = { kind: "cred", ...cred };
  await upload([item], team);
  toast(`Sealed. Use it with: prfect run --cred ${item.id} -- <command>`);
}

const REQUIRE_APPROVAL_HINT = "Off: a Rex session gets it while this tab is unlocked, without asking, unless prfect's classifier finds something off about the program asking (an agent that runs commands without asking you, a binary in /tmp, another repository). On: you approve each session's use for 15 minutes, an hour or the session.";

function openCredential(b, content, title, version) {
  let c;
  try { c = JSON.parse(dec.decode(content)); } catch { throw new Error(`“${title}” isn't a valid credential`); }
  // Re-seals it changed (require_approval, its limits): a new version, like a set's
  // edit. The label (its title) is left alone: it doesn't change, and a
  // rename in another tab doesn't bump the version, so writing the title
  // this preview opened with could undo it.
  const reseal = async (next, what, note) => {
    const it = await sealItem({ kind: "cred", title, cred: next });
    const suite = itemSuite(b);
    const box = await C.seal(pubFor(b, suite), it.meta, it.content, suite);
    const r = await fetch(`/api/blobs/${b.id}`, { method: "PUT", body: box, headers: { "Content-Type": "application/octet-stream", "If-Match": String(version) } });
    const j = await r.json().catch(() => ({}));
    if (r.status === 409) throw new Error("This credential changed in another tab: close it and open it again");
    if (!r.ok) throw new Error(j.error || `save failed (${r.status})`);
    trace(`Re-sealed credential “${title}”: ${what}`, "key");
    // A session that already borrowed it keeps its lease until it ends.
    if (note) toast(note);
    await renderVault();
    const fresh = await findItem(b.id, b.team);
    if (fresh) await openBlob(fresh);
  };
  const toggleApproval = () => {
    const next = { ...c };
    if (c.require_approval) delete next.require_approval; else next.require_approval = true;
    return reseal(next, next.require_approval ? "Rex sessions now ask you before using it" : "Rex sessions now get it without asking while this tab is unlocked",
      next.require_approval && `Rex sessions ask from now on. One that already has “${title}” keeps it until its lease ends: revoke it from that session's prfect pane (prfect rex revoke)`);
  };
  const editLimits = async () => {
    const input = limitsInput((c.allow || []).join("\n"));
    const next = await modal({
      title: `What “${title}” may be used for`,
      body: [
        h("p", { class: "muted" }, "prfect refuses any request outside these, and doesn't send it. Leave it empty to allow any request to its hosts. A device with an older prfect can't use a credential with limits until it's upgraded."),
        h("label", { class: "field" }, h("span", {}, "Limit to"), input, h("span", { class: "muted" }, LIMITS_HINT)),
      ],
      actions: [{ label: "Cancel", value: null }, { label: "Save", kind: "", run: async () => withLimits(c, input.value) }],
      onOpen: () => input.focus(),
      cancel: null,
    });
    if (!next) return;
    await reseal(next, next.allow ? `limited to ${next.allow.join("; ")}` : "no limits: any request to its hosts",
      `Saved. A session that already has “${title}” keeps the limits it was lent with until its lease ends: revoke it there to apply these now`);
  };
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
      c.sign !== "google" && ["Limited to", h("span", {}, limitsNode(c) || "nothing: any request to its hosts", " ",
        !b.share && h("button", { class: "linkish", title: LIMITS_HINT, onclick: (e) => guard(e.target, editLimits) }, c.allow ? "Change" : "Limit"))],
      ["Rex sessions", h("span", {}, c.require_approval ? "ask you first" : "get it without asking while this tab is unlocked, unless something about the program asking looks off", " ",
        !b.share && h("button", { class: "linkish", title: REQUIRE_APPROVAL_HINT, onclick: (e) => guard(e.target, toggleApproval) }, c.require_approval ? "Stop asking" : "Require approval"))],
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
    iconButton("copy", `Copy the ${step.toLowerCase()} command`, { "data-copy": elId }));
  return h("ol", { class: "cmds mt12" },
    line("Use", "cred-cmd", `prfect run${serverFlag()} --cred ${id} -- ${example}`),
    line("In Docker", "cred-docker", `prfect run${serverFlag()} --cred ${id} --docker -- docker run --rm your-image`));
}

// A credential set: several credentials approved together (run.go).
const CRED_SET_KIND = "credential-set";
const CRED_SET_TYPE = "application/vnd.prfect.credential-set+json";

/**
 * The credentials a set can hold, by title. A team's set holds only that
 * team's, so every member can open all of it. Your own set holds yours and
 * your teams' (from: the team's name): when a run has both, yours replace the
 * team's for the same env variable or header (run.go, preferOwn).
 */
async function vaultCredentials(team = null, kinds = ["credential"]) {
  const lists = team ? [[team, await get(`/api/teams/${team.id}/blobs`)]]
    : [[null, await get("/api/blobs")], ...(await Promise.all(state.teams.filter((t) => t.ring).map(async (t) => [t, await get(`/api/teams/${t.id}/blobs`)])))];
  const out = [];
  for (const [t, blobs] of lists) {
    for (const b of blobs || []) {
      const label = await labelOf(t ? { ...b, team: t } : b);
      if (kinds.includes(label?.kind)) out.push({ id: b.id, title: label.title, kind: label.kind, from: !team && t ? t.name : "" });
    }
  }
  return out;
}

/** The form for a new set, or for editing one ({ b, title, members, version }). */
async function credentialSetForm(existing, team = null) {
  const creds = await vaultCredentials(team);
  if (!creds.length) throw new Error(team ? `Add a credential to “${team.name}” first: a team set groups the team's credentials` : "Make a credential first: a set groups credentials");
  const name = h("input", { value: existing?.title || "", placeholder: "e.g. Agent tools", maxlength: 120 });
  const boxes = creds.map((c) => h("input", { type: "checkbox", value: c.id, checked: !!existing?.members.includes(c.id) }));
  const missing = existing?.members.filter((m) => !creds.some((c) => c.id === m)) || [];
  return modal({
    title: existing ? `Edit “${existing.title}”` : team ? `New credential set for “${team.name}”` : "New credential set",
    body: [
      h("p", { class: "muted" }, h("code", {}, "prfect run --cred <set>"), " asks for all of these at once, in one approval. Each secret still goes only to its own hosts.", team ? " Any member can use the set; it holds only this team's credentials." : ""),
      h("label", { class: "field" }, h("span", {}, "Name"), name),
      h("div", { class: "field" }, h("span", {}, "Credentials"),
        h("ul", { class: "checks" }, ...creds.map((c, i) => h("li", {}, h("label", {}, boxes[i], ` 🔑 ${c.title} `, h("span", { class: "muted" }, c.from ? `#${c.id}, team ${c.from}` : `#${c.id}`)))))),
      !team && creds.some((c) => c.from) && h("p", { class: "muted" }, "Mix in your teams' credentials if you like. When one of yours uses the same env variable or header as a team's, prfect run uses yours."),
      missing.length > 0 && h("p", { class: "muted" }, `Saving drops ${missing.map((m) => `#${m}`).join(", ")}: no longer in ${team ? "the team vault" : "the vault"}.`),
    ],
    actions: [{ label: "Cancel", value: null }, { label: existing ? "Save" : "Seal set", kind: "", run: async () => {
      const members = boxes.filter((x) => x.checked).map((x) => Number(x.value));
      if (!members.length) throw new Error("Pick at least one credential");
      return { title: name.value.trim() || "Credential set", members };
    } }],
    onOpen: () => name.focus(),
    cancel: null,
  });
}

async function newCredentialSet(team = null) {
  const set = await credentialSetForm(null, team);
  if (!set) return;
  const item = { kind: "credset", ...set };
  await upload([item], team);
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
    const set = await credentialSetForm({ b, title, members, version }, b.team || null);
    if (!set) return;
    const it = await sealItem({ kind: "credset", ...set });
    const suite = itemSuite(b); // a new version keeps the item's suite (a team's: its key's)
    const box = await C.seal(pubFor(b, suite), it.meta, it.content, suite);
    const r = await fetch(`/api/blobs/${b.id}`, { method: "PUT", body: box, headers: { "Content-Type": "application/octet-stream", "If-Match": String(version) } });
    const j = await r.json().catch(() => ({}));
    if (r.status === 409) throw new Error("This set changed in another tab: close it and open it again");
    if (!r.ok) throw new Error(j.error || `save failed (${r.status})`);
    await relabel(b, it.label, suite);
    trace(`Re-sealed credential set “${set.title}” (${set.members.length} credentials)`, "key");
    await renderVault();
    const fresh = await findItem(b.id, b.team);
    if (fresh) await openBlob(fresh);
  };
  $("#preview").replaceChildren(
    h("div", { class: "pv-head" }, h("strong", {}, `🗝️ ${title}`), h("span", { class: "muted" }, ` credential set #${b.id}`), suiteTag(b.suite),
      !b.share && h("button", { class: "small ghost push", onclick: (e) => guard(e.target, edit) }, "Edit"),
      h("button", { class: "small ghost" + (b.share ? " push" : ""), onclick: closePreview }, "Close")),
    h("ul", { class: "credlist" }, ...rows),
    runCmds(b.id, "your-command"));
  $("#preview").hidden = false;
}

// ---- database editor (db.js) ----

const dirty = () => !!state.dbEdit && state.dbEdit.db.mark() !== state.dbEdit.saved;

async function newDatabase(team = null) {
  if (!state.priv) throw new Error("Unlock first to create a database");
  const input = h("input", { value: "Untitled database", maxlength: 120 });
  const title = await modal({
    title: "New database",
    body: [h("p", { class: "muted" }, "An empty SQLite database, sealed into your vault. You edit it here, in memory; Save re-seals it."), input],
    actions: [{ label: "Cancel", value: null }, { label: "Create", kind: "", run: async () => input.value.trim() || "Untitled database" }],
    onOpen: () => { input.focus(); input.select(); input.addEventListener("keydown", (e) => { if (e.key === "Enter") e.target.closest("dialog").querySelector("button:last-child").click(); }); },
    cancel: null,
  });
  if (!title) return;
  const db = await Database.open(null);
  const bytes = db.export();
  db.close();
  const item = { kind: "db", title, bytes };
  await upload([item], team);
  const b = await findItem(item.id, team);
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
      d.b.share ? h("span", { class: "pill", id: "db-state" }, `read-only · shared by ${d.b.owner}${isDirty ? " · changes stay in this tab" : ""}`)
        : h("span", { class: "pill " + (isDirty ? "warn" : "ok"), id: "db-state" }, isDirty ? "unsaved changes" : `saved · v${d.version}`), suiteTag(d.b.suite),
      !d.b.share && h("button", { class: "small" + (isDirty ? "" : " ghost"), id: "db-save", style: "margin-left:auto", onclick: (e) => guard(e.target, saveDatabase) }, "Save"),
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
  if (d.b.share) throw new Error(`Shared with you read-only: download it to keep a copy`);
  const bytes = d.db.export();
  if (bytes.length > MAX_ITEM) throw new Error(`The database is ${fmtBytes(bytes.length)}: over the ${MAX_ITEM >> 20} MB per-item limit`);
  const mark = d.db.mark();
  const suite = itemSuite(d.b); // a new version keeps the item's suite (a team's: its key's)
  const box = await C.seal(pubFor(d.b, suite), { name: d.name, type: SQLITE_TYPE, size: bytes.length, kind: "database", source: "browser", modified: Math.floor(Date.now() / 1000) }, bytes, suite);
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
      await upload([item], d.b.team);
      Object.assign(d, { b: { ...d.b, id: item.id, suite }, title: item.title, version: 1, saved: mark });
      trace(`Saved a copy as “${item.title}”`);
      return renderDatabase();
    }
    return;
  }
  if (!r.ok) throw new Error(j.error || `save failed (${r.status})`);
  d.version = j.version;
  d.saved = mark;
  trace(`Saved “${d.title}” as v${d.version}: the whole database re-sealed to ${d.b.team ? `team “${d.b.team.name}”'s key` : "your public key"} (${fmtBytes(bytes.length)})`, "key");
  renderDatabase();
  renderVault();
}

/** Before closing/locking/switching away from a database with unsaved changes, ask. */
async function leaveDatabase(action = "close") {
  if (!dirty() || state.dbEdit.b.share) return true; // a shared one can't be saved anyway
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
  let finished = false; // Enter saves, and the blur that follows mustn't save again
  const done = async (save) => {
    if (finished) return;
    finished = true;
    const t = input.value.trim();
    if (save && t && t !== label.title) {
      await relabel(b, { ...label, title: t }, labelSuite(b));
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
  const prev = [...btn.childNodes];
  btn.textContent = "Delete?";
  btn.classList.add("armed");
  setTimeout(() => { delete btn.dataset.armed; btn.replaceChildren(...prev); btn.classList.remove("armed"); }, 3000);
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

/**
 * One item in a list. b is a row from /api/blobs, a team's list (b.team set),
 * or /api/shares (b.share set: its secrets, or null secrets while stale).
 */
async function vaultRow(b) {
  const label = await labelOf(b);
  const icon = !state.priv ? "🔒" : { folder: "📁", database: "🗄️", credential: "🔑", [CRED_SET_KIND]: "🗝️", [GH_APP_KIND]: "🐙" }[label?.kind] || "📄";
  const stale = b.share && !b.share.item;
  const title = label?.title || (stale ? `#${b.id} (${b.owner} changed it: it opens once their vault re-shares it)`
    : state.priv ? `#${b.id} (untitled${b.share ? "" : ": open it to name it"})` : `Sealed item #${b.id}`);
  const what = label?.kind === "folder" ? `${label.files} file${label.files === 1 ? "" : "s"} · ` : label?.kind === "database" ? `database · v${b.version} · ` : label?.kind === "credential" ? "credential · " : label?.kind === CRED_SET_KIND ? `credential set · ${label.files} credential${label.files === 1 ? "" : "s"} · ` : "";
  const from = b.share ? `shared by ${b.owner}` : b.team ? `added by ${b.by}` : `via ${b.source}`;
  const shared = b.shares ? ` · shared with ${b.shares}${b.staleShares ? " (updating)" : ""}` : "";
  const row = h("li", { class: "item vault" },
    h("span", { class: "icon" }, icon),
    h("div", {},
      h("button", { class: "linkish", disabled: stale, onclick: (e) => guard(e.target, () => openBlob(b)) }, title), pqMark(b),
      h("div", { class: "meta" }, h("span", { class: "id", title: `prfect download ${b.id}` }, `#${b.id}`), ` · ${what}${fmtBytes(b.size)} sealed · ${from} · ${ago(b.createdAt)}${shared}`)),
    h("div", { class: "acts" },
      !b.team && !b.share && state.priv && iconButton("share", `Share “${label?.title || `#${b.id}`}” with another prfect account`, { class: "share", onclick: (e) => guard(e.currentTarget, () => shareDialog(b, label?.title || `#${b.id}`)) }),
      label && !b.share && iconButton("pencil", `Rename “${label.title}”`, { class: "edit", onclick: () => startRename(row, b, label) }),
      b.share
        ? iconButton("x", "Remove from your list (click twice)", { class: "del danger", onclick: (e) => confirmThen(e.currentTarget, async () => {
          await send("DELETE", `/api/blobs/${b.id}/shares/${state.me.id}`);
          if (state.openId === b.id) closePreview();
          trace(`Removed #${b.id}, shared by ${b.owner}, from your list`);
          renderVault();
        }) })
        : iconButton("trash", `Delete “${label?.title || `#${b.id}`}” (click twice)`, { class: "del danger", onclick: (e) => confirmThen(e.currentTarget, async () => {
          await send("DELETE", `/api/blobs/${b.id}`);
          if (state.openId === b.id) closePreview();
          trace(`Deleted sealed item #${b.id}${b.team ? ` from team “${b.team.name}”` : ""}`);
          renderVault();
        }) })));
  return row;
}

async function renderVault() {
  const blobs = (await get("/api/blobs")) || [];
  const list = $("#blobs");
  list.replaceChildren(...(await Promise.all(blobs.map(vaultRow))));
  if (!blobs.length) list.append(h("li", { class: "empty" }, "Your vault is empty. Drop a file above, or seal one from a terminal with prfect upload."));
  $("#blob-hint").textContent = state.priv ? "Only your public key seals; opening happens in this tab." : "Locked: titles and contents stay sealed. You can still add items.";
  await renderTeamVaults();
  await renderShared();
  reshareStale(blobs); // not awaited: owners keep shares current in the background
}

// ---- post-quantum boxes: suite 3 (X-Wing), the default (docs/POST-QUANTUM.md) ----
// Every account gets one X-Wing key at its first passkey unlock (ensurePQ),
// and every new item is sealed with it. The P-256 key stays: it is the
// account's identity (what devices pin and the pairing handshake proves) and
// it opens older items. Saves and renames keep an item's suite (b.suite, read
// from the box), and the server checks that too. Team keys are X-Wing too
// (TEAM_SUITE).

const PQ = 3;
/** The account's active suite-3 key as the server lists it ({ kid, pub }), or undefined. */
const pqListed = () => state.me?.account?.keys?.find((k) => k.suite === PQ && !k.retired);
const pqEnabled = () => !!pqListed();
/** The suite an item's label (and so the item) is sealed with, from its first byte. */
const labelSuite = (b) => (b.label ? C.boxSuite(b64u.decode(b.label)) : suiteId());
/** A cached ring without an active key the server lists (made on another device): unlock again. */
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
  if (!l) throw new Error("This account has no post-quantum key yet: unlock with your passkey to make it");
  return b64u.decode(l.pub);
}

/**
 * Make the account's suite-3 key if it has none. adopt runs this at every
 * passkey unlock, so new and existing accounts get one without asking;
 * unlock: true (the card's button) asks for the passkey when the master key
 * isn't in memory. The key never becomes the default: see seal.go.
 */
async function ensurePQ({ unlock = false } = {}) {
  if (C.activeKey(state.ring, PQ) || pqListed()) return; // listed but not in this ring: restoreRing asks to unlock again
  if (!state.amk) {
    if (!unlock) return;
    toast("Confirm with your passkey: the post-quantum key is wrapped under your master key.");
    return unlockWithPasskey({ username: state.me.user }); // adopt makes it
  }
  const k = await C.newAccountKey(state.amk, PQ);
  const { kid, fingerprint } = await send("POST", "/api/account/keys",
    { suite: PQ, pub: b64u.encode(k.pub), wrappedPriv: b64u.encode(k.wrappedPriv), makeDefault: false });
  state.ring = C.keyOrder([...state.ring, { kid, suite: PQ, pub: k.pub, priv: k.privateKey, retired: null }]);
  await recache(state.ring, state.pub, [{ kid, suite: PQ, pub: k.pub, retired: null, raw: k.raw }]);
  trace(`Made this account's post-quantum key ${fingerprint}: X-Wing (ML-KEM-768 + X25519), wrapped under your master key. New items are sealed with it.`, "key");
  await refresh();
  await resealSettings().catch((e) => trace(`Re-sealing your settings failed: ${e.message}`, "bad")); // synced settings move to it too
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
      h("p", { class: "sub" }, "This account has no post-quantum key yet, so new items can't be sealed: prfect no longer seals with P-256. Unlocking with your passkey makes the key, an X-Wing (ML-KEM-768 + X25519) key wrapped under your master key."),
      whyPQ(),
      h("button", { id: "btn-pq-enable", class: "small", onclick: (e) => guard(e.target, () => ensurePQ({ unlock: true })) }, "Make the post-quantum key"));
    return;
  }
  const fp = await C.fingerprint(b64u.decode(l.pub));
  el.replaceChildren(
    h("p", { class: "sub" }, h("span", { class: "pill pq" }, "on"), " Every new item is sealed post-quantum, with X-Wing (ML-KEM-768 + X25519). Items sealed with P-256 before stay as they are. Teams use X-Wing keys too."),
    whyPQ(),
    h("p", { class: "muted mt6" }, "Post-quantum key ", h("code", { id: "pq-fp" }, fp), ". ", h("code", {}, "prfect upload"),
      " seals to it; with a token add ", h("code", {}, `--pq-pin ${fp}`), " the first time."));
}

/** Why, as of December 2026. */
const whyPQ = () => h("p", { class: "muted" }, "In December 2026 the NSA urged an immediate move to post-quantum cryptography and away from 256-bit elliptic curves such as P-256 and X25519, after disclosures that read as a classical attack rather than a quantum one. X-Wing keeps these items shut as long as ML-KEM-768 holds. Its key sits in this page's memory while unlocked, since browsers have no ML-KEM yet.");

/** `prfect upload` asks for the suite-3 key over the pairing channel (pq.go). */
async function pairPQKey(pair) {
  const k = C.activeKey(state.ring, PQ);
  if (!k) {
    const reason = pqEnabled() ? "this tab's keys predate the post-quantum key: lock and unlock it, then try again" : "this vault has no post-quantum key yet: unlock it with your passkey, then try again";
    trace(`“${pair.device.label}” asked for the post-quantum key: ${reason}`, "bad");
    return pair.send({ type: "deny", reason });
  }
  await pair.send({ type: "pqkey", suite: PQ, pub: b64u.encode(k.pub) });
  trace(`Confirmed the post-quantum key ${await C.fingerprint(k.pub)} to “${pair.device.label}” for prfect upload`, "key");
}


// ---- team vaults and shared items (teams.go, docs/SHARING.md) ----
// A team has its own key pair. Its private half reaches each member as an
// envelope sealed to their account key, so a member's tab opens the team's
// items with a team ring, the way it opens its own with the account ring.
// Sharing one item hands another account that box's HPKE secret, sealed to
// them: the secret `prfect download` uses, which opens that box and no other.
//
// The server answers "what is Bob's key?" and "what is this team's key?", so
// it could answer with a key of its own. The tab pins both in the synced
// settings: another account's key on first use (after you compare
// fingerprints), and a team's key when it first opens. A team key then only
// changes through a rotation statement MAC'd with the old key's hand-off
// secret, which the server never has.

// A team has one active key: X-Wing (suite 3) since teams went post-quantum,
// P-256 (suite 2) for a team an admin's tab hasn't moved yet (loadTeams).
const TEAM_SUITE = 3;
/** The team's active key, as the server lists it. */
const teamListed = (team) => team.keys.filter((k) => !k.retired).sort((a, b) => b.kid - a.kid)[0];
const teamKeyCache = new Map(); // envelope -> opened team key (ring entry + hand-off secret)
const shareCache = new Map();   // share envelope -> its secrets

/** The ring that opens an item: its team's, or the account's. */
const ringOf = (b) => (b?.team ? b.team.ring : state.ring);

/** The key to seal a team's new items to: its active key, if the tab could verify it. */
function teamWriteKey(team) {
  if (team.problem) throw new Error(`Not sealing to team “${team.name}”: ${team.problem}`);
  const listed = teamListed(team);
  const k = team.ring && listed && team.ring.find((x) => x.kid === listed.kid);
  if (!k) throw new Error(`Unlock to add to team “${team.name}”`);
  return k;
}

/** The suite a new version of b is sealed with: its own, or its team key's (which may have moved to post-quantum). */
const itemSuite = (b) => (b.team ? teamWriteKey(b.team).suite : b.suite ?? suiteId());

/**
 * Re-seal a team item, and its title (label, if given, else its current one),
 * to the team's active key: for items sealed before the team moved to
 * post-quantum. The server accepts that one change of suite for team items.
 */
async function moveTeamItem(b, label = null) {
  const tk = teamWriteKey(b.team);
  const resp = await fetch(`/api/blobs/${b.id}`);
  if (!resp.ok) throw new Error(`#${b.id}: ${resp.status}`);
  const version = Number(resp.headers.get("X-Prfect-Version") || 1);
  const box = new Uint8Array(await resp.arrayBuffer());
  if (!label && C.boxSuite(box) === tk.suite) return false; // already on the team's key
  const opened = await C.openAny(b.team.ring, box);
  label = label ?? await labelOf(b);
  const headers = { "Content-Type": "application/octet-stream", "If-Match": String(version) };
  if (label) headers["X-Prfect-Label"] = b64u.encode(await C.sealLabel(tk.pub, label, tk.suite));
  const r = await fetch(`/api/blobs/${b.id}`, { method: "PUT", body: await C.seal(tk.pub, opened.meta, opened.content, tk.suite), headers });
  if (r.status === 409) return false; // changed meanwhile: its next save seals it to the new key anyway
  if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || `re-seal #${b.id}: ${r.status}`);
  b.suite = tk.suite;
  return true;
}

/** Move a post-quantum team's older items to its key, in the background. */
async function moveTeamItems(team) {
  const tk = teamWriteKey(team);
  let n = 0;
  for (const b of ((await get(`/api/teams/${team.id}/blobs`)) || []).map((x) => ({ ...x, team }))) {
    if ((b.label && C.boxSuite(b64u.decode(b.label)) === tk.suite) || !state.priv) continue; // unlabeled: moveTeamItem looks at the box
    try { if (await moveTeamItem(b)) n++; } catch (e) { trace(`Team “${team.name}” #${b.id} stays on its old key: ${e.message}`, "bad"); }
  }
  if (n) trace(`Re-sealed ${n} item${n === 1 ? "" : "s"} of team “${team.name}” to its post-quantum key`, "key");
}

/** The public key a new version or label of b is sealed to. */
const pubFor = (b, suite) => (b?.team ? teamWriteKey(b.team).pub : writePub(suite));

/** Open an item's box: with a share's secret, or its ring. */
async function openBox(b, box) {
  if (!b.share) return C.openAny(ringOf(b), box);
  if (!b.share.item) throw new Error(`${b.owner} changed this item since sharing it: it opens once their vault re-shares it`);
  return C.openWithSecret(b.share.item, box);
}

/** A just-made item's row, to open it. */
async function findItem(id, team) {
  const list = team ? await get(`/api/teams/${team.id}/blobs`) : await get("/api/blobs");
  const b = (list || []).find((x) => x.id === id);
  return b && (team ? { ...b, team } : b);
}

/**
 * Another person's prfect name. Not a login field: password managers and
 * passkey autofill (Safari offers your own passkeys on anything that looks
 * like a username box) should leave it alone.
 */
const nameInput = (placeholder = "their prfect name") => h("input", {
  type: "text", name: "prfect-recipient", placeholder, autocomplete: "off", spellcheck: "false", autocapitalize: "none",
  "data-1p-ignore": true, "data-lpignore": "true", "data-bwignore": true, "data-form-type": "other",
});

/** Radio buttons drawn as one segmented control, with a line under it for the chosen option. value is the choice. */
function segmented(name, options) {
  const note = h("span", { class: "seg-note" }, options[0][2] || "");
  const radios = options.map(([value, , hint], i) => {
    const r = h("input", { type: "radio", name, value, checked: i === 0 });
    r.addEventListener("change", () => { note.textContent = hint || ""; });
    return r;
  });
  const el = h("div", { class: "seg-wrap" }, h("div", { class: "seg", role: "radiogroup" }, ...options.map(([, label], i) => h("label", {}, radios[i], h("span", {}, label)))), note);
  Object.defineProperty(el, "value", { get: () => radios.find((r) => r.checked)?.value || "" });
  el.focus = () => radios.find((r) => r.checked)?.focus();
  return el;
}

/** A small form in a modal; resolves with read() of the fields, or null. */
function askFor({ title, body, fields, ok, after }) {
  return modal({
    // a segmented choice holds several inputs, so it gets a div, not a label.
    // after(first input): something to show under the first field (linkedPicker).
    title, body: [...[].concat(body || []), ...fields.flatMap(([label, input], i) => [h(input.matches("input, select, textarea") ? "label" : "div", { class: "field" }, h("span", {}, label), input), i === 0 && after?.(input)])],
    actions: [{ label: "Cancel", value: null }, { label: ok, kind: "", run: async () => fields.map(([, input]) => input.value.trim()) }],
    onOpen: () => fields[0][1].focus(),
    cancel: null,
  });
}

// ---- pinning other accounts' keys ----

/**
 * The public key to seal to for another account, once you've compared its
 * fingerprint. The first time, and whenever it differs from what you pinned,
 * you're asked; after that it's silent. quiet: don't ask, return null (for
 * background work like refreshing a share). The answer is pinned in the
 * synced settings, so your other browsers know it too.
 */
async function pinnedKey(name, pubB64, { quiet = false } = {}) {
  if (!state.settings) throw new Error("Unlock first: pinned keys live in your synced settings");
  const pub = b64u.decode(pubB64);
  const fp = await C.fingerprint(pub);
  const pinned = state.settings.contacts?.[name];
  if (pinned === fp) return pub;
  if (quiet) return null;
  const ok = await modal({
    tone: pinned ? "danger" : "warn",
    title: pinned ? `${name}'s key changed` : `Check ${name}'s key`,
    body: [
      pinned
        ? h("p", {}, "The server now says ", h("strong", {}, name), "'s account key is a different one. That's expected if they rotated their key (", h("em", {}, "Rotate now"), ", or the yearly rotation), or got their post-quantum key, which prfect now seals to. It's also what a server substituting its own key would look like.")
        : h("p", {}, "This is the first time you're sealing something to ", h("strong", {}, name), ". The server says this is their account key. Ask them to read theirs to you, by phone or in person: it's behind the QR button next to their name. Quicker next time: scan their QR code, and prfect checks it for you."),
      pinned && h("div", { class: "fp" }, h("div", { class: "muted" }, "Pinned before"), h("code", {}, spaced(pinned))),
      h("div", { class: "fp" }, h("div", { class: "muted" }, pinned ? "Now" : `${name}'s key`), h("code", {}, spaced(fp))),
      h("p", { class: "muted" }, "If they match, only ", name, " can open what you seal to it. prfect remembers it and asks again only if it changes."),
    ],
    actions: [{ label: "Cancel", value: false, focus: true }, { label: pinned ? "Trust the new key" : "It matches", value: true, kind: pinned ? "danger" : "" }],
  });
  if (!ok) return null;
  await saveSettings({ contacts: { ...(state.settings.contacts || {}), [name]: fp } });
  trace(`Pinned ${name}'s account key ${fp} in your synced settings`, "key");
  return pub;
}

/** The key others seal envelopes to for you (the server's SealKey): your post-quantum key once you have one. */
const ownSealKey = () => C.activeKey(state.ring, PQ) ?? defaultRingKey();

/** Your own key, as a team member row lists it: it must be the one this tab holds. */
function selfKey(m) {
  const mine = state.ring && ownSealKey();
  if (!mine || b64u.encode(mine.pub) !== m.publicKey) throw new Error("Your account key changed in another browser: reload this tab");
  return mine.pub;
}

// ---- linked accounts: a link (or its QR code) that vouches for your key ----
// Your link names you and your key's fingerprint: …/#link=alice&fp=<20 hex>.
// The fingerprint is in the fragment, so the server never sees it. Whoever
// opens it gets your key from the server and checks it against the link:
// it came from you directly (a QR scanned in person, or a message), so a
// match pins your key in their synced settings (`contacts`), the same pin
// the fingerprint check makes. After that, sharing with you or adding you to
// a team asks them nothing.

/** What others pin for you: your post-quantum key's fingerprint, once you have one (sealKey in /api/me). */
const myFp = () => state.me.sealKey?.fingerprint ?? state.me.fingerprint;
const linkURL = () => `${location.origin}/#link=${encodeURIComponent(state.me.user)}&fp=${myFp()}`;

/** A QR code as an SVG: dark modules on white, with the quiet zone scanners need. */
function linkQR(text) {
  const q = qrcode(0, "M");
  q.addData(text);
  q.make();
  const n = q.getModuleCount(), pad = 4, NS = "http://www.w3.org/2000/svg";
  let d = "";
  for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) if (q.isDark(r, c)) d += `M${c + pad} ${r + pad}h1v1h-1z`;
  const svg = document.createElementNS(NS, "svg");
  for (const [k, v] of Object.entries({ class: "qr", viewBox: `0 0 ${n + 2 * pad} ${n + 2 * pad}`, role: "img", "aria-label": "QR code of your link", "shape-rendering": "crispEdges" })) svg.setAttribute(k, v);
  const bg = document.createElementNS(NS, "rect");
  for (const [k, v] of Object.entries({ width: n + 2 * pad, height: n + 2 * pad, fill: "#fff" })) bg.setAttribute(k, v);
  const path = document.createElementNS(NS, "path");
  path.setAttribute("d", d);
  path.setAttribute("fill", "#000");
  svg.append(bg, path);
  return svg;
}

/** Linked accounts: name -> pinned fingerprint, from the synced settings. */
const linked = () => Object.entries(state.settings?.contacts || {}).sort(([a], [b]) => a.localeCompare(b));

/** The QR button: your link, its QR code, and the accounts you've linked. A sheet on phones. */
async function linkDialog() {
  if (!state.me?.fingerprint) throw new Error("This account has no key yet");
  const url = linkURL();
  const list = h("ul", { class: "list linked" });
  const renderLinked = () => list.replaceChildren(...(linked().length ? linked().map(([name, fp]) => item("", name, `🔑 ${spaced(fp)}`,
    iconButton("x", `Unlink ${name} (click twice)`, { class: "del danger", onclick: (e) => confirmThen(e.currentTarget, async () => {
      const contacts = { ...(state.settings.contacts || {}) };
      delete contacts[name];
      await saveSettings({ contacts });
      trace(`Unlinked ${name}: the next share or invite checks their key again`);
      renderLinked();
    }) }))) : [h("li", { class: "empty" }, state.settings ? "No linked accounts yet. Scan someone's code, or open their link." : "Unlock to see the accounts you've linked.")]));
  renderLinked();
  await modal({
    tone: "sheet",
    title: "Link with someone",
    body: [
      h("div", { class: "qr-wrap" }, linkQR(url)),
      h("p", { class: "muted center" }, "They scan this with their phone's camera, or open your link. prfect checks that the key the server gives them is the one in the link, and then they can share with you and add you to teams without another check."),
      h("ol", { class: "cmds" }, h("li", {}, h("span", { class: "step" }, "Your link"), h("code", { id: "my-link" }, url), iconButton("copy", "Copy your link", { "data-copy": "my-link" }))),
      h("p", { class: "muted" }, "Reading it out instead? Your key is ", h("code", { id: "me-fp" }, spaced(myFp())), "."),
      h("h3", { class: "m-sub" }, "Linked accounts"),
      list,
    ],
    actions: [{ label: "Done", value: null, kind: "" }],
    cancel: null,
  });
}

/** A link in the address bar: keep it until the vault is unlocked, then link. */
function takeAccountLink() {
  if (!location.hash.startsWith("#link=")) return;
  const q = new URLSearchParams(location.hash.slice(1));
  history.replaceState(null, "", location.pathname + location.search);
  const name = (q.get("link") || "").trim(), fp = (q.get("fp") || "").toLowerCase();
  if (!name || !/^[0-9a-f]{20}$/.test(fp)) return toast("That prfect link is incomplete: ask for it again", true);
  sessionStorage.setItem("prfect.pendingLink", JSON.stringify({ name, fp }));
}

async function linkFromPending() {
  const raw = sessionStorage.getItem("prfect.pendingLink");
  if (!raw || !state.me) return;
  if (!state.settings) return toast("Unlock to finish linking: linked accounts live in your synced settings");
  sessionStorage.removeItem("prfect.pendingLink");
  const { name, fp } = JSON.parse(raw);
  await guard(null, () => linkAccount(name, fp));
}

/** Link with name, whose link says their key is fp. */
async function linkAccount(name, fp) {
  if (name.toLowerCase() === state.me.user.toLowerCase()) return toast("That's your own link: share it with someone else");
  const u = await get(`/api/users/${encodeURIComponent(name)}`);
  const now = await C.fingerprint(b64u.decode(u.publicKey));
  const pinned = state.settings.contacts?.[u.name];
  if (now !== fp) {
    trace(`${u.name}'s link says key ${fp}, but the server gives ${now}: not linked`, "bad");
    return modal({
      tone: "danger", title: `This link doesn't match ${u.name}'s key`,
      body: [
        h("p", {}, "The link says one key; the server gives another. Maybe ", h("strong", {}, u.name), " rotated their key since sending it. Or the server is substituting a key of its own. Ask them for a fresh link."),
        h("div", { class: "fp" }, h("div", { class: "muted" }, "The link"), h("code", {}, spaced(fp))),
        h("div", { class: "fp" }, h("div", { class: "muted" }, "The server"), h("code", {}, spaced(now))),
      ],
      actions: [{ label: "Close", value: null, kind: "" }],
    });
  }
  if (pinned === fp) return toast(`You're already linked with ${u.name}`);
  const ok = await modal({
    title: `Link with ${u.name}?`,
    body: [
      h("p", {}, "The key the server gives for ", h("strong", {}, u.name), " matches their link, so it's theirs."),
      h("div", { class: "fp" }, h("div", { class: "muted" }, "Their key"), h("code", {}, spaced(fp))),
      pinned && h("p", { class: "muted" }, `It replaces the key you had for them (${spaced(pinned)}), as when someone rotates their key.`),
      h("p", { class: "muted" }, `Once linked, sharing with ${u.name} or adding them to a team won't ask you to check their key. Only open links you got from them.`),
    ],
    actions: [{ label: "Cancel", value: false }, { label: `Link with ${u.name}`, value: true, kind: "" }],
  });
  if (!ok) return;
  await saveSettings({ contacts: { ...(state.settings.contacts || {}), [u.name]: fp } });
  trace(`Linked with ${u.name}: their key ${fp} matches the link they gave you, pinned in your synced settings`, "key");
  toast(`Linked with ${u.name}`);
}

/** Your linked accounts as one-click choices under a name field, minus those already there. */
function linkedPicker(input, exclude = []) {
  const skip = new Set(exclude.map((n) => n.toLowerCase()));
  const names = linked().map(([n]) => n).filter((n) => !skip.has(n.toLowerCase()));
  if (!names.length) return null;
  return h("div", { class: "picker" }, ...names.map((n) => h("button", { type: "button", class: "small ghost chip-btn", onclick: () => { input.value = n; input.focus(); } }, n)));
}

// ---- teams ----

/** List the teams and open this account's envelopes into a ring per team. */
async function loadTeams() {
  if (!state.me) return;
  const list = (await get("/api/teams")) || [];
  if (!state.ring) { state.teams = list.map((t) => ({ ...t, ring: null })); return; }
  const teams = [];
  for (const t of list) {
    const team = { ...t, ring: [], problem: null };
    for (const k of t.keys) {
      if (!k.envelope) continue;
      try {
        let e = teamKeyCache.get(k.envelope);
        if (!e) {
          const o = await C.openTeamKey(state.ring, b64u.decode(k.envelope), { team: t.uid, kid: k.kid, pub: b64u.decode(k.pub) });
          C.wipe(o.pkcs8);
          const { pkcs8, ...rest } = o;
          e = rest;
          teamKeyCache.set(k.envelope, e);
        }
        team.ring.push({ ...e, retired: k.retired ?? null });
      } catch (err) {
        team.problem = `team key ${k.kid} didn't open (${err.message})`;
      }
    }
    team.ring = C.keyOrder(team.ring);
    if (!team.problem) await verifyTeamKey(team);
    else trace(`Team “${team.name}”: ${team.problem}`, "bad");
    teams.push(team);
  }
  state.teams = teams;
  for (const t of teams) {
    if (!t.problem && teamListed(t)?.suite === TEAM_SUITE && t.keys.some((k) => k.suite !== TEAM_SUITE) && state.priv && !movedTeams.has(t.id)) {
      movedTeams.add(t.id);
      moveTeamItems(t).catch((e) => trace(`Team “${t.name}”: moving older items to its post-quantum key failed: ${e.message}`, "bad"));
    }
    // Moving to post-quantum is tried once per tab, and never asks: a member whose
    // key isn't pinned (or changed) leaves it for a rotation the admin starts.
    const upgrade = teamListed(t)?.suite !== TEAM_SUITE && !upgradeTried.has(t.id);
    if ((t.needsRotation || upgrade) && t.role === "admin" && !t.problem && state.settings && !rotatingTeams.has(t.id)) {
      rotatingTeams.add(t.id);
      if (!t.needsRotation) upgradeTried.add(t.id);
      rotateTeam(t, [], { quiet: !t.needsRotation }).then(() => trace(t.needsRotation ? `Someone left team “${t.name}”: rotated its key so they can't open what's added from now on`
        : `Moved team “${t.name}” to a post-quantum (X-Wing) key, vouched for by its P-256 key`, "key"))
        .catch((e) => trace(t.needsRotation ? `Team “${t.name}” needs a new key (someone left): ${e.message}`
          : `Team “${t.name}” stays on its P-256 key for now: ${e.message}`, "bad"))
        .finally(() => { rotatingTeams.delete(t.id); loadTeams().then(renderTeams).then(renderVault).catch(() => {}); });
    }
  }
}
const rotatingTeams = new Set();
const upgradeTried = new Set(); // teams this tab tried moving to post-quantum
const movedTeams = new Set(); // teams whose older items this tab already moved to their post-quantum key

/**
 * Check the team's current key against the one this account pinned for it:
 * the same key, or reached from it through rotation statements, each MAC'd
 * with the previous key's hand-off secret (which the server can't have).
 * The first time, pin what's there. Sets team.problem if it doesn't check out.
 */
async function verifyTeamKey(team) {
  const listed = teamListed(team);
  const cur = listed && team.ring.find((k) => k.kid === listed.kid);
  if (!cur) { team.problem = "this account has no envelope for the team's current key"; return; }
  team.fingerprint = await C.fingerprint(cur.pub);
  if (!state.settings) return;
  const pins = state.settings.teamPins || {};
  const pin = pins[team.uid];
  const savePin = () => saveSettings({ teamPins: { ...(state.settings.teamPins || {}), [team.uid]: { kid: cur.kid, fp: team.fingerprint } } });
  if (!pin) { await savePin(); trace(`Pinned team “${team.name}”'s key ${team.fingerprint}`, "key"); return; }
  if (pin.kid === cur.kid) {
    if (pin.fp !== team.fingerprint) team.problem = "its key isn't the one you pinned, and no rotation explains it";
    return;
  }
  let prev = team.ring.find((k) => k.kid === pin.kid);
  if (!prev || (await C.fingerprint(prev.pub)) !== pin.fp) { team.problem = "the key you pinned for it is gone"; return; }
  for (const k of team.keys.filter((x) => x.kid > pin.kid && x.kid <= listed.kid).sort((a, b) => a.kid - b.kid)) {
    const next = team.ring.find((x) => x.kid === k.kid);
    const st = next && k.rotation && C.teamRotationStatement(team.uid, k.kid, prev.suite, prev.pub, next.suite, next.pub, k.rotation.at);
    if (!st || b64u.encode(await C.rotationMac(prev.handoff, st)) !== k.rotation.mac) {
      team.problem = `its key ${k.kid} isn't vouched for by key ${prev.kid}`;
      return;
    }
    prev = next;
  }
  await savePin();
  trace(`Team “${team.name}” has a new key (${team.fingerprint}): its rotation statement checked out, so this tab follows it`, "key");
}

async function createTeam() {
  if (!state.priv || !state.settings) throw new Error("Unlock first to make a team");
  const [name] = (await askFor({ title: "New team", ok: "Create team",
    body: h("p", { class: "muted" }, "A team vault has its own key. You add people by name, and each gets the key sealed to their account. The server sees the team's name and who's in it, never its items."),
    fields: [["Name", h("input", { placeholder: "e.g. Infra", maxlength: 64 })]] })) || [];
  if (!name) return;
  const uid = b64u.encode(crypto.getRandomValues(new Uint8Array(16)));
  const k = await C.newTeamKey(TEAM_SUITE);
  const mine = ownSealKey();
  try {
    const envelope = await C.sealEnvelope(mine.pub, mine.suite, C.TEAM_KEY, C.teamKeyBody(uid, 1, k));
    await send("POST", "/api/teams", { uid, name, suite: k.suite, pub: b64u.encode(k.pub), envelope: b64u.encode(envelope) });
    trace(`Made team “${name}”: a new post-quantum (X-Wing) key ${await C.fingerprint(k.pub)}, its private half sealed to your account key`, "key");
  } finally { C.wipe(k.pkcs8, k.handoff); }
  await loadTeams();
  renderTeams();
  await renderVault();
}

/** Add someone: every team key (so older items open too), sealed to their account key. */
async function addMember(team) {
  const role = segmented("role", [["member", "Member", "Opens, adds and edits the team's items."], ["admin", "Admin", "Also adds and removes people."]]);
  const got = await askFor({ title: `Add someone to “${team.name}”`, ok: "Add",
    body: h("p", { class: "muted" }, "They get every key the team has had, so they can open everything already in it."),
    fields: [["Their prfect name", nameInput()], ["Role", role]], after: (input) => linkedPicker(input, team.members.map((m) => m.name)) });
  if (!got?.[0]) return;
  const u = await get(`/api/users/${encodeURIComponent(got[0])}`);
  if (team.members.some((m) => m.id === u.id)) throw new Error(`${u.name} is already in “${team.name}”`);
  const pub = await pinnedKey(u.name, u.publicKey);
  if (!pub) return;
  const envelopes = {};
  for (const k of team.keys) {
    if (!k.envelope) throw new Error(`This account has no envelope for team key ${k.kid}, so it can't give it to anyone`);
    const o = await C.openTeamKey(state.ring, b64u.decode(k.envelope), { team: team.uid, kid: k.kid, pub: b64u.decode(k.pub) });
    try { envelopes[k.kid] = b64u.encode(await C.sealEnvelope(pub, u.suite, C.TEAM_KEY, C.teamKeyBody(team.uid, k.kid, o))); }
    finally { C.wipe(o.pkcs8); }
  }
  await send("POST", `/api/teams/${team.id}/members`, { user: u.name, role: got[1], envelopes });
  trace(`Added ${u.name} to “${team.name}”: sealed its ${team.keys.length} key${team.keys.length === 1 ? "" : "s"} to their account key`, "key");
  await loadTeams();
  renderTeams();
}

/**
 * A new team key, sealed to everyone staying, vouched for by the current
 * key's hand-off secret. remove: member ids leaving with it. Old keys stay,
 * so old items still open for those who stay. Whoever leaves keeps whatever
 * they could already open.
 */
async function rotateTeam(team, remove = [], { quiet = false } = {}) {
  const cur = teamWriteKey(team);
  if (!cur?.handoff) throw new Error("This tab doesn't hold the team's current key");
  const kid = Math.max(...team.keys.map((k) => k.kid)) + 1;
  const at = Math.floor(Date.now() / 1000);
  const k = await C.newTeamKey(TEAM_SUITE); // a P-256 team moves to post-quantum here
  try {
    const mac = await C.rotationMac(cur.handoff, C.teamRotationStatement(team.uid, kid, cur.suite, cur.pub, k.suite, k.pub, at));
    const envelopes = {};
    for (const m of team.members) {
      if (remove.includes(m.id)) continue;
      const pub = m.id === state.me.id ? selfKey(m) : await pinnedKey(m.name, m.publicKey, { quiet });
      if (!pub) throw new Error(`Not rotating: ${m.name}'s key wasn't confirmed${quiet ? " (remove and re-add them, or share with them once, to confirm it)" : ""}`);
      envelopes[m.id] = b64u.encode(await C.sealEnvelope(pub, m.suite, C.TEAM_KEY, C.teamKeyBody(team.uid, kid, k)));
    }
    await send("POST", `/api/teams/${team.id}/rotate`, { kid, suite: k.suite, pub: b64u.encode(k.pub), at, mac: b64u.encode(mac), envelopes, remove, oldPub: b64u.encode(cur.pub), oldSuite: cur.suite });
    trace(`New key ${kid} for “${team.name}” (${await C.fingerprint(k.pub)}), sealed to ${Object.keys(envelopes).length} member${Object.keys(envelopes).length === 1 ? "" : "s"} and vouched for by key ${cur.kid}`, "key");
  } finally { C.wipe(k.pkcs8, k.handoff); }
}

async function removeMember(team, m) {
  const ok = await modal({
    tone: "warn", title: `Remove ${m.name} from “${team.name}”?`,
    body: [
      h("p", {}, "The team gets a new key, sealed to everyone else, so ", h("strong", {}, `${m.name} can't open anything added from now on`), "."),
      h("p", {}, "They keep what they could already open: anything they downloaded, and the old keys if they kept them. The server stops giving them the team's items."),
    ],
    actions: [{ label: "Cancel", value: false }, { label: `Remove ${m.name}`, value: true, kind: "danger" }],
  });
  if (!ok) return;
  await rotateTeam(team, [m.id]);
  trace(`Removed ${m.name} from “${team.name}”`);
  await loadTeams();
  renderTeams();
  await renderVault();
}

async function leaveTeam(team) {
  const ok = await modal({
    tone: "warn", title: `Leave “${team.name}”?`,
    body: h("p", {}, "You lose access to its items. An admin's vault gives the team a new key the next time it's unlocked."),
    actions: [{ label: "Cancel", value: false }, { label: "Leave", value: true, kind: "danger" }],
  });
  if (!ok) return;
  await send("DELETE", `/api/teams/${team.id}/members/me`);
  const { [team.uid]: _, ...pins } = state.settings?.teamPins || {};
  if (state.settings) await saveSettings({ teamPins: pins });
  trace(`Left team “${team.name}”`);
  await loadTeams();
  renderTeams();
  await renderVault();
}

async function deleteTeam(team) {
  const ok = await modal({
    tone: "danger", title: `Delete “${team.name}” and its items?`,
    body: h("p", {}, "Every item in the team vault is deleted, for everyone in it. Members who downloaded something keep their copy."),
    actions: [{ label: "Cancel", value: false, focus: true }, { label: "Delete team", value: true, kind: "danger" }],
  });
  if (!ok) return;
  const r = await send("DELETE", `/api/teams/${team.id}`);
  trace(`Deleted team “${team.name}” and its ${r.deleted} item${r.deleted === 1 ? "" : "s"}`);
  await loadTeams();
  renderTeams();
  await renderVault();
}

/** The Teams card: members, keys and management. */
function renderTeams() {
  const el = $("#teams");
  if (!el) return;
  el.replaceChildren(...[
    ...state.teams.map((t) => {
      const admin = t.role === "admin";
      return h("div", { class: "team" },
        h("div", { class: "row wrap" },
          h("strong", {}, t.name), h("span", { class: "pill " + (admin ? "accent" : "") }, t.role),
          t.problem ? chip(false, t.problem) : t.fingerprint && h("span", { class: "muted", title: "The team's key: compare it with another member's to be sure" }, "🔑 ", h("code", { class: "team-fp" }, t.fingerprint)),
          t.needsRotation && h("span", { class: "pill warn", title: "Someone left: an admin's vault makes a new key when it's unlocked" }, "new key due"),
          h("span", { class: "push" }),
          admin && iconButton("userplus", `Add someone to “${t.name}”`, { class: "add-member", onclick: (e) => guard(e.currentTarget, () => addMember(t)) }),
          admin ? iconButton("trash", `Delete team “${t.name}” and its items`, { class: "danger", onclick: (e) => guard(e.currentTarget, () => deleteTeam(t)) })
            : iconButton("signout", `Leave “${t.name}”`, { onclick: (e) => guard(e.currentTarget, () => leaveTeam(t)) })),
        h("ul", { class: "list" }, ...t.members.map((m) => item(m.role === "admin" ? "ok" : "", `${m.name}${m.id === state.me.id ? " (you)" : ""}`,
          `${m.role} · added ${ago(m.addedAt)}`,
          admin && m.id !== state.me.id && h("button", { class: "small ghost", onclick: (e) => guard(e.target, async () => {
            await send("PATCH", `/api/teams/${t.id}/members/${m.id}`, { role: m.role === "admin" ? "member" : "admin" });
            await loadTeams(); renderTeams();
          }) }, m.role === "admin" ? "Make member" : "Make admin"),
          admin && m.id !== state.me.id && iconButton("x", `Remove ${m.name} from “${t.name}”`, { class: "del danger", onclick: (e) => guard(e.currentTarget, () => removeMember(t, m)) })))));
    }),
    !state.teams.length && h("p", { class: "muted" }, "No teams yet. A team vault's items are sealed to a key every member holds."),
  ].filter(Boolean)); // replaceChildren would print a literal "false"
}

/** Each team's items, in the vault card. */
async function renderTeamVaults() {
  const el = $("#team-vaults");
  if (!el) return;
  const sections = [];
  for (const team of state.teams) {
    const blobs = ((await get(`/api/teams/${team.id}/blobs`)) || []).map((b) => ({ ...b, team }));
    for (const b of blobs) state.items.set(b.id, b);
    const files = h("input", { type: "file", multiple: true, hidden: true, onchange: (e) => guard(null, () => upload([...e.target.files].map((file) => ({ kind: "file", file })), team)) });
    const folder = h("input", { type: "file", webkitdirectory: true, hidden: true, onchange: (e) => guard(null, () => upload(itemsFromFolderInput(e.target.files), team)) });
    const canAdd = !!state.priv && !team.problem;
    // The same dashed drop zone as your own vault, sealing to the team's key.
    const zone = canAdd && h("div", { class: "dropzone" },
      h("span", { class: "drop-text" }, "Drop files or folders here to seal them to the team's key, or choose ", h("label", {}, "files", files), " or ", h("label", {}, "a folder", folder), "."));
    const section = h("section", { class: "team-vault", "data-team": team.id },
      h("div", { class: "team-vault-head" },
        h("h3", {}, `${team.name}`, h("span", { class: "muted" }, `team vault, ${team.members.length} member${team.members.length === 1 ? "" : "s"}`)),
        canAdd && h("div", { class: "toolbar push" },
          h("button", { class: "small", onclick: (e) => guard(e.target, () => newCredential(team)) }, "+ Credential"),
          h("button", { class: "small", onclick: (e) => guard(e.target, () => newCredentialSet(team)) }, "+ Credential set"),
          h("button", { class: "small", onclick: (e) => guard(e.target, () => newDatabase(team)) }, "+ Database"))),
      zone,
      h("ul", { class: "list" }, ...(await Promise.all(blobs.map(vaultRow))),
        !blobs.length && h("li", { class: "empty" }, canAdd ? "Nothing here yet." : "Nothing here yet. Unlock to add to it.")));
    if (canAdd) { // dropping anywhere on the team's space seals to the team; the zone lights up
      section.addEventListener("dragover", (e) => { e.preventDefault(); e.stopPropagation(); zone.classList.add("over"); });
      section.addEventListener("dragleave", (e) => { if (!section.contains(e.relatedTarget)) zone.classList.remove("over"); });
      section.addEventListener("drop", (e) => {
        e.preventDefault(); e.stopPropagation(); zone.classList.remove("over");
        const dt = e.dataTransfer;
        guard(null, async () => upload(await itemsFromDrop(dt), team));
      });
    }
    sections.push(section);
  }
  el.replaceChildren(...sections);
}

// ---- shared items ----

/** Items other accounts shared with this one, each opened with the secrets in its envelope. */
async function renderShared() {
  const el = $("#shared");
  if (!el) return;
  const rows = (await get("/api/shares")) || [];
  const items = [];
  for (const r of rows) {
    let secrets = null;
    if (state.ring) {
      if (!shareCache.has(r.sealed)) {
        shareCache.set(r.sealed, await C.openEnvelope(state.ring, b64u.decode(r.sealed), C.SHARE).then((e) => {
          if (e.blob !== r.id || e.owner !== r.owner) throw new Error("envelope is for another item");
          return { item: b64u.decode(e.item.secret), label: e.label ? b64u.decode(e.label.secret) : null };
        }).catch((e) => { trace(`A share from ${r.owner} (#${r.id}) didn't open: ${e.message}`, "bad"); return null; }));
      }
      secrets = shareCache.get(r.sealed);
    }
    // Stale: the item changed after this envelope was sealed, so its secrets open nothing.
    const b = { ...r, share: r.stale || !secrets ? { item: null, label: null } : secrets };
    state.items.set(b.id, b);
    items.push(b);
  }
  el.hidden = !items.length;
  el.replaceChildren(h("h3", {}, "Shared with you", h("span", { class: "muted" }, " · read only")),
    h("ul", { class: "list" }, ...(await Promise.all(items.map(vaultRow)))));
}

/** The secrets that open an item of yours and its label (boxSecret: one box each). */
async function itemSecrets(b) {
  const r = await fetch(`/api/blobs/${b.id}`);
  if (!r.ok) throw new Error(`#${b.id} is gone`);
  const box = new Uint8Array(await r.arrayBuffer());
  const { key } = await C.openAny(state.ring, box);
  const item = await C.boxSecret(key.priv, key.pub, box);
  let label = null;
  if (b.label) {
    const lb = b64u.decode(b.label);
    const l = await C.openAny(state.ring, lb);
    label = await C.boxSecret(l.key.priv, l.key.pub, lb);
  }
  return { item, label };
}

/** Seal b's current secrets to one account (u: { id, name, suite, publicKey }). False if its key wasn't confirmed. */
async function sealShare(b, u, opts) {
  const pub = await pinnedKey(u.name, u.publicKey, opts);
  if (!pub) return false;
  const { item, label } = await itemSecrets(b);
  try {
    const env = await C.sealEnvelope(pub, u.suite, C.SHARE, C.shareBody(b.id, state.me.user, item, label));
    await send("PUT", `/api/blobs/${b.id}/shares/${u.userId ?? u.id}`, { sealed: b64u.encode(env) });
  } finally { C.wipe(item.secret, label?.secret); }
  return true;
}

async function shareDialog(b, title) {
  const rows = await get(`/api/blobs/${b.id}/shares`);
  const name = nameInput();
  const who = await modal({
    title: `Share “${title}”`,
    body: [
      h("p", { class: "muted" }, "They can open this item, and only this one: you give them the secret that opens its box, sealed to their account key. Nothing is re-encrypted. They can't change it or share it on."),
      rows.length > 0 && h("ul", { class: "list" }, ...rows.map((r) => item(r.stale ? "warn" : "ok", r.name,
        `${r.stale ? "changed since: updating" : "can open it"} · since ${ago(r.createdAt)}`,
        iconButton("x", `Stop sharing with ${r.name} (click twice)`, { class: "del danger", onclick: (e) => confirmThen(e.currentTarget, async () => {
          await send("DELETE", `/api/blobs/${b.id}/shares/${r.userId}`);
          e.target.closest("li").remove();
          trace(`Stopped sharing #${b.id} with ${r.name}: the server no longer gives it to them (a copy they made stays theirs)`);
        }) })))),
      h("label", { class: "field" }, h("span", {}, "Share with"), name),
      linkedPicker(name, rows.map((r) => r.name)),
    ],
    actions: [{ label: "Done", value: null }, { label: "Share", kind: "", run: async () => name.value.trim() || null }],
    onOpen: () => name.focus(),
    cancel: null,
  });
  if (who) {
    const u = await get(`/api/users/${encodeURIComponent(who)}`);
    if (u.id === state.me.id) throw new Error("That's you");
    if (!(await sealShare(b, u))) return;
    trace(`Shared #${b.id} (${title}) with ${u.name}: sealed its box secret to their key. It opens that item and nothing else`, "key");
    toast(`Shared with ${u.name}`);
  }
  await renderVault();
}

/**
 * Items you changed since sharing them: seal fresh secrets to everyone whose
 * key is pinned. An item that changes again while this runs gets another pass.
 */
const resharing = new Map(); // item id -> changed again meanwhile
async function reshareStale(blobs) {
  if (!state.priv || !state.settings) return;
  for (const b of blobs.filter((x) => x.staleShares)) {
    if (resharing.has(b.id)) { resharing.set(b.id, true); continue; }
    resharing.set(b.id, false);
    try {
      let n = 0;
      for (const r of (await get(`/api/blobs/${b.id}/shares`)).filter((x) => x.stale)) {
        if (await sealShare(b, r, { quiet: true })) n++;
        else trace(`#${b.id} changed, but ${r.name}'s key isn't the one you pinned: open Share to check it`, "bad");
      }
      if (n) trace(`#${b.id} changed: re-sealed its new secret for ${n} account${n === 1 ? "" : "s"} it's shared with`, "key");
    } catch (e) { trace(`Updating shares of #${b.id}: ${e.message}`, "bad"); }
    finally {
      const again = resharing.get(b.id);
      resharing.delete(b.id);
      if (again) renderVault().catch(() => {});
    }
  }
}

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
    // Flag the tab while it waits for you: a CLI or agent may have opened this dialog in a background tab.
    const tabTitle = document.title.replace(/^● /, "");
    document.title = "● " + tabTitle;
    const note = notifyDialog(typeof title === "string" ? title : "A request is waiting in this tab");
    // Unflag here, not on the dialog's "close" event: that event comes a task
    // later, after the next queued modal has opened and listened for it too.
    const done = (v) => { document.title = tabTitle; note?.close(); dlg.close(); resolve(v); };
    dlg.replaceChildren(
      h("h2", { class: "m-title" }, title),
      h("div", { class: "m-body" }, body),
      h("div", { class: "m-actions" }, ...actions.filter(Boolean).map((a) => h("button", {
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
// A remote key (remotekey.go) is a Mac's second Secure Enclave key: it
// signs while the screen is locked, and prfect uses it only while another
// Mac's Touch ID is forwarded there and in control.
const REMOTE_KEY = "secure-enclave-remote";
const storageChip = (st) => st === "secure-enclave"
  ? chip(true, "Secure Enclave · can't be copied off the device")
  : st === REMOTE_KEY
    ? chip(true, "Secure Enclave remote key · can't be copied off the device; signs while its screen is locked, only while another Mac's Touch ID is in control")
    : chip(false, "software key file · anyone who copies it can act as this device");
const storageShort = (st) => st === "secure-enclave" ? "Secure Enclave" : st === REMOTE_KEY ? "Secure Enclave · remote key" : "software key ⚠";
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
  // The terminal's link names a remote key's storage. Without this check a
  // server could report a remote key as "secure-enclave", and the record
  // MAC'd below would then let it auto-approve.
  if ((link.storage === REMOTE_KEY) !== (r.storage === REMOTE_KEY)) {
    trace("Enrollment REFUSED: the server reported a different key storage than the terminal created", "bad");
    await send("POST", `/api/enroll/${link.id}/deny`);
    return modal({ tone: "danger", title: "Don't trust this request",
      body: h("p", {}, link.storage
        ? `Your terminal made a remote key, but the server says this one is "${storageShort(r.storage)}". Someone may be trying to get it auto-approved. It has been denied.`
        : "The server says this is a remote key, but your terminal didn't make one. It has been denied."),
      actions: [{ label: "Close", value: false, kind: "" }] });
  }
  const host = r.info.host?.replace(/\.local$/, "") || "my device";
  const name = h("input", { value: r.storage === REMOTE_KEY ? `${host} (remote key)` : host, maxlength: 60 });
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
// A device whose Rex brokers get the credential list (names and hosts, no
// secrets) without a dialog: you ticked "don't ask again" for it.
const catalogKey = (id) => `prfect.catalog.${state.me?.user}.${id}`;
const sharesList = (id) => localStorage.getItem(catalogKey(id)) === "1";

function renderDevices() {
  const devs = state.me?.devices || [];
  $("#devices").replaceChildren(...devs.flatMap((d) => [deviceRow(d), ...state.runs.filter((r) => r.device === d.id).map(runRow)]));
  if (!devs.length) $("#devices").append(h("li", { class: "muted" }, "No trusted devices yet."));
  // The how-to is for the first device; after that it folds away (still one click to open).
  if ((renderDevices.had ?? null) !== !!devs.length) $("#add-device").open = !devs.length;
  renderDevices.had = !!devs.length;
  $("#install-cmd").textContent = `curl -fsSL ${location.origin}/install | sh`;
  $("#login-cmd").textContent = `prfect login${serverFlag()}`;
  renderConnections();
}

function deviceRow(d) {
  const until = trustedUntil(d.id);
  const live = [...state.pairs.values()].some((p) => p.device.id === d.id);
  return item(live ? "ok" : "", d.label,
    `${storageShort(d.storage)} · ${d.info.os || "?"} · ${live ? "connected" : `seen ${d.lastSeen ? ago(d.lastSeen) : "never"}`} · added ${ago(d.createdAt)}`,
    until > Date.now() && h("button", { class: "small ghost", title: "Stop auto-approving", onclick: () => { localStorage.removeItem(trustKey(d.id)); renderDevices(); } },
      `auto-approving until ${new Date(until).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })} ✕`),
    sharesList(d.id) && h("button", { class: "small ghost", title: "Ask before sharing the credential list with its Rex sessions again", onclick: () => {
      localStorage.removeItem(catalogKey(d.id));
      trace(`Will ask again before sharing the credential list with “${d.label}”`);
      renderDevices();
    } }, "shares credential list ✕"),
    iconButton("trash", "Remove device (click twice)", { class: "del danger", onclick: (e) => confirmThen(e.currentTarget, async () => {
      await send("DELETE", `/api/devices/${d.id}`);
      localStorage.removeItem(trustKey(d.id));
      localStorage.removeItem(catalogKey(d.id));
      trace(`Removed trusted device “${d.label}”: its key no longer signs in`);
      refresh();
    }) }));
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

// ---- which tab answers: the one you used last (relay.go) ----
// Each tab reports when it last had focus; the server lets that tab claim a
// new pairing first, across browsers. A random id per page load names it.
const TAB_ID = b64u.encode(crypto.getRandomValues(new Uint8Array(9)));
let lastFocus = document.hasFocus() ? Date.now() : 0;
let presenceSent = 0;
function focused() {
  lastFocus = Date.now();
  if (!state.priv || lastFocus - presenceSent < 2000) return;
  presenceSent = lastFocus;
  fetch("/api/pair/presence", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ tab: TAB_ID, focus: lastFocus }) }).catch(() => {});
}
window.addEventListener("focus", focused);
document.addEventListener("visibilitychange", () => { if (document.visibilityState === "visible") focused(); });
document.addEventListener("pointerdown", focused, { passive: true });

/** A system notification that brings you to this tab, for a dialog opened while you were elsewhere. */
function notifyDialog(title) {
  if (document.hasFocus() || !("Notification" in window) || Notification.permission !== "granted") return null;
  try {
    const n = new Notification("prfect needs you", { body: title, tag: "prfect-dialog", requireInteraction: true });
    n.onclick = () => { window.focus(); n.close(); };
    return n;
  } catch { return null; }
}
/** Ask once, from a click, so later dialogs can reach you in whichever browser has them. */
function offerNotifications() {
  if ("Notification" in window && Notification.permission === "default") Notification.requestPermission().catch(() => {});
}

// The web build this page runs: what the server said when it first listened.
// After a deploy the server names a new one, and this page steps aside: its
// code may not know what a newer CLI asks (relay.go, tabPresence.current).
let webBuild = "";
function outdated() {
  if (state.outdated) return;
  state.outdated = true;
  document.title = "↻ " + document.title.replace(/^[●↻] /, "");
  toast("prfect was updated: reload this tab to answer your devices (you'll unlock again)", true);
  renderConnections();
}

/** While unlocked, listen for CLIs; trusted ones connect without a click. */
async function listen() {
  if (state.listening) return;
  state.listening = true;
  const seen = new Set();
  try {
    while (state.priv && state.me && !state.outdated) {
      const r = await fetch(`/api/pair/incoming?tab=${TAB_ID}&focus=${lastFocus}&build=${webBuild}`).catch(() => null);
      if (!r?.ok) { await sleep(3000); continue; }
      const b = r.headers.get("X-Prfect-Build") || "";
      if (!webBuild && b) { webBuild = b; continue; } // the first answer only names the build: ask again with it
      if (b && b !== webBuild) { outdated(); break; }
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
  // Answer with the keys the device pinned: retired ones if it hasn't followed a rotation yet.
  const pinned = x.pinned && C.ringKey(state.ring, x.pinned);
  const pq = x.pinnedPQ && C.ringKey(state.ring, x.pinnedPQ);
  const account = pinned ? { priv: pinned.priv, pub: pinned.pub } : { priv: state.priv, pub: state.pub };
  if (pq?.suite !== PQ) {
    // The handshake needs the post-quantum key the device pinned at enrollment (pair.go).
    const reason = "this vault doesn't hold the post-quantum key that device pinned: unlock with your passkey, or run prfect login --force there";
    trace(`“${x.device.label}” tried to connect: ${reason}`, "bad");
    await new P.Pairing(x, account).decline(reason, TAB_ID).catch(() => {});
    return;
  }
  const pair = new P.Pairing(x, { ...account, pqPriv: pq.priv, pqPub: pq.pub });
  pair.reqs = [];
  try { await pair.connect(TAB_ID); }
  catch (e) { if (e.status === 409) return; throw e; } // another tab got it: the one you used last, most likely
  state.pairs.set(pair.id, pair);
  trace(`“${x.device.label}” connected: its signature checked out, and only your account keys (P-256 and post-quantum) could answer it`, "key");
  renderDevices();
  // Requests run one at a time, in order; reading goes on meanwhile, so the
  // prfect pane's answer ("decide") can reach a dialog that's still open.
  let busy = Promise.resolve();
  const run = (f) => { busy = busy.then(f).catch((e) => trace(`“${pair.device.label}”: ${e.message}`, "bad")); };
  try {
    for await (const m of pair.messages()) {
      if (m.type === "decide") pair.onDecide?.(m);
      else if (m.type === "bye") break;
      else if (m.type === "info") run(() => { pair.info = m; renderConnections(); });
      else if (m.type === "open") run(() => pairOpen(pair, m.id, m.ttl, m.nonce, m.repos, m));
      else if (m.type === "pqkey") run(() => pairPQKey(pair));
      else if (m.type === "pin") run(() => pairPin(pair));
      else if (m.type === "catalog") run(() => pairCatalog(pair));
      else if (m.type === "sign") run(() => pairSign(pair, m));
      else if (m.type === "approver") run(() => pairApprover(pair));
      else if (m.type === "vault") run(() => pairVault(pair, m));
    }
    await busy;
  } finally { await endPairing(pair); }
}

/** Opens a box for the approval dialog, or says why it can't. */
async function openForRequest(id) {
  const r = await fetch(`/api/blobs/${id}`);
  if (!r.ok) return { error: "no such item" };
  const box = new Uint8Array(await r.arrayBuffer());
  const b = state.items.get(id); // a team or shared item, as last listed
  try {
    if (b?.share) {
      if (!b.share.item) return { error: `${b.owner} changed it since sharing it: it opens once their vault re-shares it` };
      return { box, ...(await C.openWithSecret(b.share.item, box)), secret: b.share.item, from: `shared by ${b.owner}`, vault: `share:${id}` };
    }
    // key: the ring entry that opened it: the account's, or a team's.
    // vault: which vault it's in, so a set can't reach outside its own.
    const teams = b?.team ? [b.team] : [null, ...state.teams.filter((t) => t.ring)];
    let err;
    for (const t of teams) {
      try { return { box, ...(await C.openAny(t ? t.ring : state.ring, box)), from: t ? `team “${t.name}”` : "", vault: t ? `team:${t.id}` : "personal" }; } catch (e) { err = e; }
    }
    throw err;
  } catch (e) { return { error: e.message }; }
}

async function pairOpen(pair, id, ttl, nonce, repos, m = {}) {
  const deny = (reason) => { trace(`Denied #${id} to “${pair.device.label}”: ${reason}`, "bad"); return pair.send({ type: "deny", id, reason }); };
  if (!state.priv) return deny("the tab is locked");
  const { box, meta, content, key, secret: shared, from, vault, error } = await openForRequest(id);
  if (error) return deny(error);
  if (box[0] === 1) return deny("it's a legacy v1 item: open it in the browser and upload it again");
  const req = { id, name: meta.kind === "folder" ? `📁 ${meta.name} (folder, ${meta.files} files)` : meta.kind === "credential" ? `🔑 ${meta.name}` : meta.kind === CRED_SET_KIND ? `🗝️ ${meta.name}` : meta.name, size: meta.size, status: "asking", secret: shared, from };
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
      // Anyone who can seal to a team's key can write a team set, so a team
      // set only reaches its own team's credentials, never your personal
      // ones. Your own set may also use your teams' credentials.
      if (o.vault !== vault && !(vault === "personal" && o.vault.startsWith("team:"))) return deny(`#${m} isn't in the same vault as the set`);
      req.creds.push({ id: m, name: o.meta.name, ...JSON.parse(dec.decode(o.content)) });
    }
  }
  pair.reqs.push(req);
  renderConnections();
  let ok;
  // A Rex session's broker (broker.go) asks per credential. One that
  // requires approval asks you, and you pick how long: 15 minutes, an hour,
  // or the session. The rest are lent for the session while this tab is
  // unlocked, without a dialog, unless the device answers with its remote
  // key (its Mac is locked: that still asks). Trusted-device auto-approve
  // doesn't apply.
  const rex = !!pair.info?.rex && meta.kind === "credential";
  // A GitHub token is lent for one repository: the broker holds REST and
  // git requests to it (broker.go perRepo).
  const repo = repos?.[0] || "";
  if (repo && (repos.length !== 1 || !/^[a-z0-9-]{1,39}\/[a-z0-9._-]{1,100}$/.test(repo))) return deny("a GitHub token is lent for exactly one repository");
  // prfect's classifier (classify.go) looked at the program asking: m.ask
  // says something about it is off, so you're asked even for a credential
  // that doesn't require approval; m.who and m.reasons say what it saw.
  req.who = m.who || "";
  req.reasons = Array.isArray(m.reasons) ? m.reasons.slice(0, 12) : [];
  if (rex && !req.creds[0].require_approval && !m.ask && pair.device.storage !== REMOTE_KEY) {
    ok = -1;
    trace(`Lent #${id} (${meta.name}${repo ? ` for ${repo}` : ""}) to ${req.who || rexWho(pair.info.rex) || pair.device.label} without asking: ${m.who ? "nothing about who asked looked off" : "it doesn't require approval"} (open it to change that)`, "key");
  } else if (rex) {
    if (m.ask && !req.creds[0].require_approval) trace(`Asking about #${id} (${meta.name}): ${req.reasons.filter((r) => /^[AC]:/.test(r)).map((r) => r.slice(2)).join("; ")}`, "bad");
    ok = await askForRex(pair, req, ttl, nonce, repo);
  } else if (pair.approvedViaSet?.has(id) && meta.kind === "credential") {
    ok = true;
    trace(`Gave #${id} to “${pair.device.label}” as part of a set you approved`);
  } else if (trustedUntil(pair.device.id) > Date.now() && pair.device.storage !== REMOTE_KEY) {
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
  // A shared item came with its secret already.
  const { suite, secret } = req.secret ? { suite: box[0], secret: req.secret } : await C.boxSecret(key.priv, key.pub, box);
  await pair.grant(id);
  // from: where it lives. prfect run lets your own credentials replace a team's.
  // For a Rex session, ttl is the lease you picked: seconds, or -1 for the session.
  await pair.send({ type: "key", id, suite, secret: b64u.encode(secret), from: from || "", ...(rex && { ttl: ok }) });
  trace(`Gave “${pair.device.label}” the secret for #${id} (${meta.name}) only${rex ? `, ${ok > 0 ? usableFor(ok) : "for the Rex session"}, for ${rexWho(pair.info.rex)}` : isCred ? `, ${usableFor(ttl)}` : "; it downloads and decrypts the box itself"}`, "key");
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
      h("div", { class: "req" }, h("strong", {}, `#${req.id}`), ` ${req.name} `, h("span", { class: "muted" }, req.set ? "credential set" : creds ? "credential" : fmtBytes(req.size)), req.from && h("span", { class: "muted" }, ` · ${req.from}`)),
      facts([
        ["Command", h("code", {}, pair.info?.cmd || "prfect download")],
        creds && !req.set && ["Sent only to", h("strong", {}, creds[0].hosts.join(", "))],
        creds && !req.set && creds[0].allow && ["Limited to", limitsNode(creds[0])],
        req.set && ["Credentials", h("ul", { class: "credlist" }, ...creds.map((c) => h("li", {}, h("strong", {}, `🔑 ${c.name}`), h("span", { class: "muted" }, ` #${c.id} → `), c.hosts.join(", "), c.allow && [" · only ", limitsNode(c)])))],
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
      // A remote key signs while its Mac is locked: each request gets your OK.
      d.storage !== REMOTE_KEY && { label: "Allow & auto-approve for 15 min", value: "trust",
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

// ---- Rex sessions: a broker lends credentials to a session's panes (broker.go, docs/REX.md) ----

// Prefixes a placeholder may keep (run.go: keyPrefixes), so tools that check them are happy.
const KEY_PREFIXES = ["sk-ant-", "sk-proj-", "sk-", "github_pat_", "ghp_", "gho_", "ghu_", "ghs_", "glpat-", "xoxb-", "xoxp-", "npm_", "pypi-"];

/** Who in Rex is asking, in a line: claude-code in “shell” · session “api-work” · on home-lab-m6. */
function rexWho(rex) {
  return [rex.app && `${rex.app}${rex.pane ? ` in “${rex.pane}”` : ""}`, rex.session && `session “${rex.session}”`, rex.host && `on ${rex.host.split(".")[0]}`].filter(Boolean).join(" · ");
}

// Older brokers could keep pointing at the original item after the tab
// started lending its replacement. Follow both branches to their common
// predecessor. Never group by login metadata alone, or delete vault items.
function replacedCredentialIDs(list) {
  const byID = new Map(list.map(c => [c.id, c]));
  const replaced = new Set(), roots = new Map(), newest = new Map();
  const scope = c => JSON.stringify([c.name, c.oauth?.issuer, c.oauth?.client_id, c.oauth?.resource]);
  for (const c of [...list].sort((a, b) => a.id - b.id)) {
    if (c.from || !Number.isInteger(c.replaces) || c.replaces <= 0 || c.replaces >= c.id) continue;
    const parent = byID.get(c.replaces);
    if (parent && (parent.from || parent.name !== c.name)) continue;
    if (!c.rotated || !c.oauth) {
      if (parent) replaced.add(parent.id); // explicit relogin starts a fresh chain
      continue;
    }
    if (parent && scope(parent) !== scope(c)) continue;
    if (parent) replaced.add(parent.id);
    // A deleted parent still connects its children within the same scope.
    const root = roots.get(c.replaces) ?? JSON.stringify([c.replaces, scope(c)]);
    roots.set(c.id, root);
    if (newest.has(root)) replaced.add(newest.get(root));
    newest.set(root, c.id);
  }
  return replaced;
}

/**
 * A broker starting in a Rex session asks for the catalog: each credential's
 * name, hosts, env variable and header template, never its secret. Its panes
 * get placeholders for them, and ask for a secret when they first need it.
 */
async function pairCatalog(pair) {
  const deny = (reason) => { trace(`Didn't share the credential list with “${pair.device.label}”: ${reason}`, "bad"); return pair.send({ type: "deny", reason }); };
  if (!state.priv) return deny("the tab is locked");
  const list = [];
  for (const c of await vaultCredentials(null, ["credential", GH_APP_KIND])) {
    const o = await openForRequest(c.id);
    if (!o.error && o.meta.kind === GH_APP_KIND) {
      // An App: the broker mints a token per repository (pairSign); it learns only the App's name.
      let app;
      try { app = JSON.parse(dec.decode(o.content)); } catch { continue; }
      list.push({ id: c.id, name: c.title.replace(/^GitHub App · /, "GitHub App "), kind: GH_APP_KIND, app_id: app.app_id, hosts: ["api.github.com", "github.com", "uploads.github.com"], env: "GH_TOKEN", prefix: "ghs_", from: c.from ? `team “${c.from}”` : "" });
      continue;
    }
    let cred;
    try { cred = !o.error && o.meta.kind === "credential" && JSON.parse(dec.decode(o.content)); } catch {}
    if (!cred) continue;
    list.push({ id: c.id, name: c.title, hosts: cred.hosts, env: cred.env || "", header: cred.header || "",
      base_url: cred.base_url || "", base_url_env: cred.base_url_env || "",
      ...(typeof cred.intercept === "boolean" && { intercept: cred.intercept }),
      ...(cred.sign && { sign: cred.sign }),
      ...(cred.jwt && { jwt: cred.jwt }),
      // OAuth: where it signs in, never its tokens or a client secret.
      ...(cred.sign === "oauth" && cred.oauth && { oauth: { issuer: cred.oauth.issuer, token_endpoint: cred.oauth.token_endpoint, client_id: cred.oauth.client_id, resource: cred.oauth.resource || "", scope: cred.oauth.scope || "", registration: cred.oauth.registration || "", auth_method: cred.oauth.auth_method || "none" } }),
      ...(cred.rotated && { rotated: true }),
      // A Google credential's default project (not secret): the session's panes get it before any token.
      ...(cred.sign === "google" && { project: cred.google_project || (() => { try { const k = JSON.parse(cred.secret); return k.project_id || k.quota_project_id || ""; } catch { return ""; } })() }),
      ...(cred.require_approval && { require_approval: true }),
      ...(cred.allow && { allow: cred.allow }),
      ...(Number.isInteger(cred.replaces) && !c.from && { replaces: cred.replaces }),
      prefix: KEY_PREFIXES.find((p) => cred.secret?.startsWith(p)) || "", from: c.from ? `team “${c.from}”` : "" });
  }
  const replaced = replacedCredentialIDs(list);
  for (let i = list.length - 1; i >= 0; i--) {
    if (replaced.has(list[i].id)) list.splice(i, 1);
  }
  for (const c of list) { delete c.replaces; delete c.rotated; }
  if (!list.length) return deny("there are no credentials in the vault yet");
  const rex = pair.info?.rex || {};
  // The pane can approve with Touch ID if you allow its key (approve.go): on by default the first time, then as you left it.
  // known: the approver key you allowed for this machine, or "-" + one you
  // said no to.
  const known = approvers()[approverSlot(pair)];
  const vouched = await approverVouched(pair);
  // Don't ask again: share without a dialog, unless there's a Touch ID key
  // you haven't decided about (that's a trust decision, not a list).
  const decided = !vouched || known === rex.approver || known === "-" + rex.approver;
  if (sharesList(pair.device.id) && decided) {
    const paneOK = !!vouched && known === rex.approver;
    await pair.send({ type: "catalog", catalog: list, ...(paneOK ? { rex: { approver: rex.approver } } : {}) });
    trace(`Shared the names and hosts of ${list.length} credential${list.length === 1 ? "" : "s"} with Rex session “${rex.session}” on “${pair.device.label}” without asking: you said not to ask for this device (Trusted devices undoes it)`, "key");
    return;
  }
  const touch = vouched && h("input", { type: "checkbox", checked: known ? known === rex.approver : true });
  const again = h("input", { type: "checkbox", checked: true });
  const ok = await modal({
    title: `Lend credentials to Rex session “${rex.session || "?"}”?`,
    body: [
      h("p", {}, `${pair.device.label} started prfect in a Rex session. It wants the list of your credentials, so agents in the session can ask for one when they need it.`),
      h("ul", { class: "credlist" }, ...list.map((c) => h("li", {}, h("strong", {}, `${c.kind === GH_APP_KIND ? "🐙" : "🔑"} ${c.name}`), h("span", { class: "muted" }, c.kind === GH_APP_KIND ? " → a token per repository, minted when asked" : ` → ${c.hosts.join(", ")}${c.env ? ` · $${c.env}` : ""}`, c.from ? ` · ${c.from}` : "")))),
      facts([
        ["Session", h("strong", {}, rex.session || "?"), rex.host || ""],
        ["Device", [pair.device.info.host, pair.device.info.os].filter(Boolean).join(" · ")],
        ["Network", h("span", {}, h("code", {}, pair.ip), " ", netChip(pair.sameIP))],
      ]),
      touch && h("label", { class: "optin" }, touch, h("span", {}, "Let me approve from the session's prfect pane with ", h("strong", {}, `Touch ID on ${approverName(pair, vouched)}`),
        h("span", { class: "muted" }, ` (a Secure Enclave key, ${rex.approver.slice(0, 8)}…, vouched for by that device; a keypress alone never approves, so agents can't)`))),
      h("p", { class: "muted" }, "Only names, hosts and variable names. A secret is lent only when an agent asks for it: one marked Require approval asks you each time, for as long as you choose; the rest are lent for the session while this tab is unlocked. Closing the session's prfect pane ends them all."),
      h("label", { class: "optin" }, again, h("span", {}, `Share the list with ${pair.device.label}'s Rex sessions from now on without asking`,
        h("span", { class: "muted" }, " (this browser remembers; Trusted devices undoes it)"))),
    ],
    actions: [{ label: "Don't share", value: false }, { label: "Share the list", value: true, kind: "", focus: true }],
    skip: () => pair.closed,
  });
  if (!ok) return deny("you said no");
  offerNotifications(); // agents will ask later, likely while you're in the terminal
  if (touch) trustApprover(pair, touch.checked ? rex.approver : "-" + rex.approver);
  if (again.checked) { localStorage.setItem(catalogKey(pair.device.id), "1"); renderDevices(); }
  const paneOK = !!touch?.checked;
  await pair.send({ type: "catalog", catalog: list, ...(paneOK ? { rex: { approver: rex.approver } } : {}) });
  if (paneOK) trace(`Let Touch ID on ${approverName(pair, vouched)} approve this session's requests (key ${rex.approver.slice(0, 8)}…)`, "key");
  trace(`Shared the names and hosts of ${list.length} credential${list.length === 1 ? "" : "s"} (no secrets) with Rex session “${rex.session}” on “${pair.device.label}”`, "key");
}

/** The dialog for a Rex pane that needs a credential. Resolves to a lease in seconds (-1: the session), or false. */
function askForRex(pair, req, ttl, nonce, repo = "") {
  const rex = pair.info.rex, c = req.creds[0];
  return withPane(pair, req, req.id, repo, nonce, (paneRow) => modal({
    tone: "warn",
    title: repo ? `${rex.app || "A program"} wants ${c.name} for ${repo}` : `${rex.app || "A program"} wants ${c.name}`,
    body: [
      pair.info.purpose && h("blockquote", { class: "why" }, pair.info.purpose),
      req.reasons?.some((r) => /^[AC]:/.test(r)) && h("div", { class: "classified" },
        h("strong", {}, "Why prfect asks"),
        h("ul", {}, ...req.reasons.filter((r) => /^[AC]:/.test(r)).map((r) => h("li", { class: r[0] === "A" ? "bad" : "warn" }, r.slice(2))))),
      facts([
        ["Asking", h("strong", {}, rexWho(rex) || pair.device.label)],
        req.who && ["Program", h("strong", {}, req.who), h("ul", { class: "clues" }, ...req.reasons.filter((r) => r.startsWith("I:")).map((r) => h("li", {}, r.slice(2))))],
        ["Request", h("code", {}, pair.info.cmd || "")],
        ["Sent only to", h("strong", {}, c.hosts.join(", "))],
        c.allow && ["Limited to", limitsNode(c)],
        repo && ["Repository", h("strong", {}, repo), "REST and git requests to other repositories ask again. GraphQL (which gh uses for PRs) and account-wide calls aren't pinned: they can reach anything your token can."],
        ttl > 0 && ["Asked for", usableFor(ttl)],
        ["Device", h("span", {}, [pair.device.info.host, pair.device.info.os].filter(Boolean).join(" · "), " ", storageChip(pair.device.storage))],
        paneRow,
      ]),
      h("p", { class: "muted" }, `The pane only has a placeholder. prfect on ${pair.device.label} adds the secret to HTTPS requests to these hosts until the time you pick, or until the session's prfect pane closes.`),
    ],
    actions: [
      { label: "Deny", value: false },
      { label: "15 min", value: 900 },
      { label: "1 hour", value: 3600 },
      { label: "This session", value: -1, kind: "", focus: true, title: "Until the Rex session, or its prfect pane, ends" },
    ],
    onOpen: (dlg) => { req.dismiss = dlg.dismiss; },
    skip: () => pair.closed || pair.decided,
  }));
}

// ---- GitHub Apps: a token per repository, signed for here (github.go, github.js) ----

const GH_APP_KIND = "github-app";
const ghKeys = new Map();   // item id → the App's key, imported non-extractable; gone on lock
const ghLeases = new Map(); // lease id → an approval a renewal may reuse: { id, repo, perms, device, until }

async function ghKey(id, app) {
  const k = `${id}:${app.app_id}`;
  if (!ghKeys.has(k)) ghKeys.set(k, await G.importAppKey(app.key));
  return ghKeys.get(k);
}

/**
 * A Rex broker asks for an App JWT for one repository and its permissions.
 * The first time, you approve it and pick how long; renewals within that
 * (every hour or so: GitHub's tokens last one) come back with the lease id
 * and are signed without asking, while this tab stays open.
 */
async function pairSign(pair, m) {
  const deny = (reason) => { trace(`Didn't sign for “${pair.device.label}”: ${reason}`, "bad"); return pair.send({ type: "deny", id: m.id, reason }); };
  if (!state.priv) return deny("the tab is locked");
  const repo = m.repos?.[0];
  if (!repo || m.repos.length !== 1 || !/^[a-z0-9-]{1,39}\/[a-z0-9._-]{1,100}$/.test(repo)) return deny("a token is for exactly one repository");
  const perms = m.perms || {};
  const o = await openForRequest(m.id);
  if (o.error) return deny(o.error);
  if (o.meta.kind !== GH_APP_KIND) return deny("it isn't a GitHub App");
  let app;
  try { app = JSON.parse(dec.decode(o.content)); } catch { return deny("not a valid GitHub App"); }
  const same = (l) => l && l.id === m.id && l.repo === repo && l.device === pair.device.id && JSON.stringify(l.perms) === JSON.stringify(perms) && l.until > Date.now();
  let lease = m.lease && ghLeases.get(m.lease), ttl;
  if (same(lease)) {
    ttl = lease.ttl;
    trace(`Renewed ${repo} for “${pair.device.label}” without asking: you approved it until ${new Date(lease.until).toLocaleTimeString()}`);
  } else {
    const req = { id: m.id, name: `🐙 ${o.meta.name}`, status: "asking" };
    pair.reqs.push(req);
    renderConnections();
    ttl = await askForApp(pair, req, app, repo, perms, m.ttl, m.nonce);
    req.status = ttl ? "allowed" : "denied";
    renderConnections();
    if (!ttl || !state.priv) return deny("denied in the browser");
    // "This session" (-1): renewals for up to a day, while this tab stays open.
    lease = { id: m.id, repo, perms, device: pair.device.id, ttl, until: Date.now() + (ttl > 0 ? ttl : 86400) * 1000 };
    m.lease = b64u.encode(crypto.getRandomValues(new Uint8Array(12)));
    ghLeases.set(m.lease, lease);
  }
  const jwt = await G.appJWT(await ghKey(m.id, app), app.client_id || app.app_id);
  await pair.send({ type: "jwt", id: m.id, jwt, ttl, lease: m.lease });
  trace(`Signed a 60-second request for a ${repo} token (${G.permsText(perms)}) for ${rexWho(pair.info?.rex || {}) || pair.device.label}; the App's key stays in this tab`, "key");
}

function askForApp(pair, req, app, repo, perms, ttl, nonce) {
  const rex = pair.info?.rex || {};
  return withPane(pair, req, req.id, repo, nonce, (paneRow) => modal({
    tone: "warn",
    title: `${rex.app || pair.device.label} wants GitHub for ${repo}`,
    body: [
      pair.info?.purpose && h("blockquote", { class: "why" }, pair.info.purpose),
      facts([
        ["Repository", h("strong", {}, repo), "only this one"],
        ["Can", h("span", {}, ...Object.entries(perms).filter(([k]) => k !== "metadata").sort().map(([k, v]) => h("span", { class: `pill ${v === "write" ? "warn" : "ok"}` }, `${k.replace(/_/g, " ")}: ${v}`)))],
        ["Asking", h("strong", {}, rexWho(rex) || pair.device.label)],
        ["Request", h("code", {}, pair.info?.cmd || "")],
        ttl > 0 && ["Asked for", usableFor(ttl)],
        ["App", `${app.name} · app ${app.app_id}`],
        paneRow,
      ]),
      h("p", { class: "muted" }, `This tab signs a one-minute request with the App's key, which never leaves it. prfect on ${pair.device.label} trades it for a token that GitHub limits to ${repo} and these permissions, renewed hourly until the time you pick.`),
    ],
    actions: [
      { label: "Deny", value: false },
      { label: "15 min", value: 900 },
      { label: "1 hour", value: 3600 },
      { label: "This session", value: -1, kind: "", focus: true, title: "Until the Rex session, or its prfect pane, ends (renewals stop if this tab closes)" },
    ],
    onOpen: (dlg) => { req.dismiss = dlg.dismiss; },
    skip: () => pair.closed || pair.decided,
  }));
}

// ---- approving from the prfect pane, with Touch ID (approve.go) ----
// An agent can type into the pane, so a keypress alone never approves: the
// pane's Secure Enclave key signs, with Touch ID, this request's one-time
// nonce, and this tab checks the signature against the key you allowed for
// that device when you shared the catalog. A deny needs no signature.

// Trust is per approver machine (approver.go): you allow "Touch ID on X"
// once, and it approves for any Rex session that X's approver is forwarded
// to, on this Mac or a Linux box. Its key is vouched for by X's enrolled
// device key, checked here against this vault's device records.
const APPROVERS = "prfect.approvers"; // {"user:approver's device id": approver key (base64url)}
const approverDevice = (pair) => pair.info?.rex?.approverDevice || pair.device.id;
const approverSlot = (pair) => `${state.me?.user}:${approverDevice(pair)}`;
function approvers() { try { return JSON.parse(localStorage.getItem(APPROVERS) || "{}"); } catch { return {}; } }
function trustApprover(pair, key) {
  const a = approvers();
  if (key) a[approverSlot(pair)] = key; else delete a[approverSlot(pair)];
  localStorage.setItem(APPROVERS, JSON.stringify(a));
}
/** The approver key, if you allowed it for its machine and the pairing names it. */
function trustedApprover(pair) {
  const key = pair.info?.rex?.approver;
  return key && approvers()[approverSlot(pair)] === key ? key : null;
}
/** Whether the pairing's approver key is vouched for by one of this vault's devices: that device's record, or null. */
async function approverVouched(pair) {
  const rex = pair.info?.rex;
  if (!rex?.approver || !rex.approverCert || !state.macKey) return null;
  const record = (state.me?.devices || []).find((d) => d.id === approverDevice(pair));
  if (!record) return null;
  return (await P.verifyApproverCert(state.macKey, record, b64u.decode(rex.approver), b64u.decode(rex.approverCert))) ? record : null;
}
const approverName = (pair, record) => pair.info?.rex?.approverLabel || record?.label || "that Mac";

/**
 * The prfect app on a Mac asks to keep your credentials (docs/VAULT-APP.md):
 * each one is sealed here, in this tab, to that Mac's Secure Enclave keys
 * (sealDeviceBox), so its secret leaves this tab only in a box that Mac's
 * enclave alone can open, after Touch ID there. Always asks: it's a copy of
 * every secret, kept on that Mac until it's refreshed or unused for 30 days.
 */
async function pairVault(pair, m) {
  const deny = (reason) => { trace(`Didn't seal credentials for the prfect app on “${pair.device.label}”: ${reason}`, "bad"); return pair.send({ type: "deny", reason }); };
  if (!state.priv) return deny("the tab is locked");
  let pub;
  try { pub = b64u.decode(m.pub || ""); } catch {}
  if (!pub || pub.length !== 1 + 65 + 1184 || pub[0] !== 1) return deny("that isn't a Mac vault's public keys");
  const items = [];
  for (const c of await vaultCredentials(null, ["credential"])) {
    const o = await openForRequest(c.id);
    if (o.error || o.meta.kind !== "credential") continue;
    let cred;
    try { cred = JSON.parse(dec.decode(o.content)); } catch { continue; }
    items.push({ c, o, cred });
  }
  if (!items.length) return deny("there are no credentials in the vault yet");
  const fp = [...new Uint8Array(await crypto.subtle.digest("SHA-256", pub)).slice(0, 6)].map((b) => b.toString(16).padStart(2, "0")).join(":");
  const ok = await modal({
    tone: "warn",
    title: `Keep your credentials in the prfect app on ${pair.device.label}?`,
    body: [
      h("p", {}, `The prfect app on ${pair.device.label} wants a copy of your credentials, sealed in this tab to its Secure Enclave. It can then lend them to agents with Touch ID on that Mac, without this tab open.`),
      h("ul", { class: "credlist" }, ...items.map(({ c, cred }) => h("li", {}, h("strong", {}, `🔑 ${c.title}`), h("span", { class: "muted" }, ` → ${(cred.hosts || []).join(", ")}${cred.env ? ` · $${cred.env}` : ""}`, c.from ? ` · team “${c.from}”` : "")))),
      facts([
        ["Mac", h("strong", {}, pair.device.label), [pair.device.info.host, pair.device.info.os].filter(Boolean).join(" · ")],
        ["Enclave keys", h("code", {}, fp), "P-256 + ML-KEM-768"],
        ["Kept", "until the next refresh, or 30 days unused; removing the Mac from Trusted devices makes them useless"],
      ]),
    ],
    actions: [{ label: "Don't allow", value: false }, { label: `Seal ${items.length} credential${items.length === 1 ? "" : "s"}`, value: true, kind: "", focus: true }],
  });
  if (!ok) return deny("you said no");
  const boxes = [];
  for (const { c, o, cred } of items) {
    const plain = new TextEncoder().encode(JSON.stringify({ name: o.meta.name || c.title, kind: o.meta.kind, content: b64u.encode(o.content) }));
    const box = await C.sealDeviceBox(pub, plain, C.deviceBoxAAD(c.id));
    plain.fill(0);
    boxes.push({ id: c.id, name: c.title, hosts: cred.hosts || [], env: cred.env || "", box: b64u.encode(box) });
  }
  await pair.send({ type: "vault", boxes });
  trace(`Sealed ${boxes.length} credential${boxes.length === 1 ? "" : "s"} to the prfect app's Secure Enclave keys on “${pair.device.label}” (${fp})`, "key");
}

/** A broker found a new approver (prfect rex approve on another Mac): may it approve? */
async function pairApprover(pair) {
  const rex = pair.info?.rex || {};
  const deny = (reason) => { trace(`Didn't let Touch ID approve for “${pair.device.label}”: ${reason}`, "bad"); return pair.send({ type: "deny", reason }); };
  const record = await approverVouched(pair);
  if (!record) return deny("its key isn't vouched for by one of your trusted devices (run prfect login on that Mac)");
  const name = approverName(pair, record);
  const ok = await modal({
    tone: "warn",
    title: `Let Touch ID on ${name} approve for Rex session “${rex.session || "?"}”?`,
    body: [
      h("p", {}, `prfect on ${pair.device.label} runs the session's broker. `, h("code", {}, "prfect rex approve"), ` on ${name} offers to approve its requests with Touch ID there, so you can answer from the session's prfect pane.`),
      facts([
        ["Touch ID on", h("strong", {}, name), `device ${record.id.slice(0, 8)}…, key ${rex.approver.slice(0, 8)}…`],
        ["Broker on", pair.device.label, [pair.device.info.host, pair.device.info.os].filter(Boolean).join(" · ")],
        ["Session", h("strong", {}, rex.session || "?")],
      ]),
      h("p", { class: "muted" }, `Each approval is signed by a Secure Enclave key on ${name} that needs your finger, over that one request. This tab checks it. A keypress alone never approves.`),
    ],
    actions: [{ label: "Not now", value: false }, { label: `Allow ${name}`, value: true, kind: "", focus: true }],
    skip: () => pair.closed,
  });
  if (!ok) return deny("you said no");
  trustApprover(pair, rex.approver);
  trace(`Let Touch ID on ${name} approve Rex requests (key ${rex.approver.slice(0, 8)}…, vouched for by its device key)`, "key");
  return pair.send({ type: "approver" });
}
const approvalMsg = (pairID, nonce, item, repo, ttl) => `prfect rex approval v1\npair ${pairID}\nnonce ${nonce}\nitem ${item}\nrepo ${repo}\nttl ${ttl}`;

async function approvalValid(key, msg, sig) {
  try {
    const pub = await crypto.subtle.importKey("raw", b64u.decode(key), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pub, b64u.decode(sig), new TextEncoder().encode(msg));
  } catch { return false; }
}

/**
 * Shows a request's dialog and, for a Rex pairing, also takes the answer from
 * the prfect pane: whichever comes first. dialog(row) makes the modal, with
 * row a fact line about the pane's keys (or nothing).
 */
function withPane(pair, req, item, repo, nonce, dialog) {
  if (!nonce) return dialog(null);
  const key = trustedApprover(pair);
  const row = key ? ["Or", h("span", {}, "press ", h("kbd", {}, "f"), " ", h("kbd", {}, "h"), " or ", h("kbd", {}, "s"), " in the session's prfect pane, then Touch ID")] : null;
  const fromPane = new Promise((resolve) => {
    pair.onDecide = async (d) => {
      if (d.nonce !== nonce || d.id !== item) return trace(`Ignored an answer from “${pair.device.label}”'s pane for another request`, "bad");
      if (!d.ttl) {
        trace(`Denied in the prfect pane on “${pair.device.label}”`);
        return resolve(false);
      }
      if (!key) return trace(`Ignored an approval from “${pair.device.label}”'s pane: you haven't allowed Touch ID approvals from it`, "bad");
      if (![900, 3600, -1].includes(d.ttl) || !(await approvalValid(key, approvalMsg(pair.id, nonce, item, repo, d.ttl), d.sig || ""))) {
        return trace(`Ignored an approval from “${pair.device.label}”'s pane: its Touch ID signature didn't check out`, "bad");
      }
      trace(`Approved in the prfect pane for “${pair.device.label}”, with Touch ID on ${approverName(pair)}: its Secure Enclave key signed this one request`, "key");
      resolve(d.ttl);
    };
  });
  return Promise.race([dialog(row), fromPane.then((v) => { pair.decided = true; req.dismiss?.(); return v; })]);
}

function openGithubApp(b, content, title) {
  let app;
  try { app = JSON.parse(dec.decode(content)); } catch { throw new Error(`“${title}” isn't a valid GitHub App`); }
  $("#preview").replaceChildren(
    h("div", { class: "pv-head" }, h("strong", {}, `🐙 ${title}`), h("span", { class: "muted" }, ` GitHub App #${b.id}`), suiteTag(b.suite),
      h("button", { class: "small ghost push", onclick: closePreview }, "Close")),
    facts([
      ["App", h("a", { href: app.html_url || `https://github.com/apps/${app.slug}`, target: "_blank", rel: "noopener" }, app.name), `app id ${app.app_id}`],
      ["Owner", app.owner || "?"],
      ["Private key", "sealed here; never shown, never sent", "in Rex sessions it signs one-minute requests for a single repository's token"],
      ["Installations", h("a", { href: `https://github.com/apps/${app.slug}/installations/new`, target: "_blank", rel: "noopener" }, "Choose repositories")],
    ]),
    h("p", { class: "muted mt12" }, "In a Rex session, ", h("code", {}, "prfect rex up"), " lists this App. A pane that calls GitHub gets a token for its own repository after you approve it, with ", h("code", {}, "prfect want github --repo owner/name"), " to ask ahead."));
  $("#preview").hidden = false;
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
  card.hidden = !state.pairs.size && !state.outdated;
  card.replaceChildren(
    ...[state.outdated && h("div", { class: "conn" }, h("div", { class: "row" },
      h("span", { class: "dot" }),
      h("strong", {}, "This tab is out of date"),
      h("span", { class: "muted" }, "prfect was updated since it loaded, so your devices ask another tab, or open a fresh one."),
      h("button", { class: "small", style: "margin-left:auto", onclick: () => location.reload() }, "Reload")))].filter(Boolean),
    ...[...state.pairs.values()].map((pair) => h("div", { class: "conn" },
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
    toast("New account keys in place. Old items still open; your devices follow them.");
  } catch (e) { trace(`Automatic key rotation didn't happen (it will ask again next unlock): ${e.message}`, "bad"); }
}

/**
 * Rotate every active account key: the default (the P-256 identity) and the
 * post-quantum key new items are sealed with. Each gets a new key pair in its
 * own suite; the old ones stay in the ring, retired, so every old box still
 * opens. Each trusted device and token gets a statement "old → new" per key,
 * MAC'd under its hand-off key, so it follows without a re-login, and the
 * server can't fake one.
 */
async function rotateAccountKey() {
  state.rotating = true;
  try {
    if (!state.amk) await unlockWithPasskey({ username: state.me.user }); // the new private keys are wrapped under the master key
    const def = defaultRingKey();
    const pq = C.activeKey(state.ring, PQ);
    let ring = state.ring;
    const done = [];
    // The post-quantum key first: it's what new items are sealed with.
    try {
      for (const old of [pq, def].filter(Boolean)) {
        const r = await rotateOne(old, old === def);
        ring = C.keyOrder([{ kid: r.kid, suite: old.suite, pub: r.pub, priv: r.priv, retired: null },
          ...ring.map((x) => (x.kid === old.kid ? { ...x, retired: r.at } : x))]);
        done.push({ ...r, old, isDefault: old === def });
        await adoptRing(ring, done.find((d) => d.isDefault)?.pub ?? state.pub, [{ kid: r.kid, suite: old.suite, pub: r.pub, retired: null, raw: r.raw }]);
      }
    } finally {
      // Even if a later key failed, the ones already rotated are live: show them, and move the settings along.
      for (const d of done) {
        trace(`Rotated the ${d.old.suite === PQ ? "post-quantum" : "P-256"} account key: kid ${d.kid} (${d.fingerprint}) is active now. Kid ${d.old.kid} is retired and still opens older items. ` +
          `${d.followers} device${d.followers === 1 ? "" : "s"}/tokens got a hand-off statement only this vault could make`, "key");
      }
      if (done.length) {
        await refresh();
        await resealSettings().catch((e) => trace(`Re-sealing your settings failed: ${e.message}`, "bad"));
      }
    }
    return done;
  } finally { state.rotating = false; }
}

/** One key: a new pair in old's suite, with a hand-off statement per follower, posted in one request. */
async function rotateOne(old, makeDefault) {
  const k = await C.newAccountKey(state.amk, old.suite);
  const at = Math.floor(Date.now() / 1000);
  const macs = {};
  // Vouch for "old → new" only if the old public key really is this private
  // key's (an X-Wing seed was checked against its public key when the ring opened).
  if (state.macKey && (old.suite !== 2 || await C.keyMatches(old.priv, old.pub))) {
    const st = C.rotationStatement(old.suite, old.pub, k.suite, k.pub, at);
    const followers = [...(state.me.devices || []).map((d) => `device:${d.id}`), ...(state.me.tokens || []).map((t) => `token:${t.id}`)];
    for (const f of followers) macs[f] = b64u.encode(await C.rotationMac(await C.followKey(state.macKey, f), st));
  }
  const r = await send("POST", "/api/account/keys", {
    suite: k.suite, pub: b64u.encode(k.pub), wrappedPriv: b64u.encode(k.wrappedPriv), makeDefault,
    rotation: { oldPub: b64u.encode(old.pub), at, macs },
  });
  return { kid: r.kid, fingerprint: r.fingerprint, pub: k.pub, priv: k.privateKey, raw: k.raw, at, followers: Object.keys(macs).length };
}

/** Swap in a changed ring (rotation, a deleted key) and re-cache it. fresh: new keys with their raw bytes (recache). */
async function adoptRing(ring, pub, fresh = []) {
  const def = C.ringKey(ring, pub);
  state.ring = ring; state.priv = def.priv; state.pub = def.pub;
  await recache(ring, def.pub, fresh);
}

async function confirmRotate() {
  const n = (state.me.devices?.length || 0) + (state.me.tokens?.length || 0);
  const ok = await modal({
    tone: "warn", title: "Rotate your account keys?",
    body: [
      h("p", {}, "prfect makes new key pairs, post-quantum and P-256, and everything new is sealed to them. Your old keys are kept, retired, so ",
        h("strong", {}, "every item you already have still opens"), "."),
      h("p", {}, n ? `Your ${n} trusted device${n === 1 ? "" : "s"} and upload token${n === 1 ? "" : "s"} get a signed hand-off, so they follow the new keys without logging in again. ` +
        "A device that never connected to a tab since it was added confirms the new keys once, through an unlocked tab." : "No devices or tokens need telling."),
      h("p", {}, "Afterwards you can re-seal older items to the new keys. Rotating limits what a key that leaked ", h("em", {}, "later"),
        " could open; it can't take back copies someone already took."),
      h("p", { class: "muted" }, "Needs your passkey, if this tab hasn't asked for it since it loaded."),
    ],
    actions: [{ label: "Cancel", value: false }, { label: "Rotate now", value: true, kind: "" }],
  });
  if (ok) { await rotateAccountKey(); toast("New account keys in place. Old items still open."); }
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

/** The account key's upkeep: yearly rotation, retired keys, Rotate now and re-sealing. Its fingerprint is under your name in the header. */
async function renderAccountKey() {
  const el = $("#account-key");
  const acct = state.me?.account;
  if (!el || !acct) return;
  const keys = acct.keys || [];
  const retired = keys.filter((k) => k.retired);
  const job = state.reseal;
  const cands = state.priv && retired.length && !job?.running ? await resealCandidates().catch(() => []) : [];
  const rows = await Promise.all(retired.map(async (k) => h("li", { class: "item" }, h("span", { class: "dot" }),
    h("div", {}, h("strong", {}, `key ${k.kid}`), h("div", { class: "meta" }, `${await C.fingerprint(b64u.decode(k.pub))} · retired ${ago(k.retired)} · opens older items`)),
    h("div", { class: "acts" }, state.priv && !cands.length && !job?.running && h("button", { class: "small ghost", title: "Nothing needs this key any more",
      onclick: (e) => guard(e.target, () => deleteRetiredKey(k.kid)) }, "Delete…")))));
  el.replaceChildren(...[
    h("div", { class: "switch-line" }, h("label", { class: "switch" }, (() => {
      const box = h("input", { type: "checkbox", role: "switch", id: "auto-rotate", checked: state.settings?.autoRotate !== false, disabled: !state.settings });
      box.addEventListener("change", () => guard(null, async () => {
        try { await setAutoRotate(box.checked); } catch (e) { box.checked = !box.checked; throw e; }
      }));
      return box;
    })(), h("span", { class: "track" }), "Rotate it yearly"), h("span", { class: "muted" }, "When it's due, the next unlock shows a 15-second countdown first.")),
    retired.length ? h("ul", { class: "list" }, ...rows) : null,
    h("div", { class: "row mt6 wrap" },
      h("button", { class: "small ghost", id: "btn-rotate-key", disabled: !state.priv || state.rotating, onclick: (e) => guard(e.target, confirmRotate) }, "Rotate now…"),
      job?.running ? h("span", { class: "muted", id: "reseal-progress" }, `Re-sealing ${job.done}/${job.total}…`) :
        cands.length ? h("button", { class: "small", id: "btn-reseal", onclick: (e) => guard(e.target, reseal) }, `Re-seal ${cands.length} older item${cands.length === 1 ? "" : "s"}`) :
        retired.length && state.priv ? h("span", { class: "muted", id: "reseal-progress" }, job ? `Done: ${job.resealed} re-sealed. Nothing needs a retired key.` : "Nothing needs a retired key.") : null),
  ].filter(Boolean)); // replaceChildren would print a literal "null"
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
// Sealed like any new item (post-quantum), opened with the ring, so the
// server learns only that settings exist and their size.

const SETTINGS_DEFAULTS = { v: 1, autoRotate: true };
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
}

/** Merge patch into the settings and save them, sealed like a new item. */
async function saveSettings(patch, retry = true) {
  const next = { ...state.settingsSaved, ...patch, v: 1 };
  const body = new TextEncoder().encode(JSON.stringify(next));
  const box = await C.seal(writePub(PQ), { name: SETTINGS_NAME, type: "application/json", size: body.length }, body, PQ);
  const r = await fetch("/api/settings", { method: "PUT", body: box,
    headers: { "Content-Type": "application/octet-stream", "If-Match": String(state.settingsVersion || 0) } });
  if (r.status === 409 && retry) { await loadSettings(); return saveSettings(patch, false); } // another tab saved: apply ours on top
  if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || `saving settings: ${r.status}`);
  state.settingsVersion = (await r.json()).version;
  state.settingsSaved = next;
  state.settings = { ...SETTINGS_DEFAULTS, ...next };
  state.settingsKey = C.activeKey(state.ring, PQ);
}

/** After a rotation, a retired key, or a new post-quantum key: re-seal the settings to the key new items use. */
async function resealSettings() {
  const k = state.settingsKey; // the ring key that opened them (null: none saved yet)
  const want = state.ring && C.activeKey(state.ring, PQ);
  if (state.settings && k && want && !C.ringKey([k], want.pub)) {
    await saveSettings({});
    trace("Re-sealed your synced settings to the post-quantum account key");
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

  if (!state.priv && !state.lockedHere) {
    const c = await openDeviceCache(me.user);
    if (state.lockedHere) return;
    const ring = c && restoreRing(c, me.account);
    if (ring) {
      const def = me.account ? C.ringKey(ring, b64u.decode(me.account.publicKey)) : ring[0];
      state.ring = ring; state.priv = def.priv; state.pub = def.pub; state.macKey = c.macKey || null;
      trace(`Restored private key${ring.length > 1 ? "s" : ""} from this browser's sealed cache, with the server's half of its key`);
    } else if (c) {
      state.cacheKey = state.cacheMac = null;
      trace("This device's cached keys are out of date (the account key changed elsewhere): unlock again", "bad");
      await C.cache.del(me.user);
    }
  }
  $("#who-name").textContent = me.user;
  $("#who-name").dataset.fp = me.fingerprint || "";
  renderLockState();

  $("#creds").replaceChildren(...me.credentials.map((c) => item(c.hasSlot ? "ok" : "warn", c.label,
    `${provider(c).name} · ${c.synced ? "synced" : "device-bound"} · ${c.hasSlot ? "holds a key slot" : "no key slot"} · ${ago(c.createdAt)}`,
    iconButton("trash", "Remove passkey (click twice)", { class: "del danger", onclick: (e) => confirmThen(e.currentTarget, async () => {
      await send("DELETE", `/api/credentials/${c.id}`);
      W.signalGone(c.id);
      trace(`Removed “${c.label}” and its key slot`);
      refresh();
    }) }))));
  $("#recovery-state").textContent = me.hasRecovery ? "Recovery code is set." : "No recovery code!";
  const nc = me.cachedBrowsers ?? 0; // cacheshare.go
  $("#cache-state").textContent = nc ? `${nc} browser${nc === 1 ? " keeps" : "s keep"} your keys sealed, to reopen without Touch ID until 7 days unused.` : "No browser keeps your keys between visits.";
  $("#btn-forget-caches").hidden = !nc;
  renderRecoveryCheck(me);

  $("#tokens").replaceChildren(...me.tokens.map((t) => item(tokenDot(t), t.label, tokenMeta(t),
    iconButton("trash", "Revoke (click twice)", { class: "del danger", onclick: (e) => confirmThen(e.currentTarget, async () => { await send("DELETE", `/api/tokens/${t.id}`); refresh(); }) }))));

  renderDevices();
  if (state.priv) await loadSettings().catch((e) => trace(`Synced settings: ${e.message}`, "bad")); // rotation section
  else state.settings = null;
  await loadTeams().catch((e) => trace(`Teams: ${e.message}`, "bad")); // teams section
  renderTeams();
  await renderPQ();
  renderAccountKey().catch((e) => trace(`Account key panel: ${e.message}`, "bad"));
  await refreshRuns().catch(() => {});
  await renderVault();
  if ($("#server-details").open) await renderServerView();
  if (state.priv) listen();
  reviewEnrollment();
  linkFromPending();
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
  shares: { blob_id: ["meta", "your item"], recipient: ["meta", "who it's shared with"], sealed: ["sealed", "the secret that opens that one box, sealed to their account key", 1], stale: ["meta", "changed since: your tab re-seals it"] },
  teams: { name: ["meta", "team names are plaintext"], role: ["meta"], members: ["meta"] },
  team_envelopes: { team: ["meta"], kid: ["meta", "team key number"], sealed: ["sealed", "that team key's private half, sealed to your account key", 1] },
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
  for (const [table, title] of [["account_keys", "account_keys"], ["credentials", "credentials"], ["devices", "devices"], ["ingest_tokens", "ingest_tokens"], ["settings", "settings"], ["shares", "shares (yours, newest 5)"], ["teams", "teams"], ["team_envelopes", "team_envelopes (yours)"], ["blobs", `blobs`]]) {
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
  if (!(await lock())) return;
  await send("POST", "/api/logout");
  refresh();
}));
$("#form-addkey").addEventListener("submit", (e) => { e.preventDefault(); guard(e.submitter, () => addPasskey($("#addkey-label").value || "another passkey")); });
$("#btn-rotate").addEventListener("click", (e) => guard(e.target, rotateRecovery));
$("#btn-forget-caches").addEventListener("click", (e) => guard(e.target, forgetCachesEverywhere));
$("#form-token").addEventListener("submit", (e) => { e.preventDefault(); guard(e.submitter, async () => {
  const { token, id } = await send("POST", "/api/tokens", { label: $("#token-label").value || "ingest", days: Number($("#token-days").value) });
  const full = await tokenWithHandoff(token, id); // rotation, below
  $("#token-out").hidden = false;
  const pq = pqListed();
  const pqPin = pq ? ` --pq-pin ${await C.fingerprint(b64u.decode(pq.pub))}` : "";
  $("#token-cmd").textContent = `prfect upload${serverFlag()} --token ${full} --pin ${state.me.fingerprint}${pqPin} ~/some/file.txt`;
  trace(`Token created: it can fetch the public key and upload sealed boxes, nothing else${full !== token ? ". The part after the dot is its rotation hand-off key, which never leaves the machine running it" : ""}`);
  refresh();
}); });
$("#btn-server-view").addEventListener("click", (e) => guard(e.target, renderServerView));
$("#server-details").addEventListener("toggle", (e) => { if (e.target.open) guard(null, renderServerView); });

$("#btn-link").addEventListener("click", (e) => guard(e.currentTarget, linkDialog));
window.addEventListener("hashchange", () => { takeAccountLink(); linkFromPending(); });
takeAccountLink();

// Icon buttons in the page itself (data-icon); their aria-label is the name.
for (const b of document.querySelectorAll("[data-icon]")) { b.prepend(icon(b.dataset.icon)); b.title ||= b.getAttribute("aria-label") || ""; }

const drop = $("#drop");
$("#file").addEventListener("change", (e) => guard(null, () => upload([...e.target.files].map((file) => ({ kind: "file", file })))));
$("#btn-newdb").addEventListener("click", (e) => guard(e.target, newDatabase));
$("#btn-newcred").addEventListener("click", (e) => guard(e.target, () => {
  if (!state.priv) throw new Error("Unlock first to add a credential");
  return newCredential();
}));
$("#btn-newteam").addEventListener("click", (e) => guard(e.target, createTeam));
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
const refreshVault = () => {
  if (!state.me || document.hidden || $("#vault-lists input.rename")) return;
  loadTeams().then(renderTeams).then(renderVault).catch(() => {}); // membership and keys change from other accounts too
};
// (a background refresh never touches an open database: renderVault only redraws the list)
window.addEventListener("focus", refreshVault);
document.addEventListener("visibilitychange", refreshVault);
setInterval(refreshVault, 20_000);
setInterval(() => { if (state.me && !document.hidden) refreshRuns().catch(() => {}); }, 5_000); // runs come and go
// Purge every account before asking who is signed in, including offline.
C.cache.purgeLegacy().then((count) => {
  if (count) trace("Deleted this browser's old key cache. Deletion cannot scrub bytes already written to disk. Unlock with your passkey to cache keys sealed.", "bad");
}).catch(() => trace("Could not clean up old cached keys. Check browser storage and reload.", "bad"))
  .then(refresh).catch((e) => toast(e.message, true));
