import * as C from "./crypto.js";
import { b64u } from "./crypto.js";
import * as W from "./webauthn.js";

const $ = (s, el = document) => el.querySelector(s);
const h = (tag, attrs = {}, ...kids) => {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (v !== false && v != null) el.setAttribute(k, v === true ? "" : v);
  }
  el.append(...kids.flat().filter((k) => k != null && k !== false));
  return el;
};

const state = { me: null, amk: null, priv: null, pub: null };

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
  if (reg.prf.enabled === false) throw new Error("This passkey provider doesn't support PRF, so it can't hold a key. Try iCloud Keychain, Google Password Manager, 1Password, or a recent security key.");
  if (reg.prf.first) { trace("PRF returned during create() — no second prompt needed"); return reg.prf.first; }
  trace("PRF not returned by create(); asking the new passkey once more");
  const a = await W.authenticate(reg.credentialId);
  if (!a.prf) throw new Error("Passkey didn't return a PRF result.");
  return a.prf;
}

async function createAccount(username) {
  const reg = await W.register({ username, label: "first passkey" });
  trace(`Passkey created for ${username}`);
  const prf = await prfForNewPasskey(reg);
  trace(`PRF evaluated: ${prf.length} secret bytes, kept in this tab`, "key");

  const acct = await C.newAccount();
  const code = C.newRecoveryCode();
  const rk = await C.recoveryKeys(code);
  const slot = await C.wrapAMK(acct.amk, await C.kekFromPRF(prf));
  const recoverySlot = await C.wrapAMK(acct.amk, rk.kek);
  trace("Generated master key + P-256 account keypair; wrapped master key twice (passkey slot, recovery slot)", "key");

  await send("POST", "/api/setup", {
    suite: acct.suite, publicKey: b64u.encode(acct.pub), wrappedPriv: b64u.encode(acct.wrappedPriv),
    credentialId: reg.credentialId, slot: b64u.encode(slot),
    recoverySlot: b64u.encode(recoverySlot), recoveryAuth: b64u.encode(rk.auth),
  });
  trace("Uploaded: public key, wrapped private key, two wrapped slots. No secrets.");
  await adopt(username, acct.amk, acct.privateKey, acct.pub);
  await showRecoveryCode(code, "Save your recovery code");
}

/** Unlock with any of this account's passkeys (or sign in, if signed out). */
async function unlockWithPasskey() {
  const res = await W.authenticate();
  trace(`Signed in as ${res.user} with “${res.label}”`);
  if (!res.prf) throw new Error("Signed in, but this passkey returned no PRF output, so it can't unlock.");
  trace(`PRF evaluated: ${res.prf.length} secret bytes`, "key");
  if (!res.account) {
    // Created the passkey but never finished setup (e.g. tab closed). Finish now.
    trace("Account has no keys yet — finishing setup");
    return finishSetup(res);
  }
  if (!res.slot) throw new Error(`“${res.label}” is registered but holds no key slot. Unlock with another method and re-add it.`);
  const amk = await C.unwrapAMK(b64u.decode(res.slot), await C.kekFromPRF(res.prf));
  trace("Master key unwrapped with the passkey's PRF", "key");
  const pub = b64u.decode(res.account.publicKey);
  await adopt(res.user, amk, await C.openAccount(amk, b64u.decode(res.account.wrappedPriv), res.account.suite), pub);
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
  await adopt(res.user, acct.amk, acct.privateKey, acct.pub);
  await showRecoveryCode(code, "Save your recovery code");
}

async function recoverWithCode(username, code) {
  const rk = await C.recoveryKeys(code);
  const res = await send("POST", "/api/recover", { username, auth: b64u.encode(rk.auth) });
  const amk = await C.unwrapAMK(b64u.decode(res.slot), rk.kek);
  trace("Master key unwrapped with the recovery code", "key");
  const pub = b64u.decode(res.account.publicKey);
  await adopt(res.user, amk, await C.openAccount(amk, b64u.decode(res.account.wrappedPriv), res.account.suite), pub);
  toast("Recovered. Add a new passkey, then rotate your recovery code.");
}

/** Hold the AMK in memory; cache the non-extractable private key for this device. */
async function adopt(user, amk, priv, pub) {
  state.amk = amk; state.priv = priv; state.pub = pub;
  await C.cache.put(user, { priv, pub });
  trace("Private key cached in IndexedDB as a non-extractable CryptoKey");
  await refresh();
}

async function addPasskey(label) {
  if (!state.amk) {
    toast("Confirm with an existing passkey first: the master key isn't in memory after a reload");
    await unlockWithPasskey();
  }
  const reg = await W.register({ label });
  const prf = await prfForNewPasskey(reg);
  const slot = await C.wrapAMK(state.amk, await C.kekFromPRF(prf));
  await send("POST", "/api/slots", { credentialId: reg.credentialId, slot: b64u.encode(slot) });
  trace(`Added key slot for “${label}”: same master key, wrapped under a new PRF`, "key");
  await refresh();
}

async function rotateRecovery() {
  if (!state.amk) await unlockWithPasskey();
  const code = C.newRecoveryCode();
  const rk = await C.recoveryKeys(code);
  await send("POST", "/api/recovery", { slot: b64u.encode(await C.wrapAMK(state.amk, rk.kek)), auth: b64u.encode(rk.auth) });
  trace("Recovery slot replaced; the old code no longer works", "key");
  await showRecoveryCode(code, "Your new recovery code");
}

async function lock() {
  if (state.me) await C.cache.del(state.me.user);
  state.amk = state.priv = null;
  closePreview();
  trace("Locked: dropped master key from memory and the private key from IndexedDB");
  await refresh();
}

// ---- vault ----

async function upload(files) {
  const pub = state.pub || (state.me?.account && b64u.decode(state.me.account.publicKey));
  for (const f of files) {
    const content = new Uint8Array(await f.arrayBuffer());
    const box = await C.seal(pub, { name: f.name, type: f.type, size: f.size, source: "browser", modified: Math.floor(f.lastModified / 1000) }, content,
      state.me?.account?.suite ?? C.DEFAULT_SUITE);
    const r = await fetch("/api/blobs", { method: "POST", body: box, headers: { "Content-Type": "application/octet-stream" } });
    if (!r.ok) throw new Error((await r.json()).error);
    trace(`Sealed ${f.name} to the account public key${state.priv ? "" : " (while locked: sealing needs no secret)"}`);
  }
  await renderVault();
}

async function openBlob(id) {
  if (!state.priv) { toast("Locked: unlock with a passkey to decrypt", true); return; }
  const box = await (await fetch(`/api/blobs/${id}`)).arrayBuffer();
  const { meta, content } = await C.open(state.priv, state.pub, box);
  trace(`Opened #${id} (${meta.name}) locally`, "key");
  const blob = new Blob([content], { type: meta.type || "application/octet-stream" });
  closePreview();
  const url = (state.openUrl = URL.createObjectURL(blob));
  state.openId = id;
  const pv = $("#preview");
  pv.replaceChildren(h("div", { class: "pv-head" },
    h("strong", {}, meta.name),
    h("span", { class: "muted" }, ` ${fmtBytes(meta.size)} · from ${meta.source || "?"}`),
    h("a", { href: url, download: meta.name, class: "btn small" }, "Download"),
    h("button", { class: "small ghost", onclick: closePreview }, "Close")));
  if (meta.type?.startsWith("image/")) pv.append(h("img", { src: url }));
  else if (meta.type?.startsWith("video/")) pv.append(h("video", { src: url, controls: true }));
  else if (!meta.type || meta.type.startsWith("text/") || /json|xml|javascript/.test(meta.type))
    pv.append(h("pre", {}, new TextDecoder().decode(content.slice(0, 64 * 1024))));
  pv.hidden = false;
}

/** Drop decrypted plaintext from the page: the DOM node and the blob: URL. */
function closePreview() {
  const pv = $("#preview");
  pv.replaceChildren();
  pv.hidden = true;
  if (state.openUrl) URL.revokeObjectURL(state.openUrl);
  state.openUrl = state.openId = null;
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

const fmtBytes = (n) => n < 1024 ? `${n} B` : n < 1 << 20 ? `${(n / 1024).toFixed(1)} KB` : `${(n / (1 << 20)).toFixed(1)} MB`;
const ago = (t) => {
  const s = Date.now() / 1000 - t;
  return s < 60 ? "just now" : s < 3600 ? `${Math.floor(s / 60)}m ago` : s < 86400 ? `${Math.floor(s / 3600)}h ago` : new Date(t * 1000).toLocaleDateString();
};

async function renderVault() {
  const blobs = await get("/api/blobs");
  const list = $("#blobs");
  list.replaceChildren(...(blobs || []).map((b) => h("li", {},
    h("button", { class: "linkish", onclick: (e) => guard(e.target, () => openBlob(b.id)) }, `#${b.id}`),
    h("span", { class: "muted" }, ` ${fmtBytes(b.size)} sealed · via ${b.source} · ${ago(b.createdAt)}`),
    h("button", { class: "x", title: "Delete (click twice)", onclick: (e) => confirmThen(e.target, async () => {
      await send("DELETE", `/api/blobs/${b.id}`);
      if (state.openId === b.id) closePreview();
      trace(`Deleted sealed item #${b.id}`);
      renderVault();
    }) }, "×"))));
  if (!blobs?.length) list.append(h("li", { class: "muted" }, "Nothing yet. Drop a file here, or run the ingest command below."));
  $("#blob-hint").textContent = state.priv ? "Click an item to decrypt it in this tab." : "Locked: names and contents are sealed. Uploading still works.";
}

// ---- render ----

async function refresh() {
  state.me = await get("/api/me");
  const signedIn = !!state.me;
  $("#signed-out").hidden = signedIn;
  $("#signed-in").hidden = !signedIn;
  $("#who").hidden = !signedIn;
  if (!signedIn) return;
  const me = state.me;

  if (!state.priv) {
    const c = await C.cache.get(me.user);
    if (c) { state.priv = c.priv; state.pub = c.pub; trace("Restored non-extractable private key from IndexedDB"); }
  }
  $("#who-name").textContent = me.user;
  const pill = $("#lock-pill");
  pill.textContent = state.priv ? (state.amk ? "unlocked" : "unlocked · device cache") : "locked";
  pill.className = "pill " + (state.priv ? "ok" : "warn");
  $("#btn-lock").hidden = !state.priv;
  $("#btn-unlock").hidden = !!state.priv;
  $("#fp").textContent = me.fingerprint || "(no key yet)";

  $("#creds").replaceChildren(...me.credentials.map((c) => h("li", {},
    h("span", { class: "dot " + (c.hasSlot ? "ok" : "warn") }),
    h("strong", {}, c.label),
    h("span", { class: "muted" }, ` ${c.synced ? "synced" : "device-bound"} · ${c.hasSlot ? "holds a key slot" : "no key slot"} · ${ago(c.createdAt)}`),
    h("button", { class: "x", title: "Remove passkey (click twice)", onclick: (e) => confirmThen(e.target, async () => {
      await send("DELETE", `/api/credentials/${c.id}`);
      W.signalGone(c.id);
      trace(`Removed “${c.label}” and its key slot`);
      refresh();
    }) }, "×"))));
  $("#recovery-state").textContent = me.hasRecovery ? "Recovery code is set." : "No recovery code!";

  $("#tokens").replaceChildren(...me.tokens.map((t) => h("li", {},
    h("strong", {}, t.label), h("span", { class: "muted" }, ` ${t.id.toLowerCase()} · ${ago(t.createdAt)}`),
    h("button", { class: "x", title: "Revoke (click twice)", onclick: (e) => confirmThen(e.target, async () => { await send("DELETE", `/api/tokens/${t.id}`); refresh(); }) }, "×"))));

  await renderVault();
  await renderServerView();
}

async function renderServerView() {
  const rows = await get("/api/debug/rows");
  const short = (v) => typeof v === "string" && v.length > 48 ? v.slice(0, 44) + "…" : v;
  $("#server-view").textContent = JSON.stringify(rows, (k, v) => short(v), 2);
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
    $("#rc-done").onclick = () => { dlg.close(); resolve(); };
    dlg.showModal();
  });
}

// ---- wire up ----

$("#form-create").addEventListener("submit", (e) => { e.preventDefault(); guard(e.submitter, () => createAccount($("#username").value)); });
$("#btn-signin").addEventListener("click", (e) => guard(e.target, unlockWithPasskey));
$("#form-recover").addEventListener("submit", (e) => { e.preventDefault(); guard(e.submitter, () => recoverWithCode($("#rec-user").value, $("#rec-code").value)); });
$("#btn-unlock").addEventListener("click", (e) => guard(e.target, unlockWithPasskey));
$("#btn-lock").addEventListener("click", (e) => guard(e.target, lock));
$("#btn-signout").addEventListener("click", (e) => guard(e.target, async () => {
  await lock();
  await send("POST", "/api/logout");
  refresh();
}));
$("#form-addkey").addEventListener("submit", (e) => { e.preventDefault(); guard(e.submitter, () => addPasskey($("#addkey-label").value || "another passkey")); });
$("#btn-rotate").addEventListener("click", (e) => guard(e.target, rotateRecovery));
$("#form-token").addEventListener("submit", (e) => { e.preventDefault(); guard(e.submitter, async () => {
  const { token } = await send("POST", "/api/tokens", { label: $("#token-label").value || "ingest" });
  $("#token-out").hidden = false;
  $("#token-cmd").textContent = `go run . ingest -server ${location.origin} -token ${token} -pin ${state.me.fingerprint} ~/some/file.txt`;
  trace("Ingest token created: it can fetch the public key and upload sealed boxes, nothing else");
  refresh();
}); });
$("#btn-server-view").addEventListener("click", (e) => guard(e.target, renderServerView));

const drop = $("#drop");
$("#file").addEventListener("change", (e) => guard(null, () => upload(e.target.files)));
drop.addEventListener("dragover", (e) => { e.preventDefault(); drop.classList.add("over"); });
drop.addEventListener("dragleave", () => drop.classList.remove("over"));
drop.addEventListener("drop", (e) => { e.preventDefault(); drop.classList.remove("over"); guard(null, () => upload(e.dataTransfer.files)); });

W.capabilities().then((c) => {
  $("#caps").textContent = !c.webauthn ? "This browser has no WebAuthn." :
    `Platform authenticator: ${c.platform ? "yes" : "no"} · PRF extension: ${c.prf}`;
});
refresh().catch((e) => toast(e.message, true));
