// prfect client crypto. Everything that can decrypt lives here, in the browser.
//
//   PRF(passkey, salt) ─HKDF→ KEK ─AES-KW→ AMK (account master key, random)
//   recovery code      ─HKDF→ KEK ─AES-KW→ AMK
//   AMK ─AES-GCM→ account private key (P-256 ECDH)
//   account public key ← anyone (incl. the ingest CLI) seals files to it with HPKE
//
// Info strings are versioned so any of these can be rotated later.

import { Aes256Gcm, CipherSuite, DhkemP256HkdfSha256, HkdfSha256, MlKem768, XWing } from "./vendor/hpke.js";

const enc = new TextEncoder();
const dec = new TextDecoder();
const subtle = crypto.subtle;

export const b64u = {
  encode(buf) {
    const b = new Uint8Array(buf instanceof ArrayBuffer ? buf : buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength));
    let s = "";
    for (const c of b) s += String.fromCharCode(c);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  },
  decode(str) {
    const s = atob(str.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(str.length / 4) * 4, "="));
    return Uint8Array.from(s, (c) => c.charCodeAt(0));
  },
};

const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.byteLength, 0));
  let o = 0;
  for (const p of parts) { out.set(new Uint8Array(p), o); o += p.byteLength; }
  return out;
};

async function hkdfKey(ikm, info, alg, usages, extractable = false) {
  const base = await subtle.importKey("raw", ikm, "HKDF", false, ["deriveKey", "deriveBits"]);
  return subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: enc.encode(info) },
    base, alg, extractable, usages);
}
async function hkdfBits(ikm, salt, info, bits) {
  const base = await subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info: enc.encode(info) }, base, bits));
}

// ---- key slots ----

/** KEK from a passkey's PRF output. Non-extractable; only wraps/unwraps the AMK. */
export const kekFromPRF = (prf) =>
  hkdfKey(prf, "prfect/v1/amk-wrap/passkey", { name: "AES-KW", length: 256 }, ["wrapKey", "unwrapKey"]);

export const wrapAMK = async (amk, kek) => new Uint8Array(await subtle.wrapKey("raw", amk, kek, "AES-KW"));

/**
 * The AMK comes back extractable, but lives only in memory for this page: it is
 * needed to wrap new slots (add a passkey, rotate recovery). Reload and it's gone.
 */
export const unwrapAMK = (slot, kek) =>
  subtle.unwrapKey("raw", slot, kek, "AES-KW", { name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);

// ---- recovery code: 160 random bits, Crockford base32, grouped ----

const B32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
export function newRecoveryCode() {
  const bytes = crypto.getRandomValues(new Uint8Array(20));
  let bits = 0, val = 0, out = "";
  for (const b of bytes) {
    val = (val << 8) | b; bits += 8;
    while (bits >= 5) { out += B32[(val >>> (bits - 5)) & 31]; bits -= 5; }
  }
  return out.match(/.{4}/g).join("-");
}
function recoveryBytes(code) {
  const clean = code.toUpperCase().replace(/[^0-9A-Z]/g, "").replace(/O/g, "0").replace(/[IL]/g, "1");
  if (clean.length !== 32) throw new Error("recovery codes are 32 characters");
  let bits = 0, val = 0;
  const out = [];
  for (const ch of clean) {
    const v = B32.indexOf(ch);
    if (v < 0) throw new Error(`"${ch}" is not a recovery-code character`);
    val = ((val << 5) | v) & 0xffff; bits += 5;
    if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; }
  }
  return new Uint8Array(out);
}
/** One code, two independent outputs: a KEK the server never sees, and an auth secret it stores a hash of. */
export async function recoveryKeys(code) {
  const ikm = recoveryBytes(code);
  return {
    kek: await hkdfKey(ikm, "prfect/v1/amk-wrap/recovery", { name: "AES-KW", length: 256 }, ["wrapKey", "unwrapKey"]),
    auth: await hkdfBits(ikm, new Uint8Array(32), "prfect/v1/recovery-auth", 256),
  };
}

// ---- account keypair ----

const PRIV_AAD = enc.encode("prfect/v1/account-priv");

export async function newAccount() {
  const amk = await subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
  return { amk, ...(await newAccountKey(amk)) };
}

/**
 * A new account key pair for the keyring, its private half wrapped under the
 * AMK: { suite, pub, wrappedPriv, privateKey }. POST suite, pub and
 * wrappedPriv to /api/account/keys to add it.
 */
export async function newAccountKey(amk, suiteId = DEFAULT_SUITE) {
  if (suiteId === 3) return newXWingKey(amk);
  if (suiteId !== 2) throw new Error(`no private-key format for suite ${suiteId} yet`);
  const kp = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const pub = new Uint8Array(await subtle.exportKey("raw", kp.publicKey));
  const pkcs8 = await subtle.exportKey("pkcs8", kp.privateKey);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const wrappedPriv = concat(iv, await subtle.encrypt({ name: "AES-GCM", iv, additionalData: PRIV_AAD }, amk, pkcs8));
  // raw: the private key's bytes, only for sealing into the device cache (sealCacheEntry); wipe them after.
  return { suite: suiteId, pub, wrappedPriv, privateKey: await importPriv(pkcs8), raw: new Uint8Array(pkcs8) };
}

/**
 * Decrypt the account private key with the AMK and import it NON-extractable.
 * Suite 2 stores pkcs8. A new suite brings its own private-key encoding (and AAD).
 */
export async function openAccount(amk, wrappedPriv, suiteId = DEFAULT_SUITE, pub) {
  const { priv, raw } = await openAccountRaw(amk, wrappedPriv, suiteId, pub);
  wipe(raw);
  return priv;
}

/** openAccount, also returning the private key's bytes (pkcs8, or the X-Wing seed) for the device cache. */
async function openAccountRaw(amk, wrappedPriv, suiteId, pub) {
  if (suiteId === 3) return openXWing(amk, wrappedPriv, pub);
  if (suiteId !== 2) throw new Error(`no private-key format for suite ${suiteId} yet`);
  const raw = new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv: wrappedPriv.slice(0, 12), additionalData: PRIV_AAD },
    amk, wrappedPriv.slice(12)));
  return { priv: await importPriv(raw), raw };
}
const importPriv = (pkcs8) =>
  subtle.importKey("pkcs8", pkcs8, { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);

export async function fingerprint(pub) {
  const h = new Uint8Array(await subtle.digest("SHA-256", pub));
  return [...h.slice(0, 10)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// ---- sealed boxes: RFC 9180 HPKE, must match boxSuites in seal.go ----
// suite id (1 byte) || enc || ct. Each account has a default suite
// (account.suite); seal with that one, and open with the keyring key of
// whatever suite the first byte says (openAny). A new suite (the
// post-quantum one in docs/POST-QUANTUM.md) is a new entry here, not a format change.

export const SUITES = {
  2: { // DHKEM(P-256, HKDF-SHA256) / HKDF-SHA256 / AES-256-GCM
    cs: new CipherSuite({ kem: new DhkemP256HkdfSha256(), kdf: new HkdfSha256(), aead: new Aes256Gcm() }),
    info: enc.encode("prfect/v2/box"), pubLen: 65, encLen: 65, kem: 0x0010,
  },
  3: { // X-Wing: MLKEM768-X25519 (0x647a) / HKDF-SHA256 / AES-256-GCM. Opt-in per box; see "post-quantum" below.
    cs: new CipherSuite({ kem: new XWing(), kdf: new HkdfSha256(), aead: new Aes256Gcm() }),
    info: enc.encode("prfect/v3/box"), pubLen: 1216, encLen: 1120, kem: 0x647a,
  },
};
export const DEFAULT_SUITE = 2;
export const suite = SUITES[2].cs; // the RFC 9180 vector test uses it directly

function suiteFor(id) {
  const s = SUITES[id];
  if (!s) throw new Error(`box suite ${id} isn't supported by this page; reload to update`);
  return s;
}

/** Encrypt-only: needs nothing but the account PUBLIC key. Works while locked. */
export async function seal(recipientPub, meta, content, suiteId = DEFAULT_SUITE) {
  const s = suiteFor(suiteId);
  if (recipientPub.length !== s.pubLen) throw new Error(`suite ${suiteId} wants a ${s.pubLen}-byte public key`);
  const recipientPublicKey = await s.cs.kem.deserializePublicKey(recipientPub);
  const mj = enc.encode(JSON.stringify(meta));
  const len = new Uint8Array(4);
  new DataView(len.buffer).setUint32(0, mj.length);
  const { ct, enc: encap } = await s.cs.seal({ recipientPublicKey, info: s.info }, concat(len, mj, content));
  return concat(new Uint8Array([suiteId]), encap, ct);
}

/**
 * privateKey may be (and in this app is) NON-extractable: hpke-js only feeds it
 * to ECDH deriveBits. Passing the pair means it never needs to re-derive the
 * public key from the private one (which would require exporting it).
 */
export async function open(privateKey, recipientPub, box) {
  box = new Uint8Array(box);
  if (box[0] === 1) return openV1(privateKey, recipientPub, box);
  const s = suiteFor(box[0]);
  const publicKey = await s.cs.kem.deserializePublicKey(recipientPub);
  const pt = new Uint8Array(await s.cs.open(
    { recipientKey: { privateKey, publicKey }, enc: box.slice(1, 1 + s.encLen), info: s.info }, box.slice(1 + s.encLen)));
  const n = new DataView(pt.buffer).getUint32(0);
  return { meta: JSON.parse(dec.decode(pt.slice(4, 4 + n))), content: pt.slice(4 + n) };
}

// ---- keyring: every key pair the account has had (account_keys in store.go) ----
// A box names its suite but not its key: there are only a handful of keys, a
// wrong one fails AEAD authentication at once, and so the box format stays as
// it is. A ring entry is { kid, suite, pub, priv, retired }, priv
// non-extractable.

const sameBytes = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

/** Keys in the order a reader tries them: active first, then retired, newest (highest kid) first. */
export const keyOrder = (ring) => [...ring].sort((a, b) => (!!a.retired - !!b.retired) || b.kid - a.kid);

/**
 * Open each keyring private key with the AMK. keys is account.keys from the
 * API (pub and wrappedPriv base64url). A key that won't open, say for a suite
 * this build doesn't know, is skipped with a warning: it only matters for old
 * boxes. Unless it is the default write key (defaultPub): then this throws.
 */
export async function openKeyring(amk, keys, defaultPub, { raw = false } = {}) {
  const ring = [];
  for (const k of keys) {
    const pub = b64u.decode(k.pub);
    try {
      const o = await openAccountRaw(amk, b64u.decode(k.wrappedPriv), k.suite, pub);
      const entry = { kid: k.kid, suite: k.suite, pub, retired: k.retired ?? null, priv: o.priv };
      if (raw) entry.raw = o.raw; else wipe(o.raw); // raw: for the device cache only; the caller wipes it (dropRaw)
      ring.push(entry);
    } catch (e) {
      if (defaultPub && sameBytes(pub, defaultPub)) throw e;
      console.warn(`prfect: skipping account key ${k.kid} (suite ${k.suite}): ${e.message}`);
    }
  }
  if (defaultPub && !ring.some((k) => sameBytes(k.pub, defaultPub))) throw new Error("the default account key isn't in the keyring");
  return keyOrder(ring);
}

/** The ring entry whose public key is pub, or undefined. */
export const ringKey = (ring, pub) => ring.find((k) => sameBytes(k.pub, pub));

/**
 * Open a box with whichever ring key sealed it: the keys of the box's suite,
 * in keyOrder. Legacy v1 boxes are P-256, so suite 2 keys open them.
 * Returns { meta, content, key }, key being the ring entry that worked.
 */
export async function openAny(ring, box) {
  box = new Uint8Array(box);
  if (box[0] !== 1) suiteFor(box[0]); // an unknown suite says "reload to update"
  const want = box[0] === 1 ? 2 : box[0];
  let err = new Error(`no key for box suite ${box[0]} in this account's keyring`);
  for (const key of keyOrder(ring).filter((k) => k.suite === want)) {
    try { return { ...(await open(key.priv, key.pub, box)), key }; }
    catch (e) { err = e; }
  }
  throw err;
}

export async function openLabelAny(ring, box) {
  const { meta, content } = await openAny(ring, box);
  if (meta.name !== LABEL) throw new Error("not a label");
  return JSON.parse(dec.decode(content));
}

// ---- item labels: the title (and kind) of a vault item, as its own small box ----
// Sealed to the account public key like the item itself, so the server can't
// read it, anyone with the public key can set it, and renaming re-seals only
// this, never the item. Must match ItemLabel in folder.go.

const LABEL = "prfect-label";

export async function sealLabel(recipientPub, label, suiteId = DEFAULT_SUITE) {
  const body = enc.encode(JSON.stringify(label));
  return seal(recipientPub, { name: LABEL, size: body.length }, body, suiteId);
}

export async function openLabel(privateKey, recipientPub, box) {
  const { meta, content } = await open(privateKey, recipientPub, box);
  if (meta.name !== LABEL) throw new Error("not a label");
  return JSON.parse(dec.decode(content));
}

/**
 * The HPKE shared secret for one box, for `prfect download` (pair.go). The CLI
 * runs the rest of the key schedule itself. The secret opens this box only:
 * every box has its own ephemeral key, so it says nothing about any other.
 */
export async function boxSecret(privateKey, recipientPub, box) {
  box = new Uint8Array(box);
  if (box[0] === 1) throw new Error("legacy v1 box: open it here and re-upload it to use the CLI");
  const s = suiteFor(box[0]);
  const publicKey = await s.cs.kem.deserializePublicKey(recipientPub);
  const secret = await s.cs.kem.decap({ recipientKey: { privateKey, publicKey }, enc: box.slice(1, 1 + s.encLen) });
  return { suite: box[0], secret: new Uint8Array(secret) };
}

/**
 * Legacy v1 boxes (the first prototype's hand-rolled ECIES), read-only:
 * 0x01 || epk (65) || AES-256-GCM, key||nonce = HKDF(ECDH x, salt=epk||pub, "prfect/v1/seal", 44 bytes).
 */
async function openV1(privateKey, recipientPub, box) {
  const epk = box.slice(1, 66);
  const eph = await subtle.importKey("raw", epk, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const shared = await subtle.deriveBits({ name: "ECDH", public: eph }, privateKey, 256);
  const okm = await hkdfBits(shared, concat(epk, recipientPub), "prfect/v1/seal", 44 * 8);
  const key = await subtle.importKey("raw", okm.slice(0, 32), "AES-GCM", false, ["decrypt"]);
  const pt = new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv: okm.slice(32) }, key, box.slice(66)));
  const n = new DataView(pt.buffer).getUint32(0);
  return { meta: JSON.parse(dec.decode(pt.slice(4, 4 + n))), content: pt.slice(4 + n) };
}

// ---- post-quantum: suite 3, X-Wing (docs/POST-QUANTUM.md) ----
// Opt-in per box. The account gets one suite-3 key next to its P-256 one
// ("Enable post-quantum boxes"), and each new item can be sealed to either.
//
// The private key is the 32-byte X-Wing seed (ML-KEM-768 and X25519 are both
// expanded from it), stored as iv || AES-GCM(AMK, seed, AAD
// "prfect/v3/account-priv"). WebCrypto has no ML-KEM, so unlike the P-256
// key this one can't be a non-extractable CryptoKey: hpke-js holds the seed
// as bytes in page memory while the vault is unlocked. The device cache seals
// it like every other key (cache below).

const XWING_AAD = enc.encode("prfect/v3/account-priv");
const xwing = () => SUITES[3].cs.kem;

async function newXWingKey(amk) {
  const seed = crypto.getRandomValues(new Uint8Array(32));
  const kp = await xwing().generateKeyPairDerand(seed);
  const pub = new Uint8Array(await xwing().serializePublicKey(kp.publicKey));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const wrappedPriv = concat(iv, await subtle.encrypt({ name: "AES-GCM", iv, additionalData: XWING_AAD }, amk, seed));
  return { suite: 3, pub, wrappedPriv, privateKey: kp.privateKey, raw: seed.slice() }; // a copy: kp holds seed itself
}

/**
 * The X-Wing private key from its wrapped seed. With pub (openKeyring passes
 * the server's copy) it also checks the seed derives that public key, so the
 * server can't pair a genuine wrapped seed with a public key of its own: the
 * tab hands this pub to `prfect upload` as authentic (pq.go).
 */
async function openXWing(amk, wrappedPriv, pub) {
  const seed = new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv: wrappedPriv.slice(0, 12), additionalData: XWING_AAD },
    amk, wrappedPriv.slice(12)));
  return { priv: await xwingFromSeed(seed, pub), raw: seed };
}

/** The X-Wing private key a seed expands to, checked against pub when given. */
async function xwingFromSeed(seed, pub) {
  if (seed.length !== 32) throw new Error("suite 3 private key must be a 32-byte X-Wing seed");
  const kp = await xwing().generateKeyPairDerand(seed.slice()); // its own copy: hpke-js keeps the array, and callers wipe theirs
  if (pub && !sameBytes(new Uint8Array(await xwing().serializePublicKey(kp.publicKey)), pub)) {
    throw new Error("suite 3 public key doesn't match its private key");
  }
  return kp.privateKey;
}

/** The suite a box (or label) is sealed with. Legacy v1 boxes are P-256, so they count as 2. */
export const boxSuite = (box) => { const b = new Uint8Array(box)[0]; return b === 1 ? 2 : b; };

/** The active ring key of a suite, or undefined. */
export const activeKey = (ring, suiteId) => ring?.find((k) => k.suite === suiteId && !k.retired);

// ---- trusted devices (devices.go) ----
// The tab MACs each device record with a key derived from the master key. The
// server stores the MAC but can't make one, so it can't slip in a device of
// its own: every tab checks the MAC before letting a device pair.

export async function deviceMacKey(amk) {
  const bits = await deviceMacBits(amk);
  try { return await importMacKey(bits); } finally { wipe(bits); }
}

/** The device-check key's bytes, for sealing into the device cache. Wipe them after. */
export async function deviceMacBits(amk) {
  const raw = new Uint8Array(await subtle.exportKey("raw", amk)); // the master key's bytes, briefly
  try { return await hkdfBits(raw, new Uint8Array(), "prfect/v1/device-mac", 256); } finally { wipe(raw); }
}
export const importMacKey = (bits) => subtle.importKey("raw", bits, { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);

/**
 * Zero secret bytes once they've been used (the master key's raw export, the
 * MAC key's bytes, PRF outputs). Best effort: JavaScript can't promise there
 * is no other copy (the browser's own buffers, the garbage collector), but it
 * keeps these arrays from holding a usable secret for the life of the page.
 * A test can set globalThis.__prfectWiped = [] to see what was wiped.
 */
export function wipe(...arrays) {
  for (const a of arrays) {
    if (!(a instanceof Uint8Array)) continue;
    a.fill(0);
    if (Array.isArray(globalThis.__prfectWiped)) globalThis.__prfectWiped.push(a);
  }
}

const deviceMacInput = (d) => concat(enc.encode(`prfect/v1/device\0${d.id}\0${d.label}\0${d.storage}\0`), d.pub);

export const deviceMac = async (key, d) => new Uint8Array(await subtle.sign("HMAC", key, deviceMacInput(d)));
export const verifyDevice = (key, d) => subtle.verify("HMAC", key, d.mac, deviceMacInput(d));

// ---- device cache: the keyring, sealed, in IndexedDB (docs/DEVICE-CACHE.md) ----
// A reload restores the keys without Touch ID. Chrome writes a
// "non-extractable" CryptoKey to the profile on disk as its plain key bytes
// (extractable: false only keeps them from script on the page), so the
// cache holds no CryptoKeys: each private key's bytes (pkcs8, or the X-Wing
// seed) and the device-check key's are AES-GCM-sealed under
// K = HKDF(half ‖ share). half is random and stays in the record; share is
// the server's (cacheshare.go), handed only to this browser's session cookie.
// A copy of the profile can't open the cache without a live session, and the
// server can't without the profile. On reload the keys are imported
// non-extractable again, in memory only.
//
// Record (v 2): { v, half, pub, keys: [{ kid, suite, pub, retired, sealed }], mac }
// sealed: iv ‖ AES-GCM(K, raw, AAD "prfect/v1/cache\0" user "\0" kind "\0" pub).

export const CACHE_VERSION = 2;
const cacheEntryAAD = (user, kind, pub) => concat(enc.encode(`prfect/v1/cache\0${user}\0${kind}\0`), pub);

export const newCacheHalf = () => crypto.getRandomValues(new Uint8Array(32));

/** K for user's cache: HKDF over this browser's half and the server's share. Non-extractable. */
export async function cacheWrapKey(half, share, user) {
  if (half?.length !== 32 || share?.length !== 32) throw new Error("cache key halves must be 32 bytes each");
  const ikm = concat(half, share);
  try { return await hkdfKey(ikm, `prfect/v1/cache-wrap\0${user}`, { name: "AES-GCM", length: 256 }, ["encrypt", "decrypt"]); }
  finally { wipe(ikm); }
}

async function sealRaw(K, aad, raw) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  return concat(iv, await subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad }, K, raw));
}
async function openRaw(K, aad, sealed) {
  return new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv: sealed.slice(0, 12), additionalData: aad }, K, sealed.slice(12)));
}

/** A ring entry with its raw private key ({ kid, suite, pub, retired, raw }), sealed for the record. */
export async function sealCacheEntry(K, user, k) {
  if (!(k.raw instanceof Uint8Array)) throw new Error(`no key bytes to cache for kid ${k.kid}`);
  return { kid: k.kid, suite: k.suite, pub: k.pub, retired: k.retired ?? null, sealed: await sealRaw(K, cacheEntryAAD(user, `key${k.suite}`, k.pub), k.raw) };
}

/** The device-check key's bytes, sealed for the record. */
export const sealCacheMac = (K, user, bits) => sealRaw(K, cacheEntryAAD(user, "mac", new Uint8Array()), bits);

/**
 * Open a v2 record with K: { ring, pub, macKey }, every key imported
 * non-extractable (the X-Wing key as hpke-js holds it). Throws if any entry
 * doesn't open: then K is wrong (the share was replaced) and the cache is stale.
 */
export async function openCache(K, user, rec) {
  if (rec?.v !== CACHE_VERSION) throw new Error("not a sealed device cache");
  const ring = [];
  for (const k of rec.keys) {
    const raw = await openRaw(K, cacheEntryAAD(user, `key${k.suite}`, k.pub), k.sealed);
    try {
      const priv = k.suite === 3 ? await xwingFromSeed(raw, k.pub) : k.suite === 2 ? await importPriv(raw) : null;
      if (!priv) throw new Error(`no private-key format for suite ${k.suite}`);
      ring.push({ kid: k.kid, suite: k.suite, pub: k.pub, retired: k.retired ?? null, priv });
    } finally { wipe(raw); }
  }
  let macKey = null;
  if (rec.mac) {
    const bits = await openRaw(K, cacheEntryAAD(user, "mac", new Uint8Array()), rec.mac);
    try { macKey = await importMacKey(bits); } finally { wipe(bits); }
  }
  return { ring: keyOrder(ring), pub: rec.pub, macKey };
}

/** Wipe and drop the raw key bytes openKeyring({ raw: true }) / newAccountKey left on ring entries. */
export function dropRaw(ring) {
  for (const k of ring || []) { wipe(k.raw); delete k.raw; }
  return ring;
}

/** Whether v holds anything that isn't plain data: a CryptoKey or any object hpke-js made. */
const plainData = (v) => v == null || typeof v !== "object" || v instanceof Uint8Array ||
  (Array.isArray(v) ? v.every(plainData) : Object.getPrototypeOf(v) === Object.prototype && Object.values(v).every(plainData));

function idb() {
  return new Promise((res, rej) => {
    const r = indexedDB.open("prfect", 1);
    r.onupgradeneeded = () => r.result.createObjectStore("keys");
    r.onsuccess = () => res(r.result);
    r.onerror = () => rej(r.error);
  });
}
async function tx(mode, fn) {
  const db = await idb();
  return new Promise((res, rej) => {
    const t = db.transaction("keys", mode);
    const req = fn(t.objectStore("keys"));
    t.oncomplete = () => res(req?.result);
    t.onabort = () => rej(t.error);
    t.onerror = () => rej(t.error);
  });
}
// Each full unlock seals the device MAC key with a fresh nonce. Its sealed
// bytes identify that cache generation even when two records share a half.
export const sameCache = (rec, mac) => rec?.v === CACHE_VERSION && mac instanceof Uint8Array &&
  rec.mac instanceof Uint8Array && mac.length === rec.mac.length && mac.every((x, i) => x === rec.mac[i]);

export const cache = {
  async purgeLegacy() {
    let removed = 0;
    await tx("readwrite", (store) => {
      const cursor = store.openCursor();
      cursor.onsuccess = () => {
        const c = cursor.result;
        if (!c) return;
        if ((c.value?.v ?? 1) < CACHE_VERSION) { c.delete(); removed++; }
        c.continue();
      };
    });
    return removed;
  },
  // Only sealed records, never a key object: those would land on disk as plain key bytes.
  put: (user, rec, expected) => {
    if (rec?.v !== CACHE_VERSION || !plainData(rec)) return Promise.reject(new Error("refusing to cache keys that aren't sealed"));
    if (!expected) return tx("readwrite", (s) => s.put(rec, user));
    // Compare and write in the same transaction. Another tab can lock
    // or replace a record while this one is sealing a new entry.
    return tx("readwrite", (s) => {
      const current = s.get(user);
      current.onsuccess = () => {
        if (sameCache(current.result, expected.mac)) s.put(rec, user);
      };
    });
  },
  get: (user) => tx("readonly", (s) => s.get(user)), // a record from before v2 held CryptoKeys: the caller deletes it
  del: (user) => tx("readwrite", (s) => s.delete(user)),
};

// ---- rotation (docs/ROTATION.md, rotation.go, follow.go) ----
// When the default account key changes, devices and upload tokens that pinned
// the old one follow a statement "old key → new key", MAC'd under each
// follower's hand-off key. That key comes from the device-MAC key, so only
// this vault can make it, and the server never sees it.

/** A follower's hand-off key: HMAC(device-MAC key, "prfect/v1/follow\0" || follower), 32 bytes. follower: "device:<id>" or "token:<id>". */
export const followKey = async (macKey, follower) =>
  new Uint8Array(await subtle.sign("HMAC", macKey, enc.encode(`prfect/v1/follow\0${follower}`)));

/** What a rotation MAC covers. Must match rotationMessage in rotation.go. */
export function rotationStatement(oldSuite, oldPub, newSuite, newPub, at) {
  const u16 = (n) => new Uint8Array([n >> 8, n & 255]);
  const t = new Uint8Array(8);
  new DataView(t.buffer).setBigUint64(0, BigInt(at));
  return concat(enc.encode("prfect/v1/rotation\0"), new Uint8Array([oldSuite]), u16(oldPub.length), oldPub,
    new Uint8Array([newSuite]), u16(newPub.length), newPub, t);
}

/**
 * What the approving tab MACs (with the enrollment link's secret) to tell a
 * new device which account keys to pin. Must match enrollPinMessage in devices.go.
 */
export function enrollPinStatement(id, suite, pub, pqPub = new Uint8Array()) {
  const u16 = (n) => new Uint8Array([n >> 8, n & 255]);
  return concat(enc.encode(`prfect/v1/enroll-pin\0${id}\0`), new Uint8Array([suite]), u16(pub.length), pub, u16(pqPub.length), pqPub);
}

/** HMAC-SHA256 under raw key bytes: rotation statements (key = a hand-off key) and enrollment pins (key = the link's secret). */
export async function rotationMac(fk, statement) {
  const k = await subtle.importKey("raw", fk, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await subtle.sign("HMAC", k, statement));
}

/**
 * Whether a (non-extractable) P-256 private key belongs to pub: ECDH with a
 * throwaway key both ways. The server supplies public keys, so the tab checks
 * this before vouching for one (rotation statements, a device's new pin).
 */
export async function keyMatches(priv, pub) {
  try {
    const e = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
    const ePub = await subtle.exportKey("raw", e.publicKey);
    const imp = (raw) => subtle.importKey("raw", raw, { name: "ECDH", namedCurve: "P-256" }, false, []);
    const a = new Uint8Array(await subtle.deriveBits({ name: "ECDH", public: await imp(ePub) }, priv, 256));
    const b = new Uint8Array(await subtle.deriveBits({ name: "ECDH", public: await imp(pub) }, e.privateKey, 256));
    return sameBytes(a, b);
  } catch { return false; }
}

// ---- opening a box from its HPKE shared secret (shares, docs/SHARING.md) ----
// boxSecret (above) is what `prfect download` gives the CLI, and what a share
// gives another account: it opens that one box and nothing else. This runs
// the rest of RFC 9180's key schedule (base mode, single shot: sequence 0, so
// the nonce is base_nonce, and no AAD). Must match hpkeKeyNonce in pair.go.
// Both suites use HKDF-SHA256 (KDF 0x0001) and AES-256-GCM (AEAD 0x0002).

const hmac = async (key, data) => {
  // HMAC pads a short key with zeros, so RFC 9180's empty salt is 32 zero bytes
  // (WebCrypto refuses a zero-length HMAC key).
  const k = await subtle.importKey("raw", key.length ? key : new Uint8Array(32), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await subtle.sign("HMAC", k, data));
};

async function hpkeKeyNonce(suiteId, secret) {
  const s = suiteFor(suiteId);
  const u16 = (n) => new Uint8Array([n >> 8, n & 255]);
  const sid = concat(enc.encode("HPKE"), u16(s.kem), u16(0x0001), u16(0x0002));
  const extract = (salt, label, ikm) => hmac(salt, concat(enc.encode("HPKE-v1"), sid, enc.encode(label), ikm));
  const expand = async (prk, label, info, n) =>
    (await hmac(prk, concat(u16(n), enc.encode("HPKE-v1"), sid, enc.encode(label), info, new Uint8Array([1])))).slice(0, n);
  const none = new Uint8Array();
  const ctx = concat(new Uint8Array([0]), await extract(none, "psk_id_hash", none), await extract(none, "info_hash", s.info));
  const prk = await extract(secret, "secret", none); // RFC 9180: the shared secret is the salt here, the (empty) PSK the input
  return { key: await expand(prk, "key", ctx, 32), nonce: await expand(prk, "base_nonce", ctx, 12) };
}

/** Open a box with its HPKE shared secret instead of a private key: { meta, content }. */
export async function openWithSecret(secret, box) {
  box = new Uint8Array(box);
  const s = suiteFor(box[0]);
  const { key, nonce } = await hpkeKeyNonce(box[0], secret);
  const k = await subtle.importKey("raw", key, "AES-GCM", false, ["decrypt"]);
  wipe(key);
  const pt = new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv: nonce }, k, box.slice(1 + s.encLen)));
  const n = new DataView(pt.buffer).getUint32(0);
  return { meta: JSON.parse(dec.decode(pt.slice(4, 4 + n))), content: pt.slice(4 + n) };
}

// ---- envelopes: small JSON secrets sealed to another account's key ----
// A team key reaches each member, and a shared item's secrets reach their
// reader, as an ordinary sealed box to that account's public key, with a
// name in its meta saying what it is, so one kind can't pass for another.

export const TEAM_KEY = "prfect-team-key";
export const SHARE = "prfect-share";

const b64 = (x) => b64u.encode(x);

/** Seal obj (JSON, with byte fields already base64url) to an account public key. */
export async function sealEnvelope(recipientPub, recipientSuite, name, obj) {
  const body = enc.encode(JSON.stringify(obj));
  try { return await seal(recipientPub, { name, size: body.length }, body, recipientSuite); }
  finally { wipe(body); }
}

/** Open an envelope with the account keyring; refuses one of another kind. */
export async function openEnvelope(ring, sealed, name) {
  const { meta, content } = await openAny(ring, sealed);
  if (meta.name !== name) throw new Error(`not a ${name} envelope`);
  try { return JSON.parse(dec.decode(content)); }
  finally { wipe(content); }
}

// ---- team keys (teams.go) ----
// A team key pair is X-Wing (suite 3) for new teams and rotations, P-256
// (suite 2) for keys made before; like an account key either way. Its private half never
// reaches the server except inside envelopes, and its hand-off secret (32
// random bytes, made with it) lets members check "this key → the next one"
// statements at a rotation, as follow keys do for devices (rotation, above).

/**
 * A new team key: { suite, pub, pkcs8, handoff }. The last two are secret
 * bytes (wipe them after sealing); for suite 3, "pkcs8" is the 32-byte X-Wing seed.
 */
export async function newTeamKey(suite = 3) {
  if (suite === 3) {
    const seed = crypto.getRandomValues(new Uint8Array(32));
    const kp = await xwing().generateKeyPairDerand(seed);
    return { suite, pub: new Uint8Array(await xwing().serializePublicKey(kp.publicKey)), pkcs8: seed, handoff: crypto.getRandomValues(new Uint8Array(32)) };
  }
  const kp = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  return {
    suite: 2,
    pub: new Uint8Array(await subtle.exportKey("raw", kp.publicKey)),
    pkcs8: new Uint8Array(await subtle.exportKey("pkcs8", kp.privateKey)),
    handoff: crypto.getRandomValues(new Uint8Array(32)),
  };
}

/** What a member's envelope for team key `kid` holds. */
export const teamKeyBody = (team, kid, k) =>
  ({ v: 1, team, kid, suite: k.suite, pub: b64(k.pub), priv: b64(k.pkcs8), handoff: b64(k.handoff) });

/**
 * Open a member's envelope for one team key, and check it is the key the
 * server lists (team, kid and public key), and that its private key really
 * belongs to that public key. Returns a ring entry { kid, suite, pub, priv,
 * retired } plus the hand-off secret, and the raw private key for sealing it
 * to someone else (wipe it after).
 */
export async function openTeamKey(ring, sealed, expect) {
  const e = await openEnvelope(ring, sealed, TEAM_KEY);
  const pub = b64u.decode(e.pub);
  if (e.team !== expect.team || e.kid !== expect.kid || (e.suite !== 2 && e.suite !== 3) || !sameBytes(pub, expect.pub)) {
    throw new Error(`team key ${expect.kid}: the envelope is for a different key than the server lists`);
  }
  const pkcs8 = b64u.decode(e.priv);
  let priv;
  if (e.suite === 3) {
    // From a copy: the caller wipes pkcs8, and the key may keep the bytes it was made from.
    const kp = pkcs8.length === 32 && await xwing().generateKeyPairDerand(pkcs8.slice());
    if (!kp || !sameBytes(new Uint8Array(await xwing().serializePublicKey(kp.publicKey)), pub)) {
      throw new Error(`team key ${expect.kid}: its private key doesn't match its public key`);
    }
    priv = kp.privateKey;
  } else {
    priv = await importPriv(pkcs8);
    if (!(await keyMatches(priv, pub))) throw new Error(`team key ${expect.kid}: its private key doesn't match its public key`);
  }
  return { kid: e.kid, suite: e.suite, pub, priv, retired: expect.retired ?? null, handoff: b64u.decode(e.handoff), pkcs8 };
}

/** What a team rotation MAC covers. Must match teamRotationMessage in teams_test.go. */
export function teamRotationStatement(team, kid, oldSuite, oldPub, newSuite, newPub, at) {
  return concat(enc.encode(`prfect/v1/team-rotation\0${team}\0${kid}\0`), rotationStatement(oldSuite, oldPub, newSuite, newPub, at));
}

// ---- shares ----

/** The HPKE secrets that open an item and its label, for a share envelope. */
export function shareBody(blob, owner, item, label) {
  return { v: 1, blob, owner, item: { suite: item.suite, secret: b64(item.secret) }, ...(label && { label: { suite: label.suite, secret: b64(label.secret) } }) };
}

// ---- device boxes: the Mac app's vault (docs/VAULT-APP.md) ----

const DEVICE_BOX_LABEL = enc.encode("prfect/v1/device-box");

/**
 * Seals plaintext to a Mac's Secure Enclave keys, as the app's Box.seal
 * does (macos/Sources/PrfectVault/Box.swift), so only that Mac's enclave
 * can open it: a P-256 key agreement and an ML-KEM-768 encapsulation,
 * combined with HKDF-SHA256 over a transcript of both keys and both
 * ciphertexts, then AES-256-GCM.
 *
 * pub: 0x01 ‖ P-256 (65, uncompressed) ‖ ML-KEM-768 encapsulation key (1184).
 * Returns 0x01 ‖ ephemeral P-256 (65) ‖ ML-KEM ciphertext (1088) ‖ nonce ‖ ciphertext ‖ tag.
 */
export async function sealDeviceBox(pub, plaintext, aad) {
  if (pub.length !== 1 + 65 + 1184 || pub[0] !== 1) throw new Error("not a Mac vault's public keys");
  const pkX = pub.slice(1, 66), pkM = pub.slice(66);
  const eph = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
  const ephX = new Uint8Array(await subtle.exportKey("raw", eph.publicKey));
  const peer = await subtle.importKey("raw", pkX, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const ssX = new Uint8Array(await subtle.deriveBits({ name: "ECDH", public: peer }, eph.privateKey, 256));
  const [ctM, ssM] = await new MlKem768().encap(pkM);
  const salt = new Uint8Array(await subtle.digest("SHA-256", concat(DEVICE_BOX_LABEL, ephX, ctM, pkX, pkM)));
  const ikm = concat(ssM, ssX);
  const hk = await subtle.importKey("raw", ikm, "HKDF", false, ["deriveKey"]);
  ikm.fill(0); ssX.fill(0); ssM.fill(0);
  const key = await subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt, info: DEVICE_BOX_LABEL }, hk, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aad }, key, plaintext));
  return concat(new Uint8Array([1]), ephX, ctM, nonce, ct);
}

/** What a credential's device box is bound to: its id. */
export const deviceBoxAAD = (id) => enc.encode(`prfect/v1/credential/${id}`);
