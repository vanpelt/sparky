// prfect client crypto. Everything that can decrypt lives here, in the browser.
//
//   PRF(passkey, salt) ─HKDF→ KEK ─AES-KW→ AMK (account master key, random)
//   recovery code      ─HKDF→ KEK ─AES-KW→ AMK
//   AMK ─AES-GCM→ account private key (P-256 ECDH)
//   account public key ← anyone (incl. the ingest CLI) seals files to it with HPKE
//
// Info strings are versioned so any of these can be rotated later.

import { Aes256Gcm, CipherSuite, DhkemP256HkdfSha256, HkdfSha256 } from "./vendor/hpke.js";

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
  const kp = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const pub = new Uint8Array(await subtle.exportKey("raw", kp.publicKey));
  const pkcs8 = await subtle.exportKey("pkcs8", kp.privateKey);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const wrappedPriv = concat(iv, await subtle.encrypt({ name: "AES-GCM", iv, additionalData: PRIV_AAD }, amk, pkcs8));
  return { amk, pub, wrappedPriv, privateKey: await importPriv(pkcs8) };
}

/** Decrypt the account private key with the AMK and import it NON-extractable. */
export async function openAccount(amk, wrappedPriv) {
  const pkcs8 = await subtle.decrypt({ name: "AES-GCM", iv: wrappedPriv.slice(0, 12), additionalData: PRIV_AAD },
    amk, wrappedPriv.slice(12));
  return importPriv(pkcs8);
}
const importPriv = (pkcs8) =>
  subtle.importKey("pkcs8", pkcs8, { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);

export async function fingerprint(pub) {
  const h = new Uint8Array(await subtle.digest("SHA-256", pub));
  return [...h.slice(0, 10)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// ---- sealed boxes (v2): RFC 9180 HPKE, must match seal.go ----
// 0x02 || enc (65) || ct   with DHKEM(P-256, HKDF-SHA256) / HKDF-SHA256 / AES-256-GCM

const BOX_VERSION = 2;
const BOX_INFO = enc.encode("prfect/v2/box");
export const suite = new CipherSuite({ kem: new DhkemP256HkdfSha256(), kdf: new HkdfSha256(), aead: new Aes256Gcm() });

/** Encrypt-only: needs nothing but the account PUBLIC key. Works while locked. */
export async function seal(recipientPub, meta, content) {
  const recipientPublicKey = await suite.kem.deserializePublicKey(recipientPub);
  const mj = enc.encode(JSON.stringify(meta));
  const len = new Uint8Array(4);
  new DataView(len.buffer).setUint32(0, mj.length);
  const { ct, enc: encap } = await suite.seal({ recipientPublicKey, info: BOX_INFO }, concat(len, mj, content));
  return concat(new Uint8Array([BOX_VERSION]), encap, ct);
}

/**
 * privateKey may be (and in this app is) NON-extractable: hpke-js only feeds it
 * to ECDH deriveBits. Passing the pair means it never needs to re-derive the
 * public key from the private one (which would require exporting it).
 */
export async function open(privateKey, recipientPub, box) {
  box = new Uint8Array(box);
  if (box[0] === 1) return openV1(privateKey, recipientPub, box);
  if (box[0] !== BOX_VERSION) throw new Error(`unsupported box version ${box[0]}`);
  const publicKey = await suite.kem.deserializePublicKey(recipientPub);
  const pt = new Uint8Array(await suite.open(
    { recipientKey: { privateKey, publicKey }, enc: box.slice(1, 66), info: BOX_INFO }, box.slice(66)));
  const n = new DataView(pt.buffer).getUint32(0);
  return { meta: JSON.parse(dec.decode(pt.slice(4, 4 + n))), content: pt.slice(4 + n) };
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

// ---- device cache: the non-extractable private key, in IndexedDB ----
// Structured clone keeps CryptoKey objects intact, and extractable:false holds:
// script on this origin can *use* the key but can never read its bytes.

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
    t.onerror = () => rej(t.error);
  });
}
export const cache = {
  put: (user, v) => tx("readwrite", (s) => s.put(v, user)),
  get: (user) => tx("readonly", (s) => s.get(user)),
  del: (user) => tx("readwrite", (s) => s.delete(user)),
};
