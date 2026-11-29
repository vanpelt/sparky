// The tab's half of CLI <-> browser pairing. The protocol is documented in
// pair.go; the two must agree byte for byte (seal_test.go checks they do).
import { b64u } from "./crypto.js";

const subtle = crypto.subtle;
const enc = new TextEncoder();
const dec = new TextDecoder();
const concat = (...a) => {
  const out = new Uint8Array(a.reduce((n, x) => n + x.length, 0));
  let i = 0;
  for (const x of a) { out.set(x, i); i += x.length; }
  return out;
};

/** Parse "#pair=<id>.<secret>.<cliPub>". Returns null when it isn't a pairing link. */
export function parseLink(hash) {
  const m = /^#pair=([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)$/.exec(hash);
  if (!m) return null;
  try {
    const secret = b64u.decode(m[2]);
    const cliPub = b64u.decode(m[3]);
    if (secret.length !== 32 || cliPub.length !== 65) return null;
    return { id: m[1], secret, cliPub };
  } catch { return null; } // a mangled link is just not a pairing link
}

/** th, then HKDF(ECDH, salt = secret, info = th) -> CLI->tab key, tab->CLI key, confirm key. */
export async function deriveKeys(id, secret, cliPub, tabPub, shared) {
  const th = new Uint8Array(await subtle.digest("SHA-256",
    concat(enc.encode("prfect/v1/pair"), [0], enc.encode(id), [0], cliPub, tabPub)));
  const ikm = await subtle.importKey("raw", shared, "HKDF", false, ["deriveBits"]);
  const okm = new Uint8Array(await subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: secret, info: th }, ikm, 96 * 8));
  const aes = (raw, use) => subtle.importKey("raw", raw, "AES-GCM", false, [use]);
  const mac = await subtle.importKey("raw", okm.slice(64), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return {
    th,
    fromCli: await aes(okm.slice(0, 32), "decrypt"),
    toCli: await aes(okm.slice(32, 64), "encrypt"),
    proof: new Uint8Array(await subtle.sign("HMAC", mac, enc.encode("prfect/v1/pair/tab"))),
  };
}

const nonce = (n) => {
  const b = new Uint8Array(12);
  new DataView(b.buffer).setBigUint64(4, BigInt(n));
  return b;
};

export async function sealMsg(key, th, n, obj) {
  const ct = await subtle.encrypt({ name: "AES-GCM", iv: nonce(n), additionalData: th }, key, enc.encode(JSON.stringify(obj)));
  return { t: "msg", n, ct: b64u.encode(new Uint8Array(ct)) };
}

export async function openMsg(key, th, n, wire) {
  if (wire.t !== "msg" || (wire.n ?? 0) !== n) throw new Error(`pairing: unexpected message ${wire.t} #${wire.n} (want #${n})`);
  const pt = await subtle.decrypt({ name: "AES-GCM", iv: nonce(n), additionalData: th }, key, b64u.decode(wire.ct))
    .catch(() => { throw new Error("pairing message failed to authenticate"); });
  return JSON.parse(dec.decode(pt));
}

/**
 * One pairing, from the tab's side. Nothing is sent until connect(), which the
 * UI only calls after the user clicks.
 */
export class Pairing {
  constructor(link) {
    Object.assign(this, link);
    this.sendN = 0;
    this.recvN = 0;
    this.closed = false;
  }

  async post(body) {
    const r = await fetch(`/api/pair/${this.id}/tab`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || `relay: ${r.status}`);
  }

  async connect() {
    const kp = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
    const tabPub = new Uint8Array(await subtle.exportKey("raw", kp.publicKey));
    const cli = await subtle.importKey("raw", this.cliPub, { name: "ECDH", namedCurve: "P-256" }, false, []);
    const shared = new Uint8Array(await subtle.deriveBits({ name: "ECDH", public: cli }, kp.privateKey, 256));
    this.keys = await deriveKeys(this.id, this.secret, this.cliPub, tabPub, shared);
    await this.post({ t: "hello", pub: b64u.encode(tabPub), mac: b64u.encode(this.keys.proof) });
  }

  /** Refuse without connecting. Unauthenticated, but all it can do is end things. */
  decline() { return this.post({ t: "decline" }).catch(() => {}).finally(() => this.end()); }

  async send(obj) {
    await this.post(await sealMsg(this.keys.toCli, this.keys.th, this.sendN++, obj));
  }

  /** Yields decrypted messages from the CLI until either side ends the pairing. */
  async *messages() {
    while (!this.closed) {
      const r = await fetch(`/api/pair/${this.id}/tab`);
      if (!r.ok) { this.closed = true; return; }
      const { messages, closed } = await r.json();
      for (const w of messages) yield await openMsg(this.keys.fromCli, this.keys.th, this.recvN++, w);
      if (closed && !messages.length) { this.closed = true; return; }
    }
  }

  async grant(blob) {
    const r = await fetch(`/api/pair/${this.id}/grant`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ blob }) });
    if (!r.ok) throw new Error((await r.json()).error);
  }

  async end() {
    if (this.closed) return;
    this.closed = true;
    if (this.keys) await this.send({ type: "bye" }).catch(() => {});
    await fetch(`/api/pair/${this.id}/tab`, { method: "DELETE" }).catch(() => {});
  }
}
