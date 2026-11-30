// The tab's half of CLI <-> browser pairing. The protocol is documented in
// pair.go; the two must agree byte for byte (pair_test.go checks they do).
import { b64u, verifyDevice } from "./crypto.js";

const subtle = crypto.subtle;
const enc = new TextEncoder();
const dec = new TextDecoder();
const concat = (...a) => {
  const out = new Uint8Array(a.reduce((n, x) => n + x.length, 0));
  let i = 0;
  for (const x of a) { out.set(x, i); i += x.length; }
  return out;
};
const ecdh = (raw) => subtle.importKey("raw", raw, { name: "ECDH", namedCurve: "P-256" }, false, []);

/**
 * Parse "#enroll=<id>.<fingerprint>[.<secret>]" from `prfect login`. The
 * secret never reaches the server (it's in the #fragment): the tab MACs the
 * account key with it, so the device pins the key this vault holds (login.go).
 */
export function parseEnrollLink(hash) {
  const m = /^#enroll=([A-Za-z0-9_-]{16,64})\.([0-9a-f]{20})(?:\.([A-Za-z0-9_-]{22}))?$/.exec(hash);
  return m ? { id: m[1], fingerprint: m[2], secret: m[3] || null } : null;
}

/** The CLI's ephemeral key must be signed by the (MAC-checked) device key. */
export async function verifyCliKey(device, cliPub, sig) {
  const key = await subtle.importKey("raw", device.pub, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  const msg = concat(enc.encode(`prfect/v2/pair-cli\0${device.id}\0`), cliPub);
  return subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, sig, msg);
}

/** th, then HKDF(ECDH(t, c) || ECDH(a, c), info = th) -> CLI->tab, tab->CLI, confirm. */
export async function deriveKeys(id, devicePub, cliPub, tabPub, accountPub, ephemeral, statik) {
  const th = new Uint8Array(await subtle.digest("SHA-256",
    concat(enc.encode("prfect/v2/pair"), [0], enc.encode(id), [0], devicePub, cliPub, tabPub, accountPub)));
  const ikm = await subtle.importKey("raw", concat(ephemeral, statik), "HKDF", false, ["deriveBits"]);
  const okm = new Uint8Array(await subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(), info: th }, ikm, 96 * 8));
  const aes = (raw, use) => subtle.importKey("raw", raw, "AES-GCM", false, [use]);
  const mac = await subtle.importKey("raw", okm.slice(64), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return {
    th,
    fromCli: await aes(okm.slice(0, 32), "decrypt"),
    toCli: await aes(okm.slice(32, 64), "encrypt"),
    proof: new Uint8Array(await subtle.sign("HMAC", mac, enc.encode("prfect/v2/pair/tab"))),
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

/** Turn an /api/pair/incoming entry's base64 fields into bytes. */
export function decodeIncoming(x) {
  return { ...x, cliPub: b64u.decode(x.cliPub), sig: b64u.decode(x.sig), pinned: x.pinned ? b64u.decode(x.pinned) : null,
    device: { ...x.device, pub: b64u.decode(x.device.pub), mac: b64u.decode(x.device.mac) } };
}

/**
 * Check an incoming pairing before touching it: the device record must carry
 * our MAC, and the CLI's ephemeral key must be signed by that device.
 */
export async function verifyIncoming(macKey, x) {
  if (!(await verifyDevice(macKey, x.device))) return "device record wasn't approved from this vault (MAC mismatch)";
  if (!(await verifyCliKey(x.device, x.cliPub, x.sig))) return "the CLI's key isn't signed by the device";
  return null;
}

/** One pairing, from the tab's side, for a verified incoming entry. */
export class Pairing {
  constructor(incoming, account) {
    Object.assign(this, incoming);
    this.account = account; // { priv (non-extractable ECDH), pub (raw) }
    this.sendN = 0;
    this.recvN = 0;
    this.closed = false;
  }

  async call(method, path, body) {
    const r = await fetch(`/api/pair/${this.id}/${path}`, {
      method, headers: body ? { "Content-Type": "application/json" } : {}, body: body && JSON.stringify(body),
    });
    if (!r.ok) throw Object.assign(new Error((await r.json().catch(() => ({}))).error || `relay: ${r.status}`), { status: r.status });
    return r.json();
  }

  /** Claim it (first tab wins), then answer with a hello only the account key can produce. */
  async connect() {
    await this.call("POST", "claim");
    const kp = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
    const tabPub = new Uint8Array(await subtle.exportKey("raw", kp.publicKey));
    const cli = await ecdh(this.cliPub);
    const ephemeral = new Uint8Array(await subtle.deriveBits({ name: "ECDH", public: cli }, kp.privateKey, 256));
    const statik = new Uint8Array(await subtle.deriveBits({ name: "ECDH", public: cli }, this.account.priv, 256));
    this.keys = await deriveKeys(this.id, this.device.pub, this.cliPub, tabPub, this.account.pub, ephemeral, statik);
    // caps: "pin", this tab answers {type:"pin"} with the current key and the device's rotation hand-off key (pair.go confirmPin).
    await this.call("POST", "tab", { t: "hello", pub: b64u.encode(tabPub), mac: b64u.encode(this.keys.proof), caps: ["pin"] });
  }

  async send(obj) {
    await this.call("POST", "tab", await sealMsg(this.keys.toCli, this.keys.th, this.sendN++, obj));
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

  grant(blob) { return this.call("POST", "grant", { blob }); }

  async end() {
    if (this.closed) return;
    this.closed = true;
    if (this.keys) await this.send({ type: "bye" }).catch(() => {});
    await fetch(`/api/pair/${this.id}/tab`, { method: "DELETE" }).catch(() => {});
  }
}
