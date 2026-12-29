// The tab's half of CLI <-> browser pairing. The protocol is documented in
// pair.go; the two must agree byte for byte (pair_test.go checks they do).
import { b64u, verifyDevice, SUITES } from "./crypto.js";

const subtle = crypto.subtle;
const enc = new TextEncoder();
const dec = new TextDecoder();
const concat = (...a) => {
  const out = new Uint8Array(a.reduce((n, x) => n + x.length, 0));
  let i = 0;
  for (const x of a) { out.set(x, i); i += x.length; }
  return out;
};
/** "Safari", "Chrome", …: what the terminal calls this tab's browser. */
export function browserName(ua = navigator.userAgent) {
  for (const [re, name] of [[/Edg\//, "Edge"], [/OPR\//, "Opera"], [/Firefox\//, "Firefox"], [/Chrome\//, "Chrome"], [/Safari\//, "Safari"]]) {
    if (re.test(ua)) return name;
  }
  return "your browser";
}

const ecdh = (raw) => subtle.importKey("raw", raw, { name: "ECDH", namedCurve: "P-256" }, false, []);

// The post-quantum halves: HPKE base mode with X-Wing, used only for its
// exporter secret (RFC 9180 section 5.3), as pqEncap/pqDecap in pair.go do.
const XW = () => SUITES[3];
const EXPORT_CTX = enc.encode("prfect/v3/pair");
const INFO_ACCOUNT = enc.encode("prfect/v3/pair/account");
const INFO_EPHEMERAL = enc.encode("prfect/v3/pair/ephemeral");

/** Encapsulate to an X-Wing public key: { enc, secret }. */
export async function pqEncap(pub, info) {
  const cs = XW().cs;
  const ctx = await cs.createSenderContext({ recipientPublicKey: await cs.kem.deserializePublicKey(pub), info });
  return { enc: new Uint8Array(ctx.enc), secret: new Uint8Array(await ctx.export(EXPORT_CTX, 32)) };
}

/** Decapsulate with an X-Wing private key (the keyring's), given its public half. */
export async function pqDecap(privateKey, pub, encap, info) {
  const cs = XW().cs;
  if (encap.length !== XW().encLen) throw new Error("pairing: malformed post-quantum encapsulation");
  const ctx = await cs.createRecipientContext({ recipientKey: { privateKey, publicKey: await cs.kem.deserializePublicKey(pub) }, enc: encap, info });
  return new Uint8Array(await ctx.export(EXPORT_CTX, 32));
}

/**
 * Parse "#enroll=<id>.<fingerprint>[.<secret>[.<storage>]]" from `prfect
 * login`. The secret never reaches the server (it's in the #fragment): the
 * tab MACs the account key with it, so the device pins the key this vault
 * holds (login.go). The storage is there for a remote key only, so the
 * server can't relabel one as a device key.
 */
export function parseEnrollLink(hash) {
  const m = /^#enroll=([A-Za-z0-9_-]{16,64})\.([0-9a-f]{20})(?:\.([A-Za-z0-9_-]{22})(?:\.(secure-enclave-remote|file-broker))?)?$/.exec(hash);
  return m ? { id: m[1], fingerprint: m[2], secret: m[3] || null, storage: m[4] || null } : null;
}

/**
 * An approver key (approver.go) is vouched for by its machine's device key:
 * a signature over "prfect/v3/approver\0<device id>\0" and the key. The
 * device record must carry this vault's MAC.
 */
export async function verifyApproverCert(macKey, record, approverPub, cert) {
  const device = { ...record, pub: b64u.decode(record.pub), mac: b64u.decode(record.mac) };
  if (!(await verifyDevice(macKey, device))) return false;
  const p384 = device.pub.length === 97;
  const key = await subtle.importKey("raw", device.pub, { name: "ECDSA", namedCurve: p384 ? "P-384" : "P-256" }, false, ["verify"]);
  const msg = concat(enc.encode(`prfect/v3/approver\0${device.id}\0`), approverPub);
  try { return await subtle.verify({ name: "ECDSA", hash: p384 ? "SHA-384" : "SHA-256" }, key, cert, msg); } catch { return false; }
}

/**
 * The CLI's ephemeral keys and its encapsulation must be signed by the
 * (MAC-checked) device key: P-256 with SHA-256 from the Secure Enclave, or
 * P-384 with SHA-384 from a software key file (devices.go).
 */
export async function verifyCliKey(device, cliPub, cliPQ, cliPQEnc, sig) {
  const p384 = device.pub.length === 97;
  const key = await subtle.importKey("raw", device.pub, { name: "ECDSA", namedCurve: p384 ? "P-384" : "P-256" }, false, ["verify"]);
  const msg = concat(enc.encode(`prfect/v3/pair-cli\0${device.id}\0`), cliPub, cliPQ, cliPQEnc);
  return subtle.verify({ name: "ECDSA", hash: p384 ? "SHA-384" : "SHA-256" }, key, sig, msg);
}

/**
 * th, then HKDF(ECDH(t, c) || ECDH(a, c) || sE || sQ, info = th) -> CLI->tab,
 * tab->CLI, confirm. t is the transcript (derivePairKeys in pair.go): { id,
 * devicePub, cliPub, tabPub, account, cliPQ, accountPQ, acctEnc, ephEnc }.
 */
export async function deriveKeys(t, { ephemeral, statik, pqEphemeral, pqAccount }) {
  const th = new Uint8Array(await subtle.digest("SHA-256",
    concat(enc.encode("prfect/v3/pair"), [0], enc.encode(t.id), [0], t.devicePub, t.cliPub, t.tabPub, t.account,
      t.cliPQ, t.accountPQ, t.acctEnc, t.ephEnc)));
  const parts = [ephemeral, statik, pqEphemeral, pqAccount];
  if (parts.some((p) => p?.length !== 32)) throw new Error("pairing: a shared secret is missing");
  const ikm = await subtle.importKey("raw", concat(...parts), "HKDF", false, ["deriveBits"]);
  const okm = new Uint8Array(await subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(), info: th }, ikm, 96 * 8));
  const aes = (raw, use) => subtle.importKey("raw", raw, "AES-GCM", false, [use]);
  const mac = await subtle.importKey("raw", okm.slice(64), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return {
    th,
    fromCli: await aes(okm.slice(0, 32), "decrypt"),
    toCli: await aes(okm.slice(32, 64), "encrypt"),
    proof: new Uint8Array(await subtle.sign("HMAC", mac, enc.encode("prfect/v3/pair/tab"))),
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
  const opt = (v) => (v ? b64u.decode(v) : null);
  return { ...x, cliPub: b64u.decode(x.cliPub), cliPQ: opt(x.cliPQ), cliPQEnc: opt(x.cliPQEnc), sig: b64u.decode(x.sig),
    pinned: opt(x.pinned), pinnedPQ: opt(x.pinnedPQ),
    device: { ...x.device, pub: b64u.decode(x.device.pub), mac: b64u.decode(x.device.mac) } };
}

/**
 * Check an incoming pairing before touching it: the device record must carry
 * our MAC, and the CLI's ephemeral key must be signed by that device.
 */
export async function verifyIncoming(macKey, x) {
  if (!(await verifyDevice(macKey, x.device))) return "device record wasn't approved from this vault (MAC mismatch)";
  if (x.cliPQ?.length !== XW().pubLen || x.cliPQEnc?.length !== XW().encLen) return "the CLI is too old for the post-quantum handshake (prfect upgrade)";
  if (!(await verifyCliKey(x.device, x.cliPub, x.cliPQ, x.cliPQEnc, x.sig))) return "the CLI's keys aren't signed by the device";
  return null;
}

/** One pairing, from the tab's side, for a verified incoming entry. */
export class Pairing {
  constructor(incoming, account) {
    Object.assign(this, incoming);
    this.account = account; // { priv (non-extractable ECDH), pub (raw), pqPriv (X-Wing), pqPub (raw) }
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

  /**
   * Claim it, then answer with a hello only the account's two private keys can
   * produce. The server lets the tab used last claim first (relay.go): any
   * other waits out the grace and tries once more.
   */
  async connect(tab) {
    const claim = () => this.call("POST", `claim?tab=${encodeURIComponent(tab || "")}`);
    try { await claim(); }
    catch (e) {
      if (e.status !== 425) throw e;
      await new Promise((r) => setTimeout(r, 4500));
      await claim();
    }
    const kp = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
    const tabPub = new Uint8Array(await subtle.exportKey("raw", kp.publicKey));
    const cli = await ecdh(this.cliPub);
    const ephemeral = new Uint8Array(await subtle.deriveBits({ name: "ECDH", public: cli }, kp.privateKey, 256));
    const statik = new Uint8Array(await subtle.deriveBits({ name: "ECDH", public: cli }, this.account.priv, 256));
    const eph = await pqEncap(this.cliPQ, INFO_EPHEMERAL);
    const pqAccount = await pqDecap(this.account.pqPriv, this.account.pqPub, this.cliPQEnc, INFO_ACCOUNT);
    this.keys = await deriveKeys(
      { id: this.id, devicePub: this.device.pub, cliPub: this.cliPub, tabPub, account: this.account.pub,
        cliPQ: this.cliPQ, accountPQ: this.account.pqPub, acctEnc: this.cliPQEnc, ephEnc: eph.enc },
      { ephemeral, statik, pqEphemeral: eph.secret, pqAccount });
    // caps: "pin", this tab answers {type:"pin"} with the current key and the device's rotation hand-off key (pair.go confirmPin).
    // browser: which browser this tab is in, so the terminal can say where to look. A hint only, like caps.
    await this.call("POST", "tab", { t: "hello", pub: b64u.encode(tabPub), pqEnc: b64u.encode(eph.enc), mac: b64u.encode(this.keys.proof), caps: ["pin"], browser: browserName() });
  }

  /** Claim it and say no, so the CLI stops waiting and shows why. */
  async decline(reason, tab) {
    try { await this.call("POST", `claim?tab=${encodeURIComponent(tab || "")}`); }
    catch (e) { if (e.status !== 425) throw e; return; } // the tab used last will answer it

    await this.call("POST", "tab", { t: "decline", reason });
    this.closed = true;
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
