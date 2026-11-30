// Minimal tar (POSIX ustar + PAX long paths) plus gzip, enough for sealing
// folders as .tar.gz (gzip via the browser's built-in CompressionStream).
// Must interoperate with Go's archive/tar (folder.go); seal_test.go checks
// both directions.

const enc = new TextEncoder();
const dec = new TextDecoder();
const BLOCK = 512;

function octal(buf, off, len, n) {
  const s = n.toString(8).padStart(len - 1, "0");
  buf.set(enc.encode(s), off); // NUL-terminated by the zero-filled buffer
}

function header(name, size, mtime, type = "0", prefix = "") {
  const h = new Uint8Array(BLOCK);
  h.set(enc.encode(name).slice(0, 100), 0);
  octal(h, 100, 8, 0o644);
  octal(h, 108, 8, 0);
  octal(h, 116, 8, 0);
  octal(h, 124, 12, size);
  octal(h, 136, 12, Math.floor(mtime));
  h.fill(0x20, 148, 156); // checksum field counts as spaces
  h[156] = type.charCodeAt(0);
  h.set(enc.encode("ustar\0" + "00"), 257);
  h.set(enc.encode(prefix).slice(0, 155), 345);
  let sum = 0;
  for (const b of h) sum += b;
  octal(h, 148, 7, sum); // six digits, NUL, space
  h[154] = 0;
  h[155] = 0x20;
  return h;
}

const pad = (n) => (BLOCK - (n % BLOCK)) % BLOCK;

/** PAX record "<len> path=<p>\n", where <len> counts itself. */
function paxRecord(key, value) {
  const body = enc.encode(` ${key}=${value}\n`).length;
  let len = body + 1;
  while (String(len).length + body !== len) len = String(len).length + body;
  return enc.encode(`${len} ${key}=${value}\n`);
}

/** files: [{ path, data: Uint8Array, mtime? (seconds) }] -> Uint8Array */
export function writeTar(files) {
  const parts = [];
  for (const f of files) {
    const mtime = f.mtime ?? Date.now() / 1000;
    const bytes = enc.encode(f.path);
    if (bytes.length > 100) {
      // Long path: a PAX extended header carries the full name.
      const rec = paxRecord("path", f.path);
      parts.push(header("PaxHeaders/" + f.path.slice(-80), rec.length, mtime, "x"), rec, new Uint8Array(pad(rec.length)));
    }
    parts.push(header(f.path, f.data.length, mtime), f.data, new Uint8Array(pad(f.data.length)));
  }
  parts.push(new Uint8Array(BLOCK * 2));
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

const str = (b) => dec.decode(b.subarray(0, b.indexOf(0) < 0 ? b.length : b.indexOf(0)));
const num = (b) => parseInt(str(b).trim() || "0", 8);

/** Uint8Array -> [{ path, data, mtime }] (regular files only). */
export function readTar(buf) {
  const out = [];
  let off = 0;
  let pax = {};
  while (off + BLOCK <= buf.length) {
    const h = buf.subarray(off, off + BLOCK);
    if (h.every((b) => b === 0)) break;
    const size = num(h.subarray(124, 136));
    const type = String.fromCharCode(h[156] || 0x30);
    const body = buf.subarray(off + BLOCK, off + BLOCK + size);
    off += BLOCK + size + pad(size);
    if (type === "x") {
      for (const line of dec.decode(body).split("\n")) {
        const m = /^\d+ ([^=]+)=(.*)$/.exec(line);
        if (m) pax[m[1]] = m[2];
      }
      continue;
    }
    if (type === "g") continue;
    if (type === "0" || type === "\0") {
      const prefix = str(h.subarray(345, 500));
      const name = pax.path || (prefix ? `${prefix}/` : "") + str(h.subarray(0, 100));
      out.push({ path: name, data: body.slice(), mtime: Number(pax.mtime) || num(h.subarray(136, 148)) });
    }
    pax = {};
  }
  return out;
}

async function pipe(data, stream, limit = Infinity) {
  const reader = new Blob([data]).stream().pipeThrough(stream).getReader();
  const chunks = [];
  let n = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    n += value.length;
    if (n > limit) { reader.cancel(); throw new Error("folder expands past the safety limit"); }
    chunks.push(value);
  }
  const out = new Uint8Array(n);
  let o = 0;
  for (const c of chunks) { out.set(c, o); o += c.length; }
  return out;
}

/** writeTar, gzipped. */
export const writeTarGz = (files) => pipe(writeTar(files), new CompressionStream("gzip"));

// A small gzip can expand enormously (a "gzip bomb"); anyone with an upload
// token can seal a folder into your vault, so cap what one may expand to.
export const MAX_EXPAND = 1 << 30;

/** readTar for .tar or .tar.gz (detected by the gzip magic bytes). */
export async function readTarAny(buf) {
  if (buf[0] === 0x1f && buf[1] === 0x8b) buf = await pipe(buf, new DecompressionStream("gzip"), MAX_EXPAND);
  return readTar(buf);
}
