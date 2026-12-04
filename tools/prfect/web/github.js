// GitHub Apps in the tab (github.go, docs/REX.md): the App's private key is
// imported as a non-extractable WebCrypto key, and only ever signs short App
// JWTs. Nothing here talks to GitHub: the tab's CSP allows our own server
// only, so the device trades the JWT for a repository-scoped token.
import { b64u } from "./crypto.js";

const enc = new TextEncoder();
const ALG = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };

/** Imports an App's PKCS #8 key (standard base64) so that it can sign and never be read back. */
export function importAppKey(b64) {
  const der = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  try {
    return crypto.subtle.importKey("pkcs8", der, ALG, false, ["sign"]);
  } finally {
    der.fill(0);
  }
}

/** A GitHub App JWT that lives 60 seconds (backdated 30 for clock drift): just long enough to mint one token. */
export async function appJWT(key, iss, now = Math.floor(Date.now() / 1000)) {
  const part = (o) => b64u.encode(enc.encode(JSON.stringify(o)));
  const data = `${part({ alg: "RS256", typ: "JWT" })}.${part({ iat: now - 30, exp: now + 60, iss: String(iss) })}`;
  const sig = await crypto.subtle.sign(ALG, key, enc.encode(data));
  return `${data}.${b64u.encode(new Uint8Array(sig))}`;
}

/** Permissions as words: "contents: write · pull requests: write". */
export function permsText(perms) {
  return Object.entries(perms || {}).filter(([k]) => k !== "metadata").sort()
    .map(([k, v]) => `${k.replace(/_/g, " ")}: ${v}`).join(" · ");
}
