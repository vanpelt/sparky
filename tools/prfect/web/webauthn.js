// WebAuthn plumbing with the PRF extension. The important rule here:
// PRF *results* never leave the browser. We send the server only what it
// needs to verify the ceremony.

import { b64u } from "./crypto.js";

async function api(path, body) {
  const r = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body ?? {}) });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || `${path}: ${r.status}`);
  return j;
}

/** PRF eval: first is the current salt; second, when present, an older one a slot may still use (rotation.go). */
function prfInput(ext) {
  const { first, second } = ext?.prf?.eval || {};
  if (!first) return {};
  return { prf: { eval: second ? { first: b64u.decode(first), second: b64u.decode(second) } : { first: b64u.decode(first) } } };
}

function creationOptions(o) {
  return {
    ...o,
    challenge: b64u.decode(o.challenge),
    user: { ...o.user, id: b64u.decode(o.user.id) },
    excludeCredentials: (o.excludeCredentials || []).map((c) => ({ ...c, id: b64u.decode(c.id) })),
    extensions: prfInput(o.extensions),
  };
}

function requestOptions(o) {
  return {
    ...o,
    challenge: b64u.decode(o.challenge),
    allowCredentials: (o.allowCredentials || []).map((c) => ({ ...c, id: b64u.decode(c.id) })),
    extensions: prfInput(o.extensions),
  };
}

/** PRF output as Uint8Array, or null. `enabled` tells us whether the authenticator supports it at all. */
function prfOf(cred) {
  const p = cred.getClientExtensionResults?.().prf;
  return { enabled: p?.enabled, first: p?.results?.first ? new Uint8Array(p.results.first) : null,
    second: p?.results?.second ? new Uint8Array(p.results.second) : null };
}

export const NO_PRF = "That passkey provider can't derive keys (no PRF support), so it can't unlock your vault. " +
  "Chrome's “Your Chrome profile” option is one of these. Use Google Password Manager, Apple Passwords, 1Password, Bitwarden, or a security key.";

/** Create a passkey. Signed out → new account; signed in → extra passkey for this account. */
export async function register({ username, label }) {
  const { ceremony, options } = await api("/api/register/begin", { username, label });
  const cred = await navigator.credentials.create({ publicKey: creationOptions(options.publicKey) });
  const prf = prfOf(cred);
  if (prf.enabled === false) {
    // The provider says it can't do PRF, so this passkey could never unlock the
    // vault. Don't register it, and ask the provider to forget it.
    signalGone(b64u.encode(new Uint8Array(cred.rawId)));
    throw new Error(NO_PRF);
  }
  const r = cred.response;
  const res = await api(`/api/register/finish?c=${ceremony}`, {
    id: cred.id, rawId: b64u.encode(cred.rawId), type: cred.type,
    authenticatorAttachment: cred.authenticatorAttachment,
    response: {
      clientDataJSON: b64u.encode(r.clientDataJSON),
      attestationObject: b64u.encode(r.attestationObject),
      transports: r.getTransports?.() || [],
    },
    clientExtensionResults: prf.enabled === undefined ? {} : { prf: { enabled: !!prf.enabled } },
  });
  return { ...res, prf };
}

/**
 * Sign in with a passkey and evaluate its PRF. With credentialId, the browser
 * goes straight to that passkey (used right after create() on platforms that
 * don't return PRF results at registration).
 */
export async function authenticate(credentialId, { username, mediation, signal } = {}) {
  const { ceremony, options, prfSaltVersion } = await api("/api/login/begin", credentialId ? { credentialId } : username ? { username } : {});
  const cred = await navigator.credentials.get({ publicKey: requestOptions(options.publicKey), mediation, signal });
  const prf = prfOf(cred);
  const r = cred.response;
  const res = await api(`/api/login/finish?c=${ceremony}`, {
    id: cred.id, rawId: b64u.encode(cred.rawId), type: cred.type,
    authenticatorAttachment: cred.authenticatorAttachment,
    response: {
      clientDataJSON: b64u.encode(r.clientDataJSON),
      authenticatorData: b64u.encode(r.authenticatorData),
      signature: b64u.encode(r.signature),
      userHandle: r.userHandle ? b64u.encode(r.userHandle) : undefined,
    },
    clientExtensionResults: {}, // deliberately empty: the PRF output is the key
  });
  // prfSecond: the output for the older salt, if one was asked for; prfSaltVersion: the version of prf (first).
  return { ...res, prf: prf.first, prfSecond: prf.second, prfSaltVersion };
}

/** Passkey autofill: the browser offers saved passkeys in the username field. */
export async function conditionalAvailable() {
  return !!(await PublicKeyCredential?.isConditionalMediationAvailable?.().catch(() => false));
}

export async function capabilities() {
  const out = { webauthn: !!window.PublicKeyCredential, prf: "unknown", platform: false };
  if (!out.webauthn) return out;
  try {
    out.platform = await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
    const caps = await PublicKeyCredential.getClientCapabilities?.();
    if (caps && "extension:prf" in caps) out.prf = caps["extension:prf"] ? "yes" : "no";
  } catch {}
  return out;
}

/** Ask the passkey provider to forget a credential we deleted server-side (where supported). */
export function signalGone(credentialId) {
  try {
    PublicKeyCredential.signalUnknownCredential?.({ rpId: location.hostname, credentialId });
  } catch {}
}
