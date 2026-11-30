// Which passkey provider holds a passkey, from its AAGUID. Taken from the
// community list at github.com/passkeydeveloper/passkey-authenticator-aaguids
// (checked Nov 2026). `family` groups providers that share an account, so
// "two passkeys" in Apple Passwords and on an iPhone don't count as two ways in.
const PROVIDERS = {
  "fbfc3007-154e-4ecc-8c0b-6e020557d7bd": ["Apple Passwords", "apple"],
  "dd4ec289-e01d-41c9-bb89-70fa845d4bf2": ["iCloud Keychain (Managed)", "apple"],
  "ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4": ["Google Password Manager", "google"],
  "adce0002-35bc-c60a-648b-0b25f1f05503": ["Chrome profile (this Mac only)", "chrome-local"],
  "b5397666-4885-aa6b-cebf-e52262a439a2": ["Chromium", "google"],
  "08987058-cadc-4b81-b6e1-30de50dcbe96": ["Windows Hello", "microsoft"],
  "9ddd1817-af5a-4672-a2b9-3e3dd95000a9": ["Windows Hello", "microsoft"],
  "6028b017-b1d4-4c02-b4b3-afcdafc96bb2": ["Windows Hello", "microsoft"],
  "d3452668-01fd-4c12-926c-83a4204853aa": ["Microsoft Password Manager", "microsoft"],
  "771b48fd-d3d4-4f74-9232-fc157ab0507a": ["Edge on Mac", "microsoft"],
  "bada5566-a7aa-401f-bd96-45619a55120d": ["1Password", "1password"],
  "d548826e-79b4-db40-a3d8-11116f7e8349": ["Bitwarden", "bitwarden"],
  "531126d6-e717-415c-9320-3d9aa6981239": ["Dashlane", "dashlane"],
  "50726f74-6f6e-5061-7373-50726f746f6e": ["Proton Pass", "proton"],
  "b84e4048-15dc-4dd0-8640-f4f60813c8af": ["NordPass", "nordpass"],
  "0ea242b4-43c4-4a1b-8b17-dd6d0b6baec6": ["Keeper", "keeper"],
  "f3809540-7f14-49c1-a8b3-8f813b225541": ["Enpass", "enpass"],
  "fdb141b2-5d84-443e-8a35-4698c205a502": ["KeePassXC", "keepassxc"],
  "53414d53-554e-4700-0000-000000000000": ["Samsung Pass", "samsung"],
};

/** AAGUID bytes (base64url from the server) -> "xxxxxxxx-xxxx-…". */
function uuid(b64) {
  const bin = atob(b64.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(b64.length / 4) * 4, "="));
  const hex = [...bin].map((c) => c.charCodeAt(0).toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

/**
 * { name, family } for a credential from /api/me. Unknown authenticators that
 * don't sync are almost always hardware security keys, which are independent
 * of any cloud account, so each one is its own family.
 */
export function provider(cred) {
  const id = cred.aaguid ? uuid(cred.aaguid) : "";
  const known = PROVIDERS[id];
  if (known) return { name: known[0], family: known[1] };
  if (!cred.synced) return { name: "security key or device", family: `device:${cred.id}` };
  return { name: "password manager", family: `unknown:${id}` };
}

/** How many independent ways back in the passkeys give. */
export function independence(creds) {
  const families = new Set(creds.filter((c) => c.hasSlot).map((c) => provider(c).family));
  return families.size;
}
