// PRF playground: the WebAuthn PRF computation with a simulated authenticator.
//   input  = SHA-256("WebAuthn PRF" || 0x00 || salt)        (done by the browser)
//   output = HMAC-SHA-256(credential secret, input)        (done by the authenticator)
const enc = new TextEncoder();
const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
const secret = () => crypto.subtle.importKey("raw", crypto.getRandomValues(new Uint8Array(32)), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
const keys = { A: await secret(), B: await secret() };
let current = "A";
const seen = new Map();

async function prf(key, saltText) {
  const salt = new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(saltText)));
  const input = new Uint8Array([...enc.encode("WebAuthn PRF"), 0, ...salt]);
  return hex(await crypto.subtle.sign("HMAC", key, await crypto.subtle.digest("SHA-256", input)));
}

async function evaluate() {
  const salt = document.getElementById("salt").value;
  const out = await prf(keys[current], salt);
  document.getElementById("out").textContent = out;
  const prior = seen.get(out);
  seen.set(out, true);
  const li = document.createElement("li");
  const span = (text, cls = "") => Object.assign(document.createElement("span"), { textContent: text, className: cls });
  li.append(span(`Passkey ${current}`), span(salt.length > 28 ? salt.slice(0, 27) + "…" : salt),
    span(`${out.slice(0, 16)}…${prior ? " same as before" : ""}`, prior ? "same" : ""));
  document.getElementById("hist").prepend(li);
}

document.querySelectorAll(".seg button").forEach((b) => b.addEventListener("click", () => {
  current = b.dataset.k;
  document.querySelectorAll(".seg button").forEach((x) => x.classList.toggle("on", x === b));
  evaluate();
}));
document.getElementById("eval").addEventListener("click", evaluate);
document.getElementById("salt").addEventListener("keydown", (e) => e.key === "Enter" && evaluate());
