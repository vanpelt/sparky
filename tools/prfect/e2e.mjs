// End-to-end test of the real UI: headless Chrome + a PRF-capable virtual authenticator.
//   go build -o /tmp/prfect . && node e2e.mjs /tmp/prfect
// Starts its own server (temp DB, :8799) and Chrome (:9333), and cleans up after.
import { execFileSync, spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
const ORIGIN = "http://localhost:8799";
const BIN = process.argv[2];
if (!BIN) { console.error("usage: node e2e.mjs path/to/prfect-binary"); process.exit(2); }
const CHROME = process.env.CHROME || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const tmp = mkdtempSync(join(tmpdir(), "prfect-e2e-"));
const procs = [
  spawn(BIN, ["serve", "-addr", ":8799", "-db", join(tmp, "e2e.db")], { stdio: "ignore" }),
  spawn(CHROME, ["--headless=new", "--remote-debugging-port=9333", `--user-data-dir=${join(tmp, "chrome")}`, "--no-first-run", "about:blank"], { stdio: "ignore" }),
];
const cleanup = () => { procs.forEach((p) => p.kill()); try { rmSync(tmp, { recursive: true, force: true }); } catch {} };
process.on("exit", cleanup);
for (let i = 0; ; i++) {
  try { await fetch("http://localhost:9333/json/version"); await fetch(ORIGIN); break; }
  catch { if (i > 50) throw new Error("server/chrome didn't start"); await new Promise((r) => setTimeout(r, 200)); }
}
const tab = await (await fetch(`http://localhost:9333/json/new?${ORIGIN}`, { method: "PUT" })).json();
const ws = new WebSocket(tab.webSocketDebuggerUrl);
await new Promise((r) => (ws.onopen = r));
let id = 0;
const pending = new Map();
ws.onmessage = (m) => {
  const msg = JSON.parse(m.data);
  if (msg.id && pending.has(msg.id)) { pending.get(msg.id)(msg); pending.delete(msg.id); }
  if (msg.method === "Runtime.exceptionThrown") console.log("PAGE EXCEPTION", JSON.stringify(msg.params.exceptionDetails).slice(0, 400));
};
const cdp = (method, params = {}) => new Promise((res, rej) => {
  const i = ++id; pending.set(i, (m) => (m.error ? rej(new Error(method + ": " + m.error.message)) : res(m.result)));
  ws.send(JSON.stringify({ id: i, method, params }));
});
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const js = async (expr) => {
  const r = await cdp("Runtime.evaluate", { expression: expr, awaitPromise: true, returnByValue: true });
  if (r.exceptionDetails) throw new Error(JSON.stringify(r.exceptionDetails).slice(0, 300));
  return r.result.value;
};
const waitFor = async (expr, what, ms = 8000) => {
  for (let t = 0; t < ms; t += 100) { if (await js(expr).catch(() => false)) return; await sleep(100); }
  const toast = await js(`document.querySelector('#toast').textContent`);
  throw new Error(`timeout waiting for ${what}; toast=${toast}`);
};
const trace = () => js(`[...document.querySelectorAll('#trace li')].reverse().map(l=>l.textContent).join('\\n')`);
const ok = (cond, msg) => { if (!cond) throw new Error("FAIL: " + msg); console.log("  ✓", msg); };

await cdp("Runtime.enable");
await cdp("WebAuthn.enable");
const { authenticatorId } = await cdp("WebAuthn.addVirtualAuthenticator", { options: {
  protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true,
  hasUserVerification: true, isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true,
} });
await cdp("Page.navigate", { url: ORIGIN });
await waitFor(`!document.querySelector('#signed-out').hidden`, "signed-out view");
const how = await fetch(ORIGIN + "/how.html");
ok(how.ok && (await how.text()).includes("Your passkey is the key."), "How it works page is served");
console.log("1. create account");
await js(`document.querySelector('#username').value='alice'; document.querySelector('#form-create button').click()`);
await waitFor(`document.querySelector('#recovery-dialog').open`, "recovery dialog");
const code = await js(`document.querySelector('#rc-code').textContent`);
ok(/^[0-9A-Z]{4}(-[0-9A-Z]{4}){7}$/.test(code), `recovery code shown: ${code}`);
await js(`document.querySelector('#rc-ack').click(); document.querySelector('#rc-done').click()`);
await waitFor(`document.querySelector('#lock-pill').textContent==='unlocked'`, "unlocked");
ok(true, "unlocked after setup");
console.log((await trace()).split("\n").map((l) => "     " + l).join("\n"));

console.log("2. upload from browser + ingest from CLI");
await js(`(async()=>{const dt=new DataTransfer(); dt.items.add(new File(['secret browser note'],'note.txt',{type:'text/plain'}));
  document.querySelector('#drop').dispatchEvent(new DragEvent('drop',{dataTransfer:dt,bubbles:true}));})()`);
await waitFor(`document.querySelectorAll('#blobs li button.linkish').length===1`, "1 blob");
await js(`document.querySelector('#token-label').value='studio-mac'; document.querySelector('#form-token button').click()`);
await waitFor(`!document.querySelector('#token-out').hidden`, "token");
const cmd = await js(`document.querySelector('#token-cmd').textContent`);
const token = cmd.match(/-token (\S+)/)[1], pin = cmd.match(/-pin (\S+)/)[1];
const out = execFileSync(BIN, ["ingest", "-server", ORIGIN, "-token", token, "-pin", pin, new URL(import.meta.url).pathname], { encoding: "utf8", env: { ...process.env, HOME: join(tmp, "home") } });
ok(out.includes("sealed e2e.mjs"), "ingest CLI sealed a file: " + out.trim().split("\n").pop());
const bad = (() => { try { execFileSync(BIN, ["ingest", "-server", ORIGIN, "-token", token, "-pin", "deadbeef", "/etc/hosts"], { stdio: "pipe" }); return false; } catch (e) { return String(e.stderr).includes("REFUSING"); } })();
ok(bad, "ingest refuses a mismatched key pin");
await js(`document.querySelector('#btn-server-view').click()`);
await sleep(300);
const sv = await js(`document.querySelector('#server-view').textContent`);
ok(!sv.includes("secret browser note") && !sv.includes("note.txt"), "server view contains no plaintext or filenames");

console.log("3. decrypt both");
await js(`location.reload()`);
await waitFor(`document.querySelectorAll('#blobs li button.linkish').length===2`, "2 blobs");
ok(await js(`document.querySelector('#lock-pill').textContent`) === "unlocked · device cache", "after reload: unlocked from non-extractable IndexedDB key");
await js(`document.querySelectorAll('#blobs li button.linkish')[1].click()`);
await waitFor(`document.querySelector('#preview pre')?.textContent.includes('secret browser note')`, "decrypt browser note");
ok(true, "decrypted browser-sealed note");
await js(`document.querySelectorAll('#blobs li button.linkish')[0].click()`);
await waitFor(`document.querySelector('#preview pre')?.textContent.includes('PRF-capable virtual authenticator')`, "decrypt ingested file");
ok(true, "decrypted CLI-sealed file in the browser");
await js(`document.querySelector('#blobs li button.x').click()`);
await sleep(400);
ok(await js(`document.querySelectorAll('#blobs li button.linkish').length`) === 2, "a single click on × does not delete");

console.log("3b. prfect open: the CLI decrypts through this tab, never holding the key");
{
  const outDir = join(tmp, "opened");
  mkdirSync(outDir);
  const cli = spawn(BIN, ["open", "-server", ORIGIN, "-token", token, "-browser=false", "-dir", outDir, "1", "2", "99"]);
  let stdout = "", stderr = "";
  cli.stdout.on("data", (d) => (stdout += d));
  cli.stderr.on("data", (d) => (stderr += d));
  const exited = new Promise((r) => cli.on("exit", r));
  for (let i = 0; !/pair-url: \S+/.test(stderr); i++) { if (i > 50) throw new Error("no pairing link: " + stderr); await sleep(100); }
  const link = stderr.match(/pair-url: (\S+)/)[1];
  await js(`location.hash = ${JSON.stringify(new URL(link).hash)}`);
  await waitFor(`!document.querySelector('#pair-card').hidden && !!document.querySelector('#pair-connect')`, "pairing prompt");
  ok(await js(`location.hash`) === "", "pairing secret removed from the address bar");
  await js(`document.querySelector('#pair-connect').click()`);
  const button = (label) => `[...document.querySelectorAll('#pair-card li button')].find(b => b.textContent === ${JSON.stringify(label)})`;
  await waitFor(`!!${button("Allow")} && document.querySelector('#pair-card').textContent.includes('note.txt')`, "request #1");
  ok((await js(`document.querySelector('#pair-card').textContent`)).includes("prfect open 1 2 99"), "tab shows the CLI's command (and never its token)");
  if (process.env.E2E_SHOTS) { // E2E_SHOTS=dir node e2e.mjs … saves what the approval prompt looks like
    await cdp("Emulation.setDeviceMetricsOverride", { width: 1200, height: 900, deviceScaleFactor: 1, mobile: false });
    const { data } = await cdp("Page.captureScreenshot", { format: "png" });
    writeFileSync(join(process.env.E2E_SHOTS, "pair-request.png"), Buffer.from(data, "base64"));
  }
  await js(`${button("Allow")}.click()`);
  await waitFor(`!!${button("Deny")} && document.querySelector('#pair-card').textContent.includes('e2e.mjs')`, "request #2");
  await js(`${button("Deny")}.click()`);
  const code = await exited;
  ok(readFileSync(join(outDir, "note.txt"), "utf8") === "secret browser note", "CLI decrypted #1 with a one-box secret from the tab: " + stdout.trim());
  ok(code === 1 && stderr.includes("#2: denied in the browser") && stderr.includes("#99: denied in the browser: no such item"), "denied and missing items are refused");
  ok(!readdirSync(outDir).includes("e2e.mjs"), "nothing written for the denied item");
  await waitFor(`document.querySelector('#pair-card').hidden`, "pairing card closes when the CLI is done");
  ok(true, "pairing ends when the CLI exits");
}

console.log("4. add a second passkey (new authenticator = e.g. a YubiKey)");
// lock + unlock with passkey #1 so the master key is in memory, then make #2 the only one answering
await js(`document.querySelector('#btn-lock').click()`);
await waitFor(`document.querySelector('#lock-pill').textContent==='locked'`, "locked");
ok(await js(`document.querySelector('#preview').hidden && !document.querySelector('#preview').textContent`), "Lock removes decrypted plaintext from the page");
await js(`document.querySelector('#btn-unlock').click()`);
await waitFor(`document.querySelector('#lock-pill').textContent==='unlocked'`, "unlocked w/ AMK in memory");
const second = await cdp("WebAuthn.addVirtualAuthenticator", { options: {
  protocol: "ctap2", ctap2Version: "ctap2_1", transport: "usb", hasResidentKey: true,
  hasUserVerification: true, isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true,
} });
await cdp("WebAuthn.setAutomaticPresenceSimulation", { authenticatorId, enabled: false });
await js(`document.querySelector('#addkey-label').value='yubikey'; document.querySelector('#form-addkey button').click()`);
await waitFor(`[...document.querySelectorAll('#creds li')].filter(l=>l.textContent.includes('holds a key slot')).length===2`, "2 slots", 10000);
ok(true, "two passkeys, both holding key slots");

console.log("5. sign out, sign in with ONLY the second passkey");
await js(`document.querySelector('#btn-signout').click()`);
await waitFor(`!document.querySelector('#signed-out').hidden`, "signed out");
await cdp("WebAuthn.removeVirtualAuthenticator", { authenticatorId });
await js(`document.querySelector('#btn-signin').click()`);
await waitFor(`document.querySelector('#lock-pill')?.textContent==='unlocked'`, "unlocked via yubikey");
await js(`document.querySelectorAll('#blobs li button.linkish')[1].click()`);
await waitFor(`document.querySelector('#preview pre')?.textContent.includes('secret browser note')`, "decrypt w/ 2nd key");
ok(true, "second passkey unlocks the same vault");

console.log("6. lose all passkeys → recovery code");
await js(`document.querySelector('#btn-signout').click()`);
await waitFor(`!document.querySelector('#signed-out').hidden`, "signed out");
await cdp("WebAuthn.removeVirtualAuthenticator", { authenticatorId: second.authenticatorId });
await js(`document.querySelector('#rec-user').value='alice'; document.querySelector('#rec-code').value='wrong'; document.querySelector('#form-recover button').click()`);
await sleep(400);
ok((await js(`document.querySelector('#toast').textContent`)).includes("32 characters"), "rejects malformed code client-side");
await js(`document.querySelector('#rec-code').value=${JSON.stringify(code.toLowerCase())}; document.querySelector('#form-recover button').click()`);
await waitFor(`document.querySelector('#lock-pill')?.textContent==='unlocked'`, "unlocked via recovery");
await js(`document.querySelectorAll('#blobs li button.linkish')[1].click()`);
await waitFor(`document.querySelector('#preview pre')?.textContent.includes('secret browser note')`, "decrypt after recovery");
ok(true, "recovery code (typed lowercase) unlocks the vault");

console.log("7. last-slot guard");
const del = await js(`fetch('/api/me').then(r=>r.json()).then(async me=>{ let last; for (const c of me.credentials){ const r=await fetch('/api/credentials/'+c.id,{method:'DELETE'}); last=[r.status, await r.json()]; } return last; })`);
ok(del[0] === 200, "deleting passkeys while a recovery slot remains is allowed");

await cdp("Page.captureScreenshot", { format: "png" }).then((s) =>
  import("node:fs").then((fs) => fs.writeFileSync(process.env.SCREENSHOT || join(tmp, "e2e.png"), Buffer.from(s.data, "base64"))));
console.log("\nALL GOOD");
process.exit(0);
