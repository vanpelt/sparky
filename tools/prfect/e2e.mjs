// End-to-end test of the real UI: headless Chrome + a PRF-capable virtual authenticator.
//   go build -tags prfecttest -o /tmp/prfect . && node e2e.mjs /tmp/prfect
// (-tags prfecttest: prfectd lets this script stand in for the signed Mac app on its socket, vault_testpeer.go)
// E2E_SHOTS=dir saves screenshots of key screens; add E2E_WIDTH=390 to see them at phone size.
// Starts its own server (temp DB, :8799) and Chrome (:9333), and cleans up after.
// E2E_PORT and E2E_CHROME_PORT pick other ports, to run beside a server already on them.
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
const PORT = process.env.E2E_PORT || "8799";
const CDP = process.env.E2E_CHROME_PORT || "9333";
const ORIGIN = `http://localhost:${PORT}`;
const BIN = process.argv[2];
if (!BIN) { console.error("usage: node e2e.mjs path/to/prfect-binary"); process.exit(2); }
const CHROME = process.env.CHROME || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const tmp = mkdtempSync(join(tmpdir(), "prfect-e2e-"));
// Where the CLI keeps devices.json and pins.json under the test's HOME (os.UserConfigDir).
const cliConfig = (...f) => join(tmp, "home", ...(process.platform === "darwin" ? ["Library", "Application Support"] : [".config"]), "prfect", ...f);
const procs = [
  spawn(BIN, ["serve", "-addr", `:${PORT}`, "-db", join(tmp, "e2e.db")], { stdio: "ignore" }),
  spawn(CHROME, ["--headless=new", `--remote-debugging-port=${CDP}`, `--user-data-dir=${join(tmp, "chrome")}`, "--no-first-run",
    "--disable-background-networking", "--disable-component-update", // without these, Chrome reloads the page by itself a few seconds in
    "about:blank"], { stdio: "ignore" }),
];
const cleanup = () => { procs.forEach((p) => p.kill()); try { rmSync(tmp, { recursive: true, force: true }); } catch {} };
process.on("exit", cleanup);
for (let i = 0; ; i++) {
  try { await fetch(`http://localhost:${CDP}/json/version`); await fetch(ORIGIN); break; }
  catch { if (i > 50) throw new Error("server/chrome didn't start"); await new Promise((r) => setTimeout(r, 200)); }
}
const tab = await (await fetch(`http://localhost:${CDP}/json/new?${ORIGIN}`, { method: "PUT" })).json();
const ws = new WebSocket(tab.webSocketDebuggerUrl);
await new Promise((r) => (ws.onopen = r));
let id = 0;
const pending = new Map();
ws.onmessage = (m) => {
  const msg = JSON.parse(m.data);
  if (msg.id && pending.has(msg.id)) { pending.get(msg.id)(msg); pending.delete(msg.id); }
  if (msg.method === "Runtime.exceptionThrown") console.log("PAGE EXCEPTION", JSON.stringify(msg.params.exceptionDetails).slice(0, 400));
  // Anything the Content-Security-Policy (security.go) blocks fails the run.
  const text = msg.method === "Log.entryAdded" ? msg.params.entry.text : msg.method === "Runtime.consoleAPICalled" ? msg.params.args.map((a) => a.value).join(" ") : "";
  if (/Content.Security.Policy|Trusted Type/i.test(text)) { cspViolations.push(text); console.log("CSP VIOLATION", text.slice(0, 300)); }
};
const cspViolations = [];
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
  const tail = await js(`[...document.querySelectorAll('#trace li')].slice(0, 6).map(l=>l.textContent).join(' | ')`).catch(() => "?");
  const dlg = await js(`(() => { const d = document.querySelector("#modal"); return JSON.stringify({ open: d.open, cls: d.className, title: d.querySelector(".m-title")?.textContent, doc: document.title }); })()`).catch(() => "?");
  throw new Error(`timeout waiting for ${what}; toast=${toast}; dialog=${dlg}; recent trace: ${tail}`);
};
const trace = () => js(`[...document.querySelectorAll('#trace li')].reverse().map(l=>l.textContent).join('\\n')`);
const shot = async (name, selector) => { // E2E_SHOTS=dir saves screenshots of the key screens
  if (!process.env.E2E_SHOTS) return;
  const w = +(process.env.E2E_WIDTH || 1200); // E2E_WIDTH=390 for a phone
  await cdp("Emulation.setDeviceMetricsOverride", { width: w, height: w < 700 ? 844 : 900, deviceScaleFactor: w < 700 ? 2 : 1, mobile: w < 700 });
  await js(selector ? `document.querySelector(${JSON.stringify(selector)}).scrollIntoView({ block: "start" })` : `scrollTo(0, 0)`);
  await sleep(150);
  writeFileSync(join(process.env.E2E_SHOTS, `${name}.png`), Buffer.from((await cdp("Page.captureScreenshot", { format: "png" })).data, "base64"));
};
const openItem = (title) => js(`[...document.querySelectorAll('#blobs li button.linkish')].find(b => b.textContent.includes(${JSON.stringify(title)})).click()`);
const ok = (cond, msg) => { if (!cond) throw new Error("FAIL: " + msg); console.log("  ✓", msg); };

await cdp("Runtime.enable");
await cdp("Log.enable");
await cdp("WebAuthn.enable");
const { authenticatorId } = await cdp("WebAuthn.addVirtualAuthenticator", { options: {
  protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true,
  hasUserVerification: true, isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true,
} });
await cdp("Page.navigate", { url: ORIGIN });
await waitFor(`!document.querySelector('#signed-out').hidden`, "signed-out view");
await shot("signed-out");
const how = await fetch(ORIGIN + "/how.html");
ok(how.ok && (await how.text()).includes("Your passkey is the key."), "How it works page is served");
const build = await fetch(ORIGIN + "/build.html");
ok(build.ok && (await build.text()).includes("Don't take this page's word for it"), "build page is served");
console.log("1. create account");
await js(`document.querySelector('#username').value='alice'; document.querySelector('#form-create button').click()`);
await waitFor(`document.querySelector('#recovery-dialog').open`, "recovery dialog");
const code = await js(`document.querySelector('#rc-code').textContent`);
ok(/^[0-9A-Z]{4}(-[0-9A-Z]{4}){7}$/.test(code), `recovery code shown: ${code}`);
await shot("recovery-dialog");
await js(`document.querySelector('#rc-ack').click(); document.querySelector('#rc-done').click()`);
await waitFor(`document.querySelector('#lock-pill').textContent==='unlocked'`, "unlocked");
ok(true, "unlocked after setup");
console.log((await trace()).split("\n").map((l) => "     " + l).join("\n"));

ok((await js(`document.querySelector('#recovery-check').textContent`)).includes("Add a backup passkey"), "recovery check nudges toward a backup passkey from another provider");
const toast1 = await js(`[document.querySelector('#toast').className, document.querySelector('#toast').textContent]`);
ok(!toast1[0].includes("bad"), `no error toast after creating an account${toast1[0].includes("bad") ? ": " + toast1[1] : ""}`);
await shot("recovery-check", "#recovery-check");
await shot("signed-in");
console.log("2. upload from browser + ingest from CLI");
await js(`(async()=>{const dt=new DataTransfer(); dt.items.add(new File(['secret browser note'],'note.txt',{type:'text/plain'}));
  document.querySelector('#drop').dispatchEvent(new DragEvent('drop',{dataTransfer:dt,bubbles:true}));})()`);
await waitFor(`document.querySelectorAll('#blobs li button.linkish').length===1`, "1 blob");
await js(`document.querySelector('#token-label').value='studio-mac'; document.querySelector('#form-token button').click()`);
await waitFor(`!document.querySelector('#token-out').hidden`, "token");
const cmd = await js(`document.querySelector('#token-cmd').textContent`);
const token = cmd.match(/--token (\S+)/)[1], pin = cmd.match(/--pin (\S+)/)[1], pqPin = cmd.match(/--pq-pin (\S+)/)?.[1];
ok(!!pqPin, "a new account gets a post-quantum key at once, and the token's command line pins it with --pq-pin");
await waitFor(`document.querySelector('#tokens').textContent.includes('studio-mac')`, "token listed");
ok(/expires \S+/.test(await js(`document.querySelector('#tokens').textContent`)) && token.includes("."), "a new token expires in a year by default, and carries its rotation hand-off key after a dot");
const noPQPin = spawnSync(BIN, ["upload", "--server", ORIGIN, "--token", token, "--pin", pin, "/etc/hosts"], { encoding: "utf8", env: { ...process.env, HOME: join(tmp, "home") } });
ok(noPQPin.status !== 0 && noPQPin.stderr.includes("--pq-pin"), "a token's first upload won't trust the server's post-quantum key without --pq-pin");
const out = execFileSync(BIN, ["upload", "-server", ORIGIN, "-token", token, "-pin", pin, "-pq-pin", pqPin, /* single-dash flags still work */ new URL(import.meta.url).pathname], { encoding: "utf8", env: { ...process.env, HOME: join(tmp, "home") } });
ok(out.includes("sealed e2e.mjs") && out.includes("post-quantum)"), "ingest CLI sealed a file post-quantum: " + out.trim().split("\n").pop());
const bad = (() => { try { execFileSync(BIN, ["upload", "--server", ORIGIN, "--token", token, "--pin", "deadbeef", "/etc/hosts"], { stdio: "pipe" }); return false; } catch (e) { return String(e.stderr).includes("REFUSING"); } })();
ok(bad, "ingest refuses a mismatched key pin");
ok(await js(`!document.querySelector('#server-details').open`), "server view starts collapsed");
await js(`document.querySelector('#server-details').open = true`);
await waitFor(`document.querySelectorAll('#server-view table').length >= 4`, "server view tables");
const sv = await js(`document.querySelector('#server-view').textContent`);
ok(sv.includes("wrapped_priv") && /65 B/.test(sv) && sv.includes("object_key"), "server view renders tables with byte sizes (account key: 65 B)");
await shot("server-view", "#server-details");
ok(!sv.includes("secret browser note") && !sv.includes("note.txt"), "server view contains no plaintext or filenames");

console.log("3. decrypt both");
await js(`location.reload()`);
await waitFor(`document.querySelectorAll('#blobs li button.linkish').length===2`, "2 blobs");
ok(await js(`document.querySelector('#lock-pill').textContent === "unlocked" && document.querySelector('#lock-pill').dataset.via === "cache"`), "after reload: unlocked from the sealed device cache");
{ // The device cache (docs/DEVICE-CACHE.md): sealed bytes only, never a CryptoKey, which Chrome would write to disk as plain key bytes.
  const idbRecord = `new Promise((res) => { const r = indexedDB.open("prfect", 1); r.onsuccess = () => { const q = r.result.transaction("keys").objectStore("keys").get("alice"); q.onsuccess = () => res(q.result); }; })`;
  const shape = await js(`(async () => { const rec = await ${idbRecord};
    const keyObjs = (o) => o instanceof CryptoKey || (o && typeof o === "object" && !(o instanceof Uint8Array) && Object.values(o).some(keyObjs));
    return rec && rec.v === 2 && rec.half instanceof Uint8Array && rec.keys.length >= 2 && rec.keys.every((k) => k.sealed instanceof Uint8Array) && rec.mac instanceof Uint8Array && !keyObjs(rec); })()`);
  ok(shape, "the IndexedDB record holds sealed bytes (v2: half, keys, mac) and no CryptoKey");
  const idbDir = join(tmp, "chrome", "Default", "IndexedDB");
  const pkcs8P256 = Buffer.from("308187020100301306072a8648ce3d020106082a8648ce3d030107", "hex"); // how Chrome stores an ECDH P-256 private key
  const files = readdirSync(idbDir, { recursive: true }).map((f) => join(idbDir, String(f))).filter((f) => { try { return readFileSync(f).length >= 0; } catch { return false; } });
  ok(files.length > 0 && !files.some((f) => readFileSync(f).includes(pkcs8P256)), "no P-256 private key (pkcs8) anywhere in the browser profile's IndexedDB files");
  ok(await js(`(async () => {
    const C = await import('/crypto.js'), rec = await C.cache.get('alice');
    const replacement = { ...rec, mac: C.newCacheHalf() };
    await C.cache.put('test-generation', replacement);
    await C.cache.put('test-generation', rec, rec);
    const saved = await C.cache.get('test-generation');
    await C.cache.del('test-generation');
    return C.sameCache(saved, replacement.mac) && !C.sameCache(saved, rec.mac);
  })()`), "a stale tab cannot overwrite a new generation with the same half");
  // Forget everywhere: the server's half is gone, so this browser's cache no longer opens.
  await js(`fetch("/api/cache-shares", { method: "DELETE" }).then((r) => r.json())`);
  await js(`location.reload()`);
  await waitFor(`[...document.querySelectorAll('#trace li')].some((l) => l.textContent.includes("cached keys can't be opened")) && document.querySelector('#lock-pill').textContent === "locked"`, "locked once the share is forgotten");
  ok((await js(`${idbRecord}.then((r) => r === undefined)`)), "with its share forgotten, a reload comes up locked and deletes the unopenable cache");
  await js(`document.querySelector('#btn-unlock').click()`);
  await waitFor(`document.querySelector('#lock-pill').dataset.via === "passkey"`, "unlock again");
  // A cache from before v2 (CryptoKeys in IndexedDB) is deleted on sight, not used.
  await js(`(async () => { const k = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
    const db = await new Promise((res) => { const r = indexedDB.open("prfect", 1); r.onsuccess = () => res(r.result); });
    await new Promise((res) => { const t = db.transaction("keys", "readwrite"); for (const user of ["alice", "unused"]) t.objectStore("keys").put({ priv: k.privateKey, pub: new Uint8Array(65) }, user); t.oncomplete = res; }); })()`);
  await js(`location.reload()`);
  await waitFor(`[...document.querySelectorAll('#trace li')].some((l) => l.textContent.includes("Deleted this browser's old key cache")) && document.querySelector('#lock-pill').textContent === "locked"`, "locked with an old cache");
  ok(await js(`import('/crypto.js').then(async C => (await C.cache.get('unused')) === undefined)`), "startup also purges legacy records of other accounts");
  ok((await trace()).includes("Deleted this browser's old key cache") && (await js(`${idbRecord}.then((r) => r === undefined)`)), "an old, unsealed cache is deleted, not used");
  await js(`document.querySelector('#btn-unlock').click()`);
  await waitFor(`document.querySelector('#lock-pill').dataset.via === "passkey"`, "unlock again");
  await js(`location.reload()`);
  await waitFor(`document.querySelector('#lock-pill').dataset.via === "cache" && document.querySelectorAll('#blobs li button.linkish').length===2`, "cache again after unlocking");
  { const cs = await js(`document.querySelector("#cache-state").textContent`); ok(cs.includes("1 browser keeps"), `the account page counts the browsers that keep a sealed cache: ${cs}`); }
}
ok((await js(`document.querySelector('#blobs').textContent`)).includes("note.txt") && (await js(`document.querySelector('#blobs').textContent`)).includes("e2e.mjs"), "vault lists decrypted titles, not just ids");
await openItem("note.txt");
await waitFor(`document.querySelector('#preview pre')?.textContent.includes('secret browser note')`, "decrypt browser note");
ok(true, "decrypted browser-sealed note");
await openItem("e2e.mjs");
await waitFor(`document.querySelector('#preview pre')?.textContent.includes('PRF-capable virtual authenticator')`, "decrypt ingested file");
ok(true, "decrypted CLI-sealed file in the browser");
await js(`document.querySelector('#blobs li button.del').click()`);
await sleep(400);
ok(await js(`document.querySelectorAll('#blobs li button.linkish').length`) === 2, "a single click on × does not delete");

console.log("3b. trusted device: prfect login, then prfect download through this tab");
{
  const env = { ...process.env, HOME: join(tmp, "home"), PRFECT_KEYSTORE: "file" }; // CI has no Secure Enclave
  const run = (args) => {
    const p = spawn(BIN, args, { env });
    const r = { stdout: "", stderr: "", proc: p };
    p.stdout.on("data", (d) => (r.stdout += d));
    p.stderr.on("data", (d) => (r.stderr += d));
    r.exited = new Promise((res) => p.on("exit", res));
    return r;
  };
  const waitOut = async (r, re, what) => { for (let i = 0; !re.test(r.stderr + r.stdout); i++) { if (i > 100) throw new Error(`${what}: ${r.stderr}`); await sleep(100); } };
  const modalText = () => js(`document.querySelector('#modal').open ? document.querySelector('#modal').textContent : ''`);
  const click = (label) => js(`[...document.querySelectorAll('#modal button')].find(b => b.textContent.startsWith(${JSON.stringify(label)})).click()`);

  // Enroll: the scary modal, a fingerprint to compare, passkey to approve.
  const login = run(["login", "--server", ORIGIN, "--browser=false"]);
  await waitOut(login, /enroll-url: \S+/, "enroll link");
  const fp = login.stderr.match(/fingerprint\s+([0-9a-f ]+)\n/)[1].trim();
  await js(`location.hash = ${JSON.stringify(new URL(login.stderr.match(/enroll-url: (\S+)/)[1]).hash)}`);
  await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').className === 'danger'`, "enrollment modal");
  ok(await js(`location.hash`) === "", "enrollment link removed from the address bar");
  const m = await modalText();
  ok(m.includes(fp) && m.includes("same network as this browser") && m.includes("software key file"), `enrollment modal shows the terminal's fingerprint (${fp}), network and key storage`);
  if (process.env.E2E_SHOTS) {
    const w = +(process.env.E2E_WIDTH || 1200); // E2E_WIDTH=390 for a phone
  await cdp("Emulation.setDeviceMetricsOverride", { width: w, height: w < 700 ? 844 : 900, deviceScaleFactor: w < 700 ? 2 : 1, mobile: w < 700 });
    writeFileSync(join(process.env.E2E_SHOTS, "enroll.png"), Buffer.from((await cdp("Page.captureScreenshot", { format: "png" })).data, "base64"));
  }
  await click("Approve with passkey");
  ok((await login.exited) === 0 && login.stdout.includes("enrolled"), "approving with a passkey enrolled the device: " + login.stdout.split("\n")[0]);
  await waitOut(login, /rotation hand-off key/, "login's hand-off note"); // stderr can land after "exit"
  ok(login.stderr.includes("got this device's rotation hand-off key"), "login fetched the device's rotation hand-off key from the tab that approved it" + (login.stderr.includes("got this") ? "" : ": " + login.stderr.slice(-400)));
  await waitFor(`document.querySelector('#devices').textContent.includes('software key')`, "device listed");
  ok(true, "device listed under Trusted devices");
  ok(login.stdout.includes("confirmed by your vault tab"), "the account key the device pinned is the one the tab MAC'd, not just the server's word");

  // A server that swaps the account key on its way to the CLI is refused. The tab MACs the key with a secret from the
  // link's #fragment, which the server never sees; handing the tab a different secret stands in for that tampering.
  {
    const liar = spawn(BIN, ["login", "--server", ORIGIN, "--browser=false"], { env: { ...env, HOME: join(tmp, "home-liar") } });
    let lout = "";
    liar.stdout.on("data", (d) => (lout += d));
    liar.stderr.on("data", (d) => (lout += d));
    const lexit = new Promise((r) => liar.on("exit", r));
    for (let i = 0; !/enroll-url: \S+/.test(lout); i++) { if (i > 100) throw new Error("no enroll link: " + lout); await sleep(100); }
    const hash = new URL(lout.match(/enroll-url: (\S+)/)[1]).hash;
    ok(/\.[A-Za-z0-9_-]{22}$/.test(hash), "the enrollment link carries a secret in its #fragment");
    await js(`location.hash = ${JSON.stringify(hash.replace(/\.[A-Za-z0-9_-]{22}$/, ".AAAAAAAAAAAAAAAAAAAAAA"))}`);
    await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').className === 'danger'`, "second enrollment modal");
    await click("Approve with passkey");
    const lcode = await lexit;
    for (let i = 0; !/REFUSING/.test(lout) && i < 50; i++) await sleep(100); // stderr can land after "exit"
    ok(lcode !== 0 && /REFUSING: the account key the server relayed isn't the one your vault tab approved/.test(lout), "login refuses an account key the tab didn't vouch for, and saves nothing");
    const extra = await js(`fetch('/api/me').then(r => r.json()).then(m => m.devices.slice(1).map(d => d.id))`);
    for (const d of extra) await js(`fetch('/api/devices/${d}', { method: 'DELETE' }).then(r => r.status)`);
  }
  await shot("devices", "#devices");

  // Open: no token, no link. The tab is listening and the device connects itself.
  const outDir = join(tmp, "opened");
  mkdirSync(outDir);
  const open = (...ids) => run(["download", "--server", ORIGIN, "--browser=false", "--dir", outDir, ...ids]);
  const o1 = open("1", "2", "99");
  await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('note.txt')`, "request #1");
  ok((await modalText()).includes("prfect download 1 2 99"), "file request is a modal naming the device, command and file");
  if (process.env.E2E_SHOTS) writeFileSync(join(process.env.E2E_SHOTS, "request.png"), Buffer.from((await cdp("Page.captureScreenshot", { format: "png" })).data, "base64"));
  await click("Allow once");
  await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('e2e.mjs')`, "request #2");
  await click("Deny");
  const c1 = await o1.exited;
  ok(readFileSync(join(outDir, "note.txt"), "utf8") === "secret browser note", "CLI decrypted #1 with a one-box secret from the tab");
  ok(c1 === 1 && o1.stderr.includes("#2: denied in the browser") && o1.stderr.includes("#99: denied in the browser: no such item"), "denied and missing items are refused");
  ok(!readdirSync(outDir).includes("e2e.mjs"), "nothing written for the denied item");

  // Reconnect, and trust the device for a while.
  const o2 = open("2");
  await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('e2e.mjs')`, "request #2 again");
  await click("Allow & auto-approve");
  ok((await o2.exited) === 0 && readdirSync(outDir).includes("e2e.mjs"), "a second `prfect download` reconnects on its own; trusted for 15 minutes");
  const o3 = open("1");
  const c3 = await o3.exited;
  ok(c3 === 0 && readdirSync(outDir).includes("note (1).txt") && !(await js(`document.querySelector('#modal').open`)), "within the trust window, no prompt at all");
  await waitFor(`document.querySelector('#pair-card').hidden`, "connections close when CLIs exit");
  ok(true, "connections close when the CLI exits");

  console.log("3b2. credentials: prfect run gives the command a placeholder, never the secret");
  const SECRET = "ghp_e2eSECRETvalue42";
  const fill = (vals) => js(`(() => { const ins = [...document.querySelectorAll('#modal input')]; ${JSON.stringify(vals)}.forEach((v, i) => { ins[i].value = v; }); })()`);
  await js(`document.querySelector('#btn-newcred').click()`);
  await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('New credential')`, "credential form");
  await fill(["GitHub (e2e)", SECRET, "api.github.com", "GH_TOKEN", ""]);
  await shot("credential-form");
  await fill(["GitHub (e2e)", SECRET, "https://api.github.com", "GH_TOKEN", ""]);
  await click("Seal credential");
  await sleep(300);
  ok(await js(`document.querySelector('#modal').open && document.querySelector('#toast').textContent.includes("isn't a host name")`), "the form rejects a URL where a host belongs");
  await fill(["GitHub (e2e)", SECRET, "api.github.com", "GH_TOKEN", ""]);
  // Require approval: the Rex checks below wait for its dialog.
  const markAsk = () => js(`document.querySelector('#modal input[type=checkbox]').checked = true`);
  await markAsk();
  await click("Seal credential");
  await waitFor(`[...document.querySelectorAll('#blobs .icon')].some(i => i.textContent === '🔑')`, "credential in the vault");
  const credId = (await js(`document.querySelector('#toast').textContent`)).match(/--cred (\d+)/)[1];
  ok(true, `credential sealed as #${credId}`);
  await openItem("GitHub (e2e)");
  await waitFor(`document.querySelector('#preview #cred-cmd')`, "credential preview"); // (not text: e2e.mjs, open before this, contains it)
  await shot("credential", "#preview");
  const pv = await js(`document.querySelector('#preview').textContent`);
  ok(pv.includes("api.github.com") && pv.includes("GH_TOKEN") && !pv.includes(SECRET) && pv.includes(`--cred ${credId}`), "the preview shows hosts and the run command, and hides the secret");

  await js(`Object.keys(localStorage).filter(k => k.startsWith('prfect.trust.')).forEach(k => localStorage.removeItem(k))`); // ask again
  const r1 = run(["run", "--server", ORIGIN, "--browser=false", "--cred", credId, "--", "sh", "-c",
    'printf "%s\\n" "$GH_TOKEN"; env | grep -c "$0" || true; case "$HTTPS_PROXY" in http://prfect:*@127.0.0.1:*) echo proxied;; esac; test -s "$SSL_CERT_FILE" && echo ca', SECRET]);
  await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('wants to use a credential')`, "credential request");
  const cm = await modalText();
  ok(cm.includes("api.github.com") && cm.includes(`prfect run --cred ${credId} -- sh -c`), "the request names the hosts the secret may go to, and the command");
  if (process.env.E2E_SHOTS) writeFileSync(join(process.env.E2E_SHOTS, "credential-request.png"), Buffer.from((await cdp("Page.captureScreenshot", { format: "png" })).data, "base64"));
  await click("Allow once");
  ok((await r1.exited) === 0, "prfect run ran the command: " + r1.stderr.trim().split("\n").pop());
  const lines = r1.stdout.trim().split("\n");
  ok(lines[0].startsWith("ghp_prfect_placeholder_") && !r1.stdout.includes(SECRET.slice(4)), `the command got a placeholder (${lines[0].slice(0, 28)}…), not the secret`);
  ok(lines[1] === "0" && lines[2] === "proxied" && lines[3] === "ca", "the secret is nowhere in its environment; HTTPS_PROXY and a CA bundle are set");
  ok(cm.includes("until the command exits") && r1.stderr.includes("usable until the command exits"), "a wrapped command can use the credential until it exits");

  console.log("3b2b. moves: prfect add netrc leaves a placeholder of the same shape; prfect restore puts the password back");
  {
    const netrc = join(env.HOME, ".netrc");
    const NETRC_PW = "netrc-e2e-pass-0123456789";
    const before = `machine files.example.test login alice password ${NETRC_PW}\n`;
    writeFileSync(netrc, before, { mode: 0o600 });
    const add = run(["add", "netrc", "--server", ORIGIN]);
    ok((await add.exited) === 0, "prfect add netrc sealed it: " + add.stderr.trim().split("\n")[0]);
    const after = readFileSync(netrc, "utf8");
    ok(!after.includes(NETRC_PW) && after.includes("login alice password prfect_placeholder") && after.length === before.length,
      "~/.netrc keeps the entry, with a placeholder of the password's length");
    const listed = run(["restore", "--json"]);
    await listed.exited;
    const moved = JSON.parse(listed.stdout).moved;
    ok(moved.length === 1 && moved[0].kind === "netrc" && moved[0].key === "files.example.test" && moved[0].encoding === "basic" && !listed.stdout.includes(NETRC_PW),
      "the move is recorded (moved.json), without the secret");
    const back = run(["restore", "files.example.test", "--server", ORIGIN, "--browser=false"]);
    await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('prfect restore')`, "restore request");
    await click("Allow once");
    ok((await back.exited) === 0 && readFileSync(netrc, "utf8") === before, "prfect restore, approved in the tab, put the password back exactly");
    const relisted = run(["restore", "--json"]);
    await relisted.exited;
    ok(JSON.parse(relisted.stdout).moved.length === 0, "and forgot the move");
    // The steps below count the vault's credentials: this one goes.
    ok(await js(`fetch('/api/blobs/${moved[0].credential}', { method: 'DELETE' }).then(r => r.ok)`), "(the moved credential is deleted again)");
  }

  console.log("3b3. credential sets: one approval, a length to pick, and --docker");
  await js(`document.querySelector('#btn-newcred').click()`);
  await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('New credential')`, "credential form");
  await js(`[...document.querySelectorAll('#modal button')].find(b => b.textContent === 'Anthropic').click()`);
  const preset = await js(`[...document.querySelectorAll('#modal input')].map(i => i.value)`);
  ok(preset[2] === "api.anthropic.com" && preset[3] === "ANTHROPIC_API_KEY" && preset[4] === "x-api-key: {secret}", "the Anthropic preset fills hosts, env variable and header");
  await fill(["Anthropic (e2e)", "sk-ant-e2eSECRET"]);
  await markAsk();
  await click("Seal credential");
  const idOf = (title) => js(`[...document.querySelectorAll('#blobs li')].find(l => l.querySelector('button.linkish')?.textContent === ${JSON.stringify(title)})?.querySelector('.meta .id')?.textContent.slice(1)`);
  await waitFor(`[...document.querySelectorAll('#blobs button.linkish')].some(b => b.textContent === 'Anthropic (e2e)')`, "second credential");
  const cred2 = await idOf("Anthropic (e2e)");
  await js(`document.querySelector('#btn-newset').click()`);
  await waitFor(`document.querySelector('#modal').open && document.querySelectorAll('#modal ul.checks input').length === 2`, "set form");
  await js(`(() => { document.querySelector('#modal input').value = 'Agent tools'; document.querySelectorAll('#modal ul.checks input').forEach(b => { b.checked = true; }); })()`);
  await click("Seal set");
  await waitFor(`[...document.querySelectorAll('#blobs li')].some(l => l.textContent.includes('Agent tools') && l.textContent.includes('2 credentials'))`, "set in the vault");
  const setId = await idOf("Agent tools");
  ok(true, `credential set #${setId} groups #${credId} and #${cred2}`);
  await openItem("Agent tools");
  await waitFor(`document.querySelector('#preview').textContent.includes('credential set #' + ${JSON.stringify(setId)}) && document.querySelector('#preview ul.credlist')`, "set preview");
  ok((await js(`document.querySelector('#preview').textContent`)).includes("api.anthropic.com"), "the set's preview lists its credentials and their hosts");

  await js(`Object.keys(localStorage).filter(k => k.startsWith('prfect.trust.')).forEach(k => localStorage.removeItem(k))`);
  const r3 = run(["run", "--server", ORIGIN, "--browser=false", "--cred", setId, "--for", "6h", "--docker", "--", "sh", "-c",
    'printf "%s\\n%s\\n" "$GH_TOKEN" "$ANTHROPIC_API_KEY"; grep -c "^GH_TOKEN=ghp_prfect_placeholder_" "$PRFECT_DOCKER_ENV"; grep -c "$0" "$PRFECT_DOCKER_ENV" || true', SECRET]);
  await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('wants to use 2 credentials')`, "set request");
  const sm = await modalText();
  ok(sm.includes("api.github.com") && sm.includes("api.anthropic.com"), "one dialog lists every credential in the set and where each goes");
  ok(sm.includes("for 6 hours"), "--for 6h: the dialog says how long the run asks for");
  if (process.env.E2E_SHOTS) writeFileSync(join(process.env.E2E_SHOTS, "set-request.png"), Buffer.from((await cdp("Page.captureScreenshot", { format: "png" })).data, "base64"));
  await click("Allow once");
  ok((await r3.exited) === 0 && !(await js(`document.querySelector('#modal').open`)), "the set's credentials follow without more prompts: " + r3.stderr.trim().split("\n").pop());
  const l3 = r3.stdout.trim().split("\n");
  ok(l3[0].startsWith("ghp_prfect_placeholder_") && l3[1].startsWith("sk-ant-prfect_placeholder_"), "both credentials arrive as placeholders");
  ok(l3[2] === "1" && l3[3] === "0", "--docker writes an env file with the placeholders and never the secret");
  ok(/usable until \d\d:\d\d \(6h\)/.test(r3.stderr), "--for 6h limits the run to 6 hours");

  // No command: nothing ends the run, so it serves for an hour (or --for).
  const r4 = run(["run", "--server", ORIGIN, "--browser=false", "--cred", credId]);
  await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('wants to use a credential')`, "serve request");
  ok((await modalText()).includes("for 1 hour"), "with no command the dialog asks for 1 hour");
  await click("Allow once");
  await waitOut(r4, /Serving until/, "serve mode");
  ok(/^export HTTPS_PROXY='http:\/\/prfect:[0-9a-f]+@127\.0\.0\.1:\d+'$/m.test(r4.stdout) && r4.stdout.includes("export GH_TOKEN='ghp_prfect_placeholder_") && !r4.stdout.includes(SECRET),
    "with no command, run prints exports for another shell (placeholder, no secret)");
  ok(/usable until \d\d:\d\d \(1h\)/.test(r4.stderr), "and serves for 1 hour by default");

  // prfect runs: list them, stop them.
  const runs = () => JSON.parse(execFileSync(BIN, ["runs", "--json"], { encoding: "utf8", env }));
  const listed = runs();
  ok(listed.length === 1 && listed[0].pid === r4.proc.pid && listed[0].mode === "serve" && listed[0].creds[0].hosts.includes("api.github.com"),
    "`prfect runs` lists the serving run with its credential and hosts");
  ok(!JSON.stringify(listed).includes(SECRET) && !JSON.stringify(listed).includes("placeholder_"), "the record holds no secret and no placeholder");
  const stop1 = execFileSync(BIN, ["runs", "stop", String(r4.proc.pid)], { encoding: "utf8", env });
  ok((await r4.exited) === 0 && stop1.includes(`stopped ${r4.proc.pid}`), "`prfect runs stop <pid>` stops it cleanly");

  const r5 = run(["run", "--server", ORIGIN, "--browser=false", "--cred", credId, "--", "sleep", "30"]);
  await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('wants to use a credential')`, "wrapped request");
  await click("Allow once");
  await waitOut(r5, /usable until the command exits/, "wrapped run");
  ok(runs().some((r) => r.pid === r5.proc.pid && r.command === "sleep 30" && !r.expires), "a wrapped run is listed with its command and no limit");

  // The tab: runs show up under their device, and Stop ends them.
  await waitFor(`[...document.querySelectorAll('#devices li.run')].some(l => l.textContent.includes('sleep 30') && l.textContent.includes('until the command exits'))`, "run in the tab", 15000);
  ok(true, "the tab lists the run under its device, with its command and credentials");
  await shot("runs", "#devices");
  const wire = await js(`fetch('/api/runs').then(r => r.text())`);
  ok(!wire.includes("sleep") && !wire.includes("GitHub") && !wire.includes("api.github.com"), "the server only holds the run's report sealed: no command, credential or host");
  const t0 = Date.now();
  await js(`[...document.querySelectorAll('#devices li.run')].find(l => l.textContent.includes('sleep 30')).querySelector('button').click()`);
  ok((await r5.exited) !== 0 && Date.now() - t0 < 15000 && r5.stderr.includes("stopped from your prfect tab"), `Stop in the tab ends the run and its command (${((Date.now() - t0) / 1000).toFixed(1)}s)`);
  await waitFor(`![...document.querySelectorAll('#devices li.run')].length`, "run gone from the tab", 15000);
  ok(runs().length === 0, "and it's gone from the tab and from `prfect runs`");

  console.log("3b4. a Rex session's broker: a catalog first, then one approval per credential, for as long as you pick");
  {
    const sock = join(tmp, "broker.sock");
    const benv = { ...env, REX_BLOCK: "", PRFECT_BROKER: sock };
    const brun = (args) => {
      const p = spawn(BIN, args, { env: benv });
      const r = { stdout: "", stderr: "", proc: p };
      p.stdout.on("data", (d) => (r.stdout += d));
      p.stderr.on("data", (d) => (r.stderr += d));
      r.exited = new Promise((res) => p.on("exit", res));
      return r;
    };
    await js(`Object.keys(localStorage).filter(k => k.startsWith('prfect.trust.')).forEach(k => localStorage.removeItem(k))`);
    const broker = brun(["rex", "serve", "--server", ORIGIN, "--browser=false", "--session", "e2e-session", "--socket", sock]);
    await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('Lend credentials to Rex session')`, "catalog request");
    const cat = await modalText();
    ok(cat.includes("GitHub (e2e)") && cat.includes("api.github.com") && cat.includes("$GH_TOKEN") && cat.includes("Anthropic (e2e)") && !cat.includes(SECRET),
      "the broker first asks for the catalog: names, hosts and variables, no secret");
    await shot("rex-catalog", "#modal");
    await click("Share the list");
    for (let i = 0; !(await import("node:fs")).existsSync(sock); i++) { if (i > 100) throw new Error("broker socket never appeared: " + broker.stderr); await sleep(100); }
    const exports = execFileSync(BIN, ["rex", "env"], { encoding: "utf8", env: benv });
    ok(/export GH_TOKEN='ghp_prfect_placeholder_[0-9a-f]+'/.test(exports) && !exports.includes("ANTHROPIC_API_KEY") && !exports.includes(SECRET) && exports.includes("export PRFECT_BROKER="),
      "`prfect rex env`: a placeholder per credential, the agent's own ANTHROPIC_* left alone, no secret");

    const want = brun(["want", "github", "--why", "push the e2e branch and open a PR", "--for", "2h"]);
    await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('wants GitHub (e2e)')`, "want dialog");
    const wm = await modalText();
    ok(wm.includes("push the e2e branch and open a PR") && wm.includes("for 2 hours") && wm.includes("This session") && wm.includes("prfect want GitHub (e2e)"),
      "the dialog quotes the agent's reason and offers 15 min, 1 hour or the session");
    await shot("rex-want", "#modal");
    await click("This session");
    ok(wm.includes("for vanpelt/sparky") && wm.includes("GraphQL") && wm.includes("aren't pinned"), "a GitHub token is asked for one repository, and the dialog says what pinning covers");
    ok((await want.exited) === 0 && want.stdout.includes("approved for vanpelt/sparky until the end of this session"), "`prfect want` returns once approved: " + want.stdout.trim());
    const st = JSON.parse(execFileSync(BIN, ["rex", "status", "--json"], { encoding: "utf8", env: benv }));
    ok(st.leases.length === 1 && st.leases[0].name === "GitHub (e2e) · vanpelt/sparky" && st.leases[0].repo === "vanpelt/sparky" && st.leases[0].until === "session" && !JSON.stringify(st).includes(SECRET), "the lease is live for the session; the status holds no secret");
    ok(await js(`[...document.querySelectorAll('#trace li')].some(l => l.textContent.includes('for the Rex session'))`), "the tab's trace records who got what, and for how long");

    const want2 = brun(["want", "anthropic", "--why", "summarize the diff"]);
    await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('wants Anthropic (e2e)')`, "second want");
    await click("Deny");
    ok((await want2.exited) === 1 && want2.stderr.includes("not approved"), "a denial tells the agent to explain, not retry");

    ok(execFileSync(BIN, ["rex", "revoke", "--all"], { encoding: "utf8", env: benv }).includes("ended 1"), "`prfect rex revoke --all` ends the lease early");

    // A credential that doesn't require approval is lent for the session, without a dialog.
    await openItem("GitHub (e2e)");
    await waitFor(`[...document.querySelectorAll('#preview button')].some(b => b.textContent === 'Stop asking')`, "require-approval toggle");
    await js(`[...document.querySelectorAll('#preview button')].find(b => b.textContent === 'Stop asking').click()`);
    await waitFor(`[...document.querySelectorAll('#preview button')].some(b => b.textContent === 'Require approval')`, "re-sealed without approval");
    const want3 = brun(["want", "github", "--why", "fetch the e2e branch"]);
    ok((await want3.exited) === 0 && want3.stdout.includes("until the end of this session") && !(await js(`document.querySelector('#modal').open`)),
      "an unmarked credential is lent for the session with no dialog: " + want3.stdout.trim());
    ok((await trace()).includes("without asking: it doesn't require approval"), "the trace says it was lent without asking, and why");
    ok(execFileSync(BIN, ["rex", "revoke", "--all"], { encoding: "utf8", env: benv }).includes("ended 1"), "and revoke ends that lease too");
    // Back to requiring approval, which the prfectd checks below expect; the tab says a live lease isn't revoked.
    await js(`[...document.querySelectorAll('#preview button')].find(b => b.textContent === 'Require approval').click()`);
    await waitFor(`[...document.querySelectorAll('#preview button')].some(b => b.textContent === 'Stop asking')`, "re-sealed requiring approval");
    ok((await js(`document.querySelector('#toast').textContent`)).includes("keeps it until its lease ends"), "turning approval on says an existing lease isn't revoked");
    broker.proc.kill("SIGTERM");
    await broker.exited;
    ok(!(await import("node:fs")).existsSync(sock) && broker.stdout.includes("every credential this session held is gone"), "closing the broker's pane ends everything it lent");

    // "Don't ask again" was ticked by default: this device's next session gets the list without a dialog.
    const again = brun(["rex", "serve", "--server", ORIGIN, "--browser=false", "--session", "e2e-again", "--socket", sock]);
    for (let i = 0; !(await import("node:fs")).existsSync(sock); i++) { if (i > 100) throw new Error("the second broker didn't start: " + again.stdout + again.stderr); await sleep(100); }
    ok(!(await js(`document.querySelector('#modal').open`)) && (await trace()).includes("“e2e-again” on") && (await trace()).includes("without asking"),
      "a device you said not to ask about gets the credential list without a dialog, and the trace says so");
    ok(await js(`[...document.querySelectorAll('#devices button')].some(b => b.textContent.includes('shares credential list'))`), "Trusted devices shows it, with a way to undo it");
    again.proc.kill("SIGTERM");
    await again.exited;

    console.log("3b4d. prfectd: one broker for every session, each with its own leases");
    {
      const dsock = join(tmp, "prfectd.sock");
      const denv = { ...env, REX_BLOCK: "", PRFECT_BROKER: "", PRFECT_DAEMON_SOCK: dsock };
      const drun = (args, extra = {}) => {
        const p = spawn(BIN, args, { env: { ...denv, ...extra } });
        const r = { stdout: "", stderr: "", proc: p };
        p.stdout.on("data", (d) => (r.stdout += d));
        p.stderr.on("data", (d) => (r.stderr += d));
        r.exited = new Promise((res) => p.on("exit", res));
        return r;
      };
      const dstatus = () => JSON.parse(execFileSync(BIN, ["daemon", "status", "--json"], { encoding: "utf8", env: denv, stdio: ["ignore", "pipe", "ignore"] }));
      const daemon = drun(["daemon", "--server", ORIGIN, "--touchid=false"], { PRFECT_TEST_VAULT_PEER: "1" });
      for (let i = 0; ; i++) {
        try { if (dstatus().ready) break; } catch {}
        if (i > 150) throw new Error("prfectd never got the credential list: " + daemon.stderr);
        await sleep(100);
      }
      ok(!(await js(`document.querySelector('#modal').open`)) && dstatus().catalog.some((c) => c.name === "GitHub (e2e)"),
        "prfectd gets the credential list from the open tab by itself, without a dialog (a trusted device)");
      const e1 = execFileSync(BIN, ["rex", "env"], { encoding: "utf8", env: { ...denv, PRFECT_SESSION: "e2e-d1" } });
      const e2 = execFileSync(BIN, ["rex", "env"], { encoding: "utf8", env: { ...denv, PRFECT_SESSION: "e2e-d2" } });
      const pass = (e) => (e.match(/HTTPS_PROXY='http:\/\/[^:]+:([0-9a-f]+)@/) || [])[1];
      ok(pass(e1) && pass(e2) && pass(e1) !== pass(e2) && e1.includes("PRFECT_SESSION='e2e-d1'") && !e1.includes(SECRET),
        "each session gets its own proxy password from prfectd, and no secret");

      const w1 = drun(["want", "github", "--why", "daemon session one"], { PRFECT_SESSION: "e2e-d1" });
      await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('daemon session one')`, "prfectd want dialog");
      await click("This session");
      ok((await w1.exited) === 0, "a session's `prfect want` through prfectd returns once approved: " + w1.stdout.trim());
      const w2 = drun(["want", "github", "--why", "daemon session two"], { PRFECT_SESSION: "e2e-d2" });
      await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('daemon session two')`, "second session's dialog");
      ok(true, "another session asking for the same credential is asked about on its own");
      await click("Deny");
      ok((await w2.exited) === 1, "and denying it there leaves it refused");
      const ds = dstatus();
      const s1 = ds.sessions.find((s) => s.key === "e2e-d1"), s2 = ds.sessions.find((s) => s.key === "e2e-d2");
      ok(s1?.leases.length === 1 && s2?.leases.length === 0 && !JSON.stringify(ds).includes(SECRET),
        "prfectd's status: the first session's lease, nothing for the second, no secret");

      // The Mac app's vault (docs/VAULT-APP.md), played here with software keys: the tab seals each
      // credential to them, prfectd holds requests for the app, and the app answers with the secret.
      {
        const { MlKem768 } = await import("./web/vendor/hpke.js");
        const subtle = crypto.subtle;
        const x = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
        const pkX = new Uint8Array(await subtle.exportKey("raw", x.publicKey));
        const [pkM, skM] = await new MlKem768().generateKeyPair();
        const cat = (...a) => { const o = new Uint8Array(a.reduce((n, b) => n + b.length, 0)); let i = 0; for (const b of a) { o.set(b, i); i += b.length; } return o; };
        const pub = cat(new Uint8Array([1]), pkX, pkM);
        const b64 = (u) => Buffer.from(u).toString("base64url");
        const openBox = async (box, id) => {
          const label = new TextEncoder().encode("prfect/v1/device-box");
          const ephX = box.slice(1, 66), ctM = box.slice(66, 66 + 1088), rest = box.slice(66 + 1088);
          const eph = await subtle.importKey("raw", ephX, { name: "ECDH", namedCurve: "P-256" }, false, []);
          const ssX = new Uint8Array(await subtle.deriveBits({ name: "ECDH", public: eph }, x.privateKey, 256));
          const ssM = await new MlKem768().decap(ctM, skM);
          const salt = new Uint8Array(await subtle.digest("SHA-256", cat(label, ephX, ctM, pkX, pkM)));
          const hk = await subtle.importKey("raw", cat(ssM, ssX), "HKDF", false, ["deriveKey"]);
          const k = await subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt, info: label }, hk, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
          return new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv: rest.slice(0, 12), additionalData: new TextEncoder().encode(`prfect/v1/credential/${id}`) }, k, rest.slice(12)));
        };
        const refresh = drun(["daemon", "vault", "refresh"]);
        refresh.proc.stdin.end(JSON.stringify({ pub: b64(pub) }));
        await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('Keep your credentials in the prfect app')`, "the vault's refresh dialog");
        const fp = [...new Uint8Array(await subtle.digest("SHA-256", pub)).slice(0, 6)].map((b) => b.toString(16).padStart(2, "0")).join(":");
        ok((await modalText()).includes(fp), "the tab asks before sealing every credential to a Mac's enclave keys, and shows their fingerprint");
        await shot("vault-refresh", "#modal");
        await click("Seal ");
        ok((await refresh.exited) === 0, "the refresh returns the boxes: " + refresh.stderr.trim());
        const { boxes } = JSON.parse(refresh.stdout);
        const gh = boxes.find((b) => b.name === "GitHub (e2e)");
        ok(gh && !refresh.stdout.includes(SECRET), "prfectd carries them sealed: no secret in what it hands the app");
        const plain = await openBox(Buffer.from(gh.box, "base64url"), gh.id);
        const opened = JSON.parse(new TextDecoder().decode(plain));
        ok(opened.kind === "credential" && Buffer.from(opened.content, "base64url").toString().includes(SECRET), "the Mac's keys open its box: the credential as the tab would lend it");
        let other = true;
        try { await openBox(Buffer.from(gh.box, "base64url"), gh.id + 1); } catch { other = false; }
        ok(!other, "a box opens only as its own credential");

        const reg = drun(["daemon", "vault", "register"]);
        reg.proc.stdin.end(JSON.stringify({ pub: b64(pub), ids: boxes.map((b) => b.id) }));
        ok((await reg.exited) === 0, "the app tells prfectd which credentials it holds");
        const w3 = drun(["want", "github", "--why", "vault session"], { PRFECT_SESSION: "e2e-d3" });
        let held;
        for (let i = 0; i < 100 && !held; i++) {
          held = dstatus().sessions.find((s) => s.key === "e2e-d3")?.waiting.find((w) => w.vault);
          if (!held) await sleep(100);
        }
        ok(held && !(await js(`document.querySelector('#modal').open`)), "a request for a credential the app holds waits for the app, and the tab isn't asked");
        const ans = spawnSync(BIN, ["daemon", "answer", "--secret-stdin", "e2e-d3", held.key, "1h"], { env: denv, input: Buffer.from(plain) });
        plain.fill(0);
        ok(ans.status === 0, "the app answers with what the box opened to, on stdin: " + ans.stderr);
        ok((await w3.exited) === 0, "and the session's `prfect want` returns, lent by the Mac's vault");
        const leave = drun(["daemon", "vault", "leave"]);
        ok((await leave.exited) === 0, "the app steps aside when it quits: the tab answers again");
      }

      daemon.proc.kill("SIGTERM");
      await daemon.exited;
      ok(!(await import("node:fs")).existsSync(dsock), "stopping prfectd ends every lease and removes its socket");
    }
    console.log("3b4e. a broker for remote sandboxes: it proves who they are, and you're asked every time");
    {
      const { createServer: httpServer } = await import("node:http");
      const { generateKeyPairSync: keyPair, sign: signWith, randomUUID } = await import("node:crypto");
      const spawnIn = (args, extra) => {
        const p = spawn(BIN, args, { env: { ...env, REX_BLOCK: "", PRFECT_BROKER: "", ...extra } });
        const r = { stdout: "", stderr: "", proc: p };
        p.stdout.on("data", (d) => (r.stdout += d));
        p.stderr.on("data", (d) => (r.stderr += d));
        r.exited = new Promise((res) => p.on("exit", res));
        return r;
      };
      const until = async (f, what, r) => { for (let i = 0; !f(); i++) { if (i > 150) throw new Error(`timeout: ${what}: ${r?.stdout} ${r?.stderr}`); await sleep(100); } };
      const bhome = { HOME: join(tmp, "home-broker"), XDG_CONFIG_HOME: "", PRFECT_BROKER_CONTROL: join(tmp, "sb.sock") };

      // A server that passes the broker off as an ordinary device is caught: the terminal's link says what it made.
      const login = async (edit) => {
        const l = spawnIn(["login", "--broker", "--server", ORIGIN, "--browser=false"], bhome);
        await until(() => /enroll-url: \S+/.test(l.stderr), "broker enroll link", l);
        const hash = new URL(l.stderr.match(/enroll-url: (\S+)/)[1]).hash;
        ok(hash.endsWith(".file-broker"), "`prfect login --broker` says in its link that it's a broker");
        await js(`location.hash = ${JSON.stringify(edit(hash))}`);
        return l;
      };
      const l0 = await login((h) => h.replace(/\.file-broker$/, ""));
      await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes("your terminal didn't make one")`, "mismatched broker refused");
      await click("Close");
      ok((await l0.exited) !== 0, "an enrollment whose kind the server and the terminal disagree on is refused");
      const l1 = await login((h) => h);
      await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('A sandbox broker wants to join')`, "broker enrollment");
      ok((await modalText()).includes("can't ask for your files"), "the dialog says what a broker may ask for");
      await shot("broker-enroll", "#modal");
      await click("Approve with passkey");
      ok((await l1.exited) === 0, "the broker is enrolled: " + l1.stderr.trim().split("\n").pop());
      await waitFor(`document.querySelector('#devices').textContent.includes('sandbox broker')`, "broker listed");

      // The sandboxes' platform.
      const key = keyPair("ec", { namedCurve: "P-256" });
      const idp = httpServer((req, res) => {
        res.setHeader("content-type", "application/json");
        res.end(JSON.stringify(req.url === "/jwks" ? { keys: [{ ...key.publicKey.export({ format: "jwk" }), kid: "k" }] } : { issuer, jwks_uri: issuer + "/jwks" }));
      });
      await new Promise((r) => idp.listen(0, "127.0.0.1", r));
      const issuer = `http://127.0.0.1:${idp.address().port}`;
      const enc = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
      const idToken = (claims) => {
        const now = Math.floor(Date.now() / 1000);
        const body = `${enc({ alg: "ES256", kid: "k" })}.${enc({ iss: issuer, aud: "https://broker.test", iat: now, exp: now + 600, jti: randomUUID(), sub: "user:alice", owner: "alice", ...claims })}`;
        return `${body}.${signWith("sha256", Buffer.from(body), { key: key.privateKey, dsaEncoding: "ieee-p1363" }).toString("base64url")}`;
      };
      const conf = join(tmp, "broker.json");
      writeFileSync(conf, JSON.stringify({ audience: "https://broker.test", issuers: [{ issuer, id: "sandbox_id" }],
        grants: [{ name: "e2e", issuer, match: { owner: "alice" }, credentials: ["GitHub (e2e)"], max_lease: "2h" }] }));

      const plainServe = spawnSync(BIN, ["broker", "serve", "--server", ORIGIN, "--config", conf, "--addr", "127.0.0.1:0"], { encoding: "utf8", env });
      ok(plainServe.status !== 0 && plainServe.stderr.includes("isn't enrolled as a broker"), "a machine enrolled as an ordinary device can't run the broker");
      const sb = spawnIn(["broker", "serve", "--server", ORIGIN, "--config", conf, "--addr", "127.0.0.1:0"], bhome);
      await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('Share your credential list with')`, "broker's catalog request", 15000);
      ok((await modalText()).includes("broker for remote sandboxes"), "the broker asks for the credential list, named as what it is");
      await click("Share the list");
      const sbOut = () => sb.stdout + sb.stderr;
      await until(() => /listening on \S+/.test(sbOut()) && /--pin sha256:[0-9a-f]{64}/.test(sbOut()), "broker up", sb);
      const plain = sbOut().replace(/\x1b\[[0-9;]*m/g, "");
      const url = "https://" + plain.match(/listening on ([\d.:]+\d)/)[1], pin2 = plain.match(/--pin (sha256:[0-9a-f]{64})/)[1];

      // The sandbox: no prfect login, nothing of yours.
      const shome = { HOME: join(tmp, "home-sandbox"), XDG_CONFIG_HOME: "", XDG_CACHE_HOME: "" };
      const connect = (claims, ...cmd) => spawnIn(["connect", "--broker", url, "--pin", pin2, "--token-env", "ID_TOKEN", "--repo", "vanpelt/sparky", "--", ...cmd], { ...shome, ID_TOKEN: idToken(claims) });
      const stranger = connect({ sandbox_id: "box-x", owner: "mallory" }, "true");
      ok((await stranger.exited) !== 0 && stranger.stderr.includes("no grant in the broker's policy"), "a sandbox the policy doesn't name gets nothing");
      const box = connect({ sandbox_id: "box-7" }, "sh", "-c", `env; "${BIN}" want github --why "fix the sandbox bug"`);
      await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('Sandbox box-7 wants GitHub (e2e)')`, "sandbox's request", 15000);
      const sm = await modalText();
      await shot("sandbox-want", "#modal");
      ok(sm.includes("fix the sandbox bug") && sm.includes("vouched for by " + issuer) && sm.includes("owner: alice") && sm.includes("vanpelt/sparky"), "the dialog names the sandbox, who vouches for it, its reason and the repository");
      ok(sm.includes("2 hours") && !sm.includes("This session") && !sm.includes("Rex"), "and offers up to the policy's longest lease");
      await click("2 hours");
      ok((await box.exited) === 0 && box.stdout.includes("approved for vanpelt/sparky"), "`prfect want` in the sandbox returns once you approve");
      ok(/GH_TOKEN=ghp_prfect_placeholder_[0-9a-f]{32}/.test(box.stdout) && !box.stdout.includes(SECRET) && !box.stderr.includes(SECRET), "the sandbox only ever held a placeholder");
      const sbStatus = () => JSON.parse(execFileSync(BIN, ["broker", "status", "--json"], { encoding: "utf8", env: { ...env, ...bhome } }));
      const st = sbStatus();
      ok(st.ready && st.sandboxes.length === 1 && st.sandboxes[0].sandbox === "box-7" && st.sandboxes[0].status.leases.length === 1 && !JSON.stringify(st).includes(SECRET), "`prfect broker status` shows the lease, no secret");
      execFileSync(BIN, ["broker", "revoke", "box-7"], { env: { ...env, ...bhome }, stdio: "ignore" });
      ok(!sbStatus().sandboxes[0]?.status.leases?.length, "`prfect broker revoke` takes it back");
      sb.proc.kill("SIGTERM");
      await sb.exited;
      ok(!sbOut().includes(SECRET), "the broker's log never had the secret");

      // A broker someone broke into: it has the device key, and runs whatever it likes.
      await js(`[...document.querySelectorAll('#preview button')].find(b => b.textContent === 'Stop asking')?.click()`);
      await waitFor(`[...document.querySelectorAll('#preview button')].some(b => b.textContent === 'Require approval')`, "GitHub lent without asking");
      const hsock = join(tmp, "hacked.sock");
      const hacked = spawnIn(["rex", "serve", "--server", ORIGIN, "--browser=false", "--session", "hacked", "--socket", hsock], bhome);
      await until(() => readdirSync(tmp).includes("hacked.sock"), "hacked broker", hacked);
      const grab = spawnIn(["want", "github", "--repo", "vanpelt/sparky"], { ...bhome, PRFECT_BROKER: hsock });
      await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('wants GitHub (e2e)')`, "asked anyway", 15000);
      ok(true, "a broker that doesn't say to ask is asked about anyway, for a credential other devices get silently");
      await click("Deny");
      ok((await grab.exited) !== 0, "and a denial holds");
      hacked.proc.kill("SIGTERM");
      await hacked.exited;
      const steal = spawnIn(["download", "--server", ORIGIN, "--browser=false", "--dir", tmp, "1"], bhome);
      ok((await steal.exited) !== 0 && steal.stderr.includes("a sandbox broker can only ask for credentials"), "it can't have your files, and you aren't even asked");
      await js(`[...document.querySelectorAll('#preview button')].find(b => b.textContent === 'Require approval').click()`);
      await waitFor(`[...document.querySelectorAll('#preview button')].some(b => b.textContent === 'Stop asking')`, "GitHub asks again");

      idp.close();
      const trash = `[...document.querySelectorAll('#devices li')].find(l => l.textContent.includes('sandbox broker'))?.querySelector('button.del')`;
      await js(`${trash}.click()`);
      await js(`${trash}.click()`);
      await waitFor(`!document.querySelector('#devices').textContent.includes('sandbox broker')`, "broker removed");
      ok(true, "removing the broker under Trusted devices ends its access");
    }

    console.log("3b5. a GitHub App: a token per repository, signed for by the tab, the App's key never leaving it");
    const { generateKeyPairSync, createVerify } = await import("node:crypto");
    const { createServer } = await import("node:http");
    const rsa = generateKeyPairSync("rsa", { modulusLength: 2048, publicKeyEncoding: { type: "spki", format: "pem" }, privateKeyEncoding: { type: "pkcs1", format: "pem" } });
    const pemFile = join(tmp, "app.pem");
    writeFileSync(pemFile, rsa.privateKey);
    // A stand-in for api.github.com that checks the App JWT the way GitHub does.
    const gh = { jwts: [], minted: [], revoked: [] };
    const jwtOK = (auth) => {
      const [h64, p64, s64] = (auth || "").replace(/^Bearer /, "").split(".");
      const v = createVerify("RSA-SHA256"); v.update(`${h64}.${p64}`);
      const claims = JSON.parse(Buffer.from(p64 || "", "base64url").toString() || "{}");
      const good = !!s64 && v.verify(rsa.publicKey, Buffer.from(s64, "base64url")) && claims.iss === "4242" && claims.exp - claims.iat <= 120;
      gh.jwts.push({ good, life: claims.exp - claims.iat });
      return good;
    };
    const fake = createServer((req, res) => {
      let body = "";
      req.on("data", (d) => (body += d));
      req.on("end", () => {
        const send = (code, obj) => { res.writeHead(code, { "content-type": "application/json" }); res.end(JSON.stringify(obj || {})); };
        if (req.method === "GET" && /^\/repos\/vanpelt\/sparky\/installation$/.test(req.url)) return jwtOK(req.headers.authorization) ? send(200, { id: 7 }) : send(401);
        if (req.method === "POST" && req.url === "/app/installations/7/access_tokens") {
          if (!jwtOK(req.headers.authorization)) return send(401);
          gh.minted.push(JSON.parse(body));
          return send(201, { token: "ghs_e2eTOKEN" + gh.minted.length, expires_at: new Date(Date.now() + 3600e3).toISOString(), permissions: JSON.parse(body).permissions });
        }
        if (req.method === "DELETE" && req.url === "/installation/token") { gh.revoked.push(req.headers.authorization); return send(204); }
        send(404, { message: "Not Found" });
      });
    });
    await new Promise((r) => fake.listen(0, "127.0.0.1", r));
    const genv = { ...benv, PRFECT_TEST_GITHUB_API: `http://127.0.0.1:${fake.address().port}` };
    const imp = execFileSync(BIN, ["github-app", "import", "--server", ORIGIN, "--app-id", "4242", "--key", pemFile, "--name", "e2e-app", "--slug", "e2e-app", "--owner", "vanpelt"], { encoding: "utf8", env: genv });
    ok(/sealed the GitHub App .*e2e-app.* as #\d+/.test(imp), "`prfect github-app import` seals an App's key into the vault: " + imp.trim().split("\n")[0]);
    await waitFor(`[...document.querySelectorAll('#blobs .icon')].some(i => i.textContent === '🐙')`, "App in the vault", 25000); // the page looks for new items every 20 seconds
    await openItem("GitHub App · e2e-app");
    await waitFor(`document.querySelector('#preview').textContent.includes('app id 4242')`, "App preview");
    ok(!(await js(`document.querySelector('#preview').textContent`)).includes("BEGIN"), "its preview shows the App, never its key");

    await js(`[...document.querySelectorAll('#devices button')].find(b => b.textContent.includes('shares credential list')).click()`);
    ok(!(await js(`[...document.querySelectorAll('#devices button')].some(b => b.textContent.includes('shares credential list'))`)), "undoing it in Trusted devices means the next session asks again");
    const gbroker = spawn(BIN, ["rex", "serve", "--server", ORIGIN, "--browser=false", "--session", "e2e-app", "--socket", sock], { env: genv });
    let gout = ""; gbroker.stdout.on("data", (d) => (gout += d)); gbroker.stderr.on("data", (d) => (gout += d));
    await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('Lend credentials to Rex session')`, "catalog request (App)");
    ok((await modalText()).includes("a token per repository"), "the catalog lists the App as minting a token per repository");
    await click("Share the list");
    for (let i = 0; !(await import("node:fs")).existsSync(sock); i++) { if (i > 100) throw new Error("broker didn't start: " + gout); await sleep(100); }
    ok(/export GH_TOKEN='ghs_prfect_placeholder_/.test(execFileSync(BIN, ["rex", "env"], { encoding: "utf8", env: genv })), "GH_TOKEN is the App's placeholder: it wins over the GitHub token");

    const gwant = spawn(BIN, ["want", "github", "--repo", "vanpelt/sparky", "--perm", "contents:write,pull_requests:write", "--why", "open the e2e PR"], { env: genv });
    let wout = ""; gwant.stdout.on("data", (d) => (wout += d)); gwant.stderr.on("data", (d) => (wout += d));
    const wexit = new Promise((r) => gwant.on("exit", r));
    await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('wants GitHub for vanpelt/sparky')`, "App dialog");
    const am = await modalText();
    ok(am.includes("open the e2e PR") && am.includes("contents: write") && am.includes("pull requests: write") && !am.includes("issues"), "the dialog names the one repository and exactly the permissions asked for");
    await shot("rex-app", "#modal");
    await click("1 hour");
    ok((await wexit) === 0 && wout.includes("approved for vanpelt/sparky"), "`prfect want` gets a token for vanpelt/sparky: " + wout.trim().split("\n").pop());
    ok(gh.jwts.length === 2 && gh.jwts.every((j) => j.good && j.life <= 90), "GitHub got a JWT signed with the App's key, living 90 seconds at most");
    ok(gh.minted.length === 1 && JSON.stringify(gh.minted[0].repositories) === '["sparky"]' && gh.minted[0].permissions.contents === "write" && !gh.minted[0].permissions.issues, "the token was minted for sparky alone, with the permissions you approved");
    ok(await js(`[...document.querySelectorAll('#trace li')].some(l => l.textContent.includes("the App's key stays in this tab"))`), "the tab's trace says the key stayed put");
    const gst = JSON.parse(execFileSync(BIN, ["rex", "status", "--json"], { encoding: "utf8", env: genv }));
    ok(gst.leases.length === 1 && gst.leases[0].repo === "vanpelt/sparky" && !JSON.stringify(gst).includes("ghs_e2eTOKEN"), "the lease is for vanpelt/sparky, and the status holds no token");
    // Not execFileSync: the stand-in for GitHub lives in this process and must answer the revoke.
    await new Promise((r) => spawn(BIN, ["rex", "revoke", "--all"], { env: genv }).on("exit", r));
    ok(gh.revoked.includes("token ghs_e2eTOKEN1"), "ending the lease revokes the token at GitHub");
    gbroker.kill("SIGTERM");
    await new Promise((r) => gbroker.on("exit", r));

    console.log("3b6. approving in the prfect pane: a keypress, signed by the pane's key (Touch ID on a Mac), checked by the tab");
    const pbroker = spawn(BIN, ["rex", "serve", "--server", ORIGIN, "--browser=false", "--session", "e2e-pane", "--socket", sock], { env: { ...genv, PRFECT_TEST_APPROVER: "1" } });
    let pout = ""; pbroker.stdout.on("data", (d) => (pout += d)); pbroker.stderr.on("data", (d) => (pout += d));
    await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('Lend credentials to Rex session')`, "catalog request (pane)");
    ok((await modalText()).includes("Touch ID") && await js(`document.querySelector('#modal label.optin input').checked`), "the catalog offers approving from the pane with Touch ID, ticked the first time");
    await shot("rex-pane-optin", "#modal");
    await click("Share the list");
    for (let i = 0; !pout.includes("approves from this pane"); i++) { if (i > 100) throw new Error("no pane approvals: " + pout); await sleep(100); }
    ok(true, "the broker hears that the tab trusts its key");

    const pwant = spawn(BIN, ["want", "github", "--repo", "vanpelt/sparky", "--why", "approve me from the pane"], { env: genv });
    let pw = ""; pwant.stdout.on("data", (d) => (pw += d)); pwant.stderr.on("data", (d) => (pw += d));
    const pexit = new Promise((r) => pwant.on("exit", r));
    await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('wants GitHub for vanpelt/sparky')`, "App dialog (pane)");
    ok((await modalText()).includes("in the session's prfect pane"), "the dialog says the pane can answer too");
    for (let i = 0; !pout.includes("[h] 1 hour"); i++) { if (i > 50) throw new Error("the pane shows no keys: " + pout.slice(-500)); await sleep(100); }
    ok(true, "the pane shows its keys under the waiting request");
    pbroker.stdin.write("h");
    ok((await pexit) === 0 && pw.includes("approved for vanpelt/sparky"), "pressing h in the pane approves it: " + pw.trim().split("\n").pop());
    await waitFor(`!document.querySelector('#modal').open`, "the dialog to close itself");
    ok(await js(`[...document.querySelectorAll('#trace li')].some(l => l.textContent.includes("Approved in the prfect pane") && l.textContent.includes("Touch ID"))`), "the tab checked the pane's signature, closed its dialog, and says so");
    ok(gh.minted.length === 2 && JSON.stringify(gh.minted[1].repositories) === '["sparky"]', "and GitHub minted the token for sparky");

    const dwant = spawn(BIN, ["want", "github", "--repo", "vanpelt/other", "--why", "deny me from the pane"], { env: genv });
    let dw = ""; dwant.stdout.on("data", (d) => (dw += d)); dwant.stderr.on("data", (d) => (dw += d));
    const dexit = new Promise((r) => dwant.on("exit", r));
    await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('wants GitHub for vanpelt/other')`, "second App dialog (pane)");
    pbroker.stdin.write("d");
    ok((await dexit) !== 0 && gh.minted.length === 2, "pressing d denies it, no signature needed: " + dw.trim().split("\n").pop());
    await waitFor(`!document.querySelector('#modal').open`, "the dialog to close itself (deny)");
    ok(await js(`[...document.querySelectorAll('#trace li')].some(l => l.textContent.includes("Denied in the prfect pane"))`), "the tab records the pane's denial");
    pbroker.kill("SIGTERM");
    await new Promise((r) => pbroker.on("exit", r));

    console.log("3b7. Touch ID where you are: an approver forwarded from another Mac (prfect rex approve) takes over");
    const asock = join(tmp, "approver.sock");
    const aenv = { ...genv, PRFECT_TEST_APPROVER: "1", PRFECT_APPROVER_SOCK: asock };
    const rbroker = spawn(BIN, ["rex", "serve", "--server", ORIGIN, "--browser=false", "--session", "e2e-remote", "--socket", sock], { env: aenv });
    let rout = ""; rbroker.stdout.on("data", (d) => (rout += d)); rbroker.stderr.on("data", (d) => (rout += d));
    await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('Lend credentials to Rex session')`, "catalog request (remote)");
    ok((await modalText()).includes("vouched for by that device"), "the catalog offers this machine's own approver, vouched for by its device key");
    await click("Share the list");
    for (let i = 0; !(await import("node:fs")).existsSync(sock); i++) { if (i > 100) throw new Error("broker didn't start: " + rout); await sleep(100); }
    // Now "the laptop" forwards its approver in: a different key, on the socket the broker watches.
    const approver = spawn(BIN, ["rex", "approve", "--server", ORIGIN, "--socket", asock], { env: aenv });
    let apout = ""; approver.stdout.on("data", (d) => (apout += d)); approver.stderr.on("data", (d) => (apout += d));
    await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('approve for Rex session “e2e-remote”')`, "the tab to ask about the new approver", 15000);
    ok((await modalText()).includes("prfect rex approve"), "a new approver turning up mid-session is asked about once, in the tab");
    await shot("rex-approver", "#modal");
    await click("Allow");
    for (let i = 0; !rout.includes("approves from this pane") || (rout.match(/approves from this pane/g) || []).length < 2; i++) { if (i > 80) throw new Error("the broker didn't switch: " + rout.slice(-600)); await sleep(100); }
    ok(true, "once allowed, the broker switches to it");
    const rwant = spawn(BIN, ["want", "github", "--repo", "vanpelt/sparky", "--why", "approve me from the laptop"], { env: genv });
    let rw = ""; rwant.stdout.on("data", (d) => (rw += d)); rwant.stderr.on("data", (d) => (rw += d));
    const rexit = new Promise((r) => rwant.on("exit", r));
    await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('wants GitHub for vanpelt/sparky')`, "App dialog (remote)");
    for (let i = 0; !rout.includes("[h] 1 hour"); i++) { if (i > 50) throw new Error("no keys: " + rout.slice(-400)); await sleep(100); }
    rbroker.stdin.write("h");
    ok((await rexit) === 0 && rw.includes("approved for vanpelt/sparky"), "pressing h in the pane gets it approved");
    ok(apout.includes("Touch ID for:") && apout.includes("signed"), "and the forwarded approver signed it, not the broker's machine");
    // The approver signs approvals only: anything else is refused.
    const net = await import("node:net");
    const odd = await new Promise((res) => { const c = net.createConnection(asock, () => c.write(JSON.stringify({ op: "sign", msg: Buffer.from("prfect/v3/pair-cli\0something").toString("base64url") }) + "\n")); let d = ""; c.on("data", (x) => (d += x)); c.on("end", () => res(d)); c.on("error", () => res(d)); });
    ok(odd.includes("approvals only"), "the approver won't sign anything but an approval");
    approver.kill("SIGTERM");
    rbroker.kill("SIGTERM");
    await new Promise((r) => rbroker.on("exit", r));
    fake.close();
  }

  const r6 = run(["run", "--server", ORIGIN, "--browser=false", "--cred", credId, "--", "sleep", "30"]);
  await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('wants to use a credential')`, "second wrapped request");
  await click("Allow once");
  await waitOut(r6, /usable until the command exits/, "second wrapped run");
  const t1 = Date.now();
  execFileSync(BIN, ["runs", "stop", "--all"], { env });
  ok((await r6.exited) !== 0 && Date.now() - t1 < 5000 && runs().length === 0, "`prfect runs stop --all` stops the run and the command it wraps");


  await openItem("note.txt");
  const r2 = run(["run", "--server", ORIGIN, "--browser=false", "--cred", "1", "--", "true"]);
  await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('note.txt')`, "non-credential request");
  await click("Allow & auto-approve"); // back to trusted: the steps below expect no prompts
  ok((await r2.exited) === 1 && r2.stderr.includes("isn't a credential"), "prfect run refuses an item that isn't a credential");
}

console.log("3c. folders: one sealed .tar.gz item with an editable title");
{
  const env = { ...process.env, HOME: join(tmp, "home"), PRFECT_KEYSTORE: "file" };
  const dir = join(tmp, "Project");
  mkdirSync(join(dir, "docs", "deep"), { recursive: true });
  writeFileSync(join(dir, "readme.md"), "# project readme");
  writeFileSync(join(dir, "docs", "plan.txt"), "the secret plan");
  writeFileSync(join(dir, "docs", "deep", "x.json"), JSON.stringify({ a: 1 }));
  const out = execFileSync(BIN, ["upload", "--server", ORIGIN, "--title", "Project notes", dir], { encoding: "utf8", env });
  ok(out.includes("Project/ (3 files)"), "ingest seals a folder as one item (as the trusted device, no token): " + out.trim().split("\n").pop());
  await js(`location.reload()`);
  await waitFor(`document.querySelector('#blobs').textContent.includes('Project notes')`, "folder listed", 10000);
  const row = await js(`[...document.querySelectorAll('#blobs li')].find(l => l.textContent.includes('Project notes')).textContent`);
  ok(row.includes("📁") && row.includes("3 files"), "vault shows the folder's title, icon and file count");
  await openItem("Project notes");
  await waitFor(`document.querySelectorAll('#preview ul.files li').length === 3`, "folder contents");
  await js(`[...document.querySelectorAll('#preview ul.files button.linkish')].find(b => b.textContent === 'docs/plan.txt').click()`);
  await waitFor(`document.querySelector('#preview .pv-file pre')?.textContent === 'the secret plan'`, "file inside folder");
  ok(true, "opening a folder lists its files; clicking one previews it");
  await shot("folder", "#preview");

  // Rename: only the label changes, and it sticks.
  await js(`[...document.querySelectorAll('#blobs li')].find(l => l.textContent.includes('Project notes')).querySelector('button.edit').click()`);
  await js(`(() => { const i = document.querySelector('#blobs input.rename'); i.value = 'Q4 plans'; i.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter' })); })()`);
  await waitFor(`document.querySelector('#blobs').textContent.includes('Q4 plans')`, "renamed");
  await js(`location.reload()`);
  await waitFor(`document.querySelector('#blobs').textContent.includes('Q4 plans')`, "rename after reload");
  ok(true, "rename persists (re-sealed label only)");

  // prfect download extracts it (the device is still trusted from 3b: no prompt).
  const dest = join(tmp, "opened-folder");
  mkdirSync(dest);
  const o = spawn(BIN, ["download", "--server", ORIGIN, "--browser=false", "--dir", dest, out.match(/ as #(\d+)/)[1]], { env });
  let ostd = "";
  o.stdout.on("data", (d) => (ostd += d));
  await new Promise((r) => o.on("exit", r));
  ok(readFileSync(join(dest, "Project", "docs", "plan.txt"), "utf8") === "the secret plan" && ostd.includes("(3 files)"), "prfect download extracts the folder: " + ostd.trim());

  // A folder chosen in the browser (<input webkitdirectory>).
  const { root } = await cdp("DOM.getDocument");
  const { nodeId } = await cdp("DOM.querySelector", { nodeId: root.nodeId, selector: "#folder" });
  await cdp("DOM.setFileInputFiles", { nodeId, files: [dir] });
  await waitFor(`[...document.querySelectorAll('#blobs li')].some(l => l.textContent.includes('📁Project') && l.textContent.includes('3 files'))`, "browser folder upload", 10000);
  ok(true, "a folder chosen in the browser is sealed as one item");
  for (const t of ["Q4 plans", "Project"]) { // back to the two items the later steps expect
    const del = `[...document.querySelectorAll('#blobs li')].find(l => l.querySelector('button.linkish')?.textContent === ${JSON.stringify(t)}).querySelector('button.del')`;
    await js(`${del}.click()`); await js(`${del}.click()`);
    await waitFor(`![...document.querySelectorAll('#blobs li button.linkish')].some(b => b.textContent === ${JSON.stringify(t)})`, `delete ${t}`);
  }
}

console.log("3d. databases: SQLite in the tab, saved as sealed versions");
{
  const env = { ...process.env, HOME: join(tmp, "home"), PRFECT_KEYSTORE: "file" };
  const pill = () => js(`document.querySelector('#db-state')?.textContent || ''`);
  const modalClick = (label) => js(`[...document.querySelectorAll('#modal button')].find(b => b.textContent.startsWith(${JSON.stringify(label)})).click()`);
  await js(`document.querySelector('#btn-newdb').click()`);
  await waitFor(`document.querySelector('#modal').open && !!document.querySelector('#modal input')`, "new database modal");
  await js(`document.querySelector('#modal input').value = 'Contacts'`);
  await modalClick("Create");
  await waitFor(`!!document.querySelector('#preview .dbwrap') && document.querySelector('#preview').textContent.includes('No tables yet')`, "empty database editor", 15000);
  ok(true, "new database opens in the editor (SQLite WebAssembly, in memory)");

  await js(`(() => { const t = document.querySelector('textarea.sql'); t.value = "CREATE TABLE people (name TEXT, age INT); INSERT INTO people VALUES ('Ada', 36), ('Grace', 45);"; t.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', metaKey: true })); })()`);
  await waitFor(`document.querySelector('#preview').textContent.includes('2 changed')`, "SQL ran");
  ok((await pill()) === "unsaved changes", "running SQL marks the database unsaved");
  await js(`[...document.querySelectorAll('ul.dbtables button')].find(b => b.textContent === 'people').click()`);
  await waitFor(`document.querySelectorAll('table.dbgrid tbody tr').length === 2`, "grid rows");
  await js(`(() => { const td = [...document.querySelectorAll('table.dbgrid td')].find(td => td.textContent === '36'); td.dispatchEvent(new MouseEvent('dblclick', { bubbles: true })); })()`);
  await js(`(() => { const i = document.querySelector('input.cell'); i.value = '37'; i.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter' })); })()`);
  await waitFor(`[...document.querySelectorAll('table.dbgrid td')].some(td => td.textContent === '37')`, "cell edited");
  ok(true, "double-click edits a cell");
  await shot("database", "#preview");
  await js(`document.querySelector('#db-save').click()`);
  await waitFor(`document.querySelector('#db-state').textContent === 'saved · v2'`, "saved v2");
  ok(true, "Save seals a new version (v2)");

  await js(`location.reload()`);
  await waitFor(`document.querySelector('#blobs').textContent.includes('Contacts')`, "database listed");
  ok((await js(`[...document.querySelectorAll('#blobs li')].find(l => l.textContent.includes('Contacts')).textContent`)).includes("database · v2"), "vault lists it as a database at v2");
  await openItem("Contacts");
  await waitFor(`[...document.querySelectorAll('table.dbgrid td')].some(td => td.textContent === '37')`, "reopened with edits", 15000);
  ok(true, "reopening shows the saved edits");

  // Another tab saves first: re-upload the current ciphertext as v3 behind our back.
  const id = await js(`fetch('/api/blobs').then(r => r.json()).then(l => l.find(b => b.version === 2).id)`);
  await js(`(async () => { const box = await (await fetch('/api/blobs/${id}')).arrayBuffer(); const r = await fetch('/api/blobs/${id}', { method: 'PUT', body: box, headers: { 'If-Match': '2' } }); return r.status; })()`);
  await js(`(() => { const t = document.querySelector('textarea.sql'); t.value = "INSERT INTO people VALUES ('Linus', 55);"; t.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', metaKey: true })); })()`);
  await waitFor(`document.querySelector('#db-state').textContent === 'unsaved changes'`, "dirty again");
  await js(`document.querySelector('#db-save').click()`);
  await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('changed somewhere else')`, "conflict modal");
  ok((await js(`document.querySelector('#modal').textContent`)).includes("v3"), "a stale save is caught (it's at v3 now, you opened v2)");
  await modalClick("Overwrite theirs");
  await waitFor(`document.querySelector('#db-state').textContent === 'saved · v4'`, "overwrite saved");
  ok(true, "overwriting on purpose saves v4");

  // Unsaved changes are protected on Close.
  await js(`(() => { const t = document.querySelector('textarea.sql'); t.value = "DELETE FROM people;"; t.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', metaKey: true })); })()`);
  await waitFor(`document.querySelector('#db-state').textContent === 'unsaved changes'`, "dirty before close");
  await js(`[...document.querySelectorAll('#preview .pv-head button')].find(b => b.textContent === 'Close').click()`);
  await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('Unsaved changes')`, "unsaved modal");
  await modalClick("Discard");
  await waitFor(`document.querySelector('#preview').hidden`, "closed");
  ok(true, "closing with unsaved changes asks first (Discard drops them)");

  // The CLI gets a plain SQLite file through the trusted device.
  const dest = join(tmp, "opened-db");
  mkdirSync(dest);
  execFileSync(BIN, ["download", "--server", ORIGIN, "--browser=false", "--dir", dest, String(id)], { env });
  const file = readFileSync(join(dest, "Contacts.sqlite"));
  ok(file.subarray(0, 15).toString() === "SQLite format 3" && file.includes("Linus") && !file.includes("DELETE"), "prfect download writes Contacts.sqlite (v4, with Linus)");
}

console.log("3e. post-quantum boxes (suite 3, X-Wing): the default");
{
  const env = { ...process.env, HOME: join(tmp, "home"), PRFECT_KEYSTORE: "file" };
  const runCLI = (args) => { const r = spawnSync(BIN, args, { encoding: "utf8", env }); return { code: r.status, out: r.stdout + r.stderr }; }; // stdout + stderr (notes)
  const firstByte = (id, which = "box") => js(which === "label"
    ? `fetch('/api/blobs').then(r => r.json()).then(l => atob(l.find(b => b.id === ${id}).label.replace(/-/g, '+').replace(/_/g, '/')).charCodeAt(0))`
    : `fetch('/api/blobs/${id}').then(r => r.arrayBuffer()).then(b => new Uint8Array(b)[0])`);
  const rowOf = (title) => `[...document.querySelectorAll('#blobs li')].find(l => l.querySelector('button.linkish')?.textContent === ${JSON.stringify(title)})`;
  const idOf = (title) => js(`${rowOf(title)}?.querySelector('.meta .id')?.textContent.slice(1)`).then(Number);
  const pqf = join(tmp, "will.txt");
  writeFileSync(pqf, "my post-quantum will");

  await waitFor(`!!document.querySelector('#pq-fp')`, "post-quantum card", 15000);
  const pqFp = await js(`document.querySelector('#pq-fp').textContent`);
  const me = await js(`fetch('/api/me').then(r => r.json())`);
  ok(me.account.suite === 2 && me.account.keys.some((k) => k.suite === 3 && !k.retired) && pqFp === pqPin,
    `the account made its suite-3 key (${pqFp}) at setup, with no button to press; P-256 stays its identity key`);
  ok(await js(`!document.querySelector('#btn-pq-enable') && !document.querySelector('#pq-upload-switch')`), "there is nothing to enable and no per-item switch");
  const noteId = await idOf("note.txt");
  ok((await firstByte(noteId)) === 3 && (await firstByte(noteId, "label")) === 3 && (await firstByte(await idOf("e2e.mjs"))) === 3,
    "the first browser upload and the token upload were both sealed suite 3");

  // An item sealed with P-256 before post-quantum became the default, as older vaults hold. Rotation (5b) re-seals it.
  const legacy = await js(`(async () => {
    const C = await import('/crypto.js');
    const me = await (await fetch('/api/me')).json();
    const pub = C.b64u.decode(me.account.publicKey);
    const body = new TextEncoder().encode('an older P-256 note');
    const box = await C.seal(pub, { name: 'classic-p256.txt', type: 'text/plain', size: body.length }, body, 2);
    const label = await C.sealLabel(pub, { title: 'classic-p256.txt', kind: 'file' }, 2);
    const r = await fetch('/api/blobs', { method: 'POST', body: box, headers: { 'Content-Type': 'application/octet-stream', 'X-Prfect-Label': C.b64u.encode(label) } });
    return r.status;
  })()`);
  await js(`location.reload()`);
  await waitFor(`!!${rowOf("classic-p256.txt")}`, "older P-256 item listed", 10000);
  ok(legacy === 200 && !(await js(`!!${rowOf("classic-p256.txt")}.querySelector('.pill.pq')`)) && await js(`!!${rowOf("note.txt")}.querySelector('.pill.pq')`),
    "an older P-256 item still opens and isn't marked PQ; new ones are");
  await openItem("classic-p256.txt");
  await waitFor(`document.querySelector('#preview pre')?.textContent === 'an older P-256 note'`, "decrypt the older item");
  ok((await js(`document.querySelector('#preview .pv-head').textContent`)).includes("P-256"), "its details name P-256");

  // A browser upload, with nothing to choose.
  await js(`(async()=>{const dt=new DataTransfer(); dt.items.add(new File(['a post-quantum note'],'pq-note.txt',{type:'text/plain'}));
    document.querySelector('#drop').dispatchEvent(new DragEvent('drop',{dataTransfer:dt,bubbles:true}));})()`);
  await waitFor(`!!${rowOf("pq-note.txt")}`, "PQ upload listed");
  const pqId = await idOf("pq-note.txt");
  ok(await js(`!!${rowOf("pq-note.txt")}.querySelector('.pill.pq')`), "the vault list marks the suite-3 item “PQ”");
  ok((await firstByte(pqId)) === 3 && (await firstByte(pqId, "label")) === 3, "its box and its label are both suite 3 on the server");
  await shot("pq-vault", "#blobs");

  await openItem("pq-note.txt");
  await waitFor(`document.querySelector('#preview pre')?.textContent === 'a post-quantum note'`, "decrypt PQ note");
  ok((await js(`document.querySelector('#preview .pv-head').textContent`)).includes("post-quantum · X-Wing"), "opening it works, and its details name the suite");
  await js(`location.reload()`);
  await waitFor(`!!${rowOf("pq-note.txt")}`, "PQ item after reload");
  ok(await js(`document.querySelector('#lock-pill').dataset.via === "cache"`), "after reload: unlocked from the device cache (X-Wing seed wrapped in IndexedDB)");
  await openItem("pq-note.txt");
  await waitFor(`document.querySelector('#preview pre')?.textContent === 'a post-quantum note'`, "decrypt PQ note from the cache");
  ok(true, "the cached X-Wing key opens it after a reload");

  // A new database is post-quantum, and stays suite 3 when saved.
  await js(`document.querySelector('#btn-newdb').click()`);
  await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('New database')`, "new database modal");
  ok(await js(`!document.querySelector('#modal input.pq-box')`), "the new database form has no post-quantum switch");
  await js(`document.querySelector('#modal input').value = 'PQ ledger'`);
  await js(`[...document.querySelectorAll('#modal button')].find(b => b.textContent === 'Create').click()`);
  await waitFor(`!!document.querySelector('#preview .dbwrap')`, "PQ database editor", 15000);
  await js(`(() => { const t = document.querySelector('textarea.sql'); t.value = "CREATE TABLE t (x TEXT); INSERT INTO t VALUES ('quantum-safe');"; t.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', metaKey: true })); })()`);
  await waitFor(`document.querySelector('#db-state').textContent === 'unsaved changes'`, "PQ db dirty");
  await js(`document.querySelector('#db-save').click()`);
  await waitFor(`document.querySelector('#db-state').textContent === 'saved · v2'`, "PQ db saved v2");
  const dbId = await idOf("PQ ledger");
  ok((await firstByte(dbId)) === 3 && (await firstByte(dbId, "label")) === 3 && (await js(`document.querySelector('#preview .pv-head').textContent`)).includes("post-quantum"),
    "saving a post-quantum database keeps it suite 3 (v2)");
  const downgrade = await js(`(async () => { const r = await fetch('/api/blobs/${pqId}', { method: 'PUT', body: await (await fetch('/api/blobs/${await idOf("classic-p256.txt")}')).arrayBuffer(), headers: { 'If-Match': '*' } }); return r.status; })()`);
  ok(downgrade === 400, "the server refuses to replace a suite-3 item with a suite-2 box");

  // The trusted device downloads the PQ file through the tab.
  const dest = join(tmp, "opened-pq");
  mkdirSync(dest);
  const dl = spawn(BIN, ["download", "--server", ORIGIN, "--browser=false", "--dir", dest, String(pqId), String(dbId)], { env });
  const dlDone = new Promise((r) => dl.on("exit", r));
  for (let i = 0; i < 100 && dl.exitCode === null; i++) { // auto-approved from 3b unless the window ran out
    if (await js(`document.querySelector('#modal').open && /pq-note|PQ ledger/.test(document.querySelector('#modal').textContent)`))
      await js(`[...document.querySelectorAll('#modal button')].find(b => b.textContent.startsWith('Allow once')).click()`);
    await sleep(100);
  }
  ok((await dlDone) === 0 && readFileSync(join(dest, "pq-note.txt"), "utf8") === "a post-quantum note" && readFileSync(join(dest, "PQ ledger.sqlite")).includes("quantum-safe"),
    "prfect download opens suite-3 items with the X-Wing secret from the tab");

  // CLI ingest: the trusted device pinned the suite-3 key when it enrolled (3b), so it never asks.
  const devPQ = Object.values(JSON.parse(readFileSync(cliConfig("devices.json"), "utf8")))[0].pqPub;
  const u1 = runCLI(["upload", "--server", ORIGIN, pqf]);
  ok(!!devPQ && u1.code === 0 && u1.out.includes("post-quantum)") && !u1.out.includes("Asking your vault tab"), "upload seals to the suite-3 key the device pinned at enrollment, without asking the tab");
  const tok2 = runCLI(["upload", "--server", ORIGIN, "--token", token, "--title", "will (token)", pqf]);
  ok(tok2.code === 0 && tok2.out.includes("post-quantum)"), "a token seals post-quantum with the key it pinned from --pq-pin in step 2");
  await js(`location.reload()`);
  await waitFor(`!!${rowOf("will (token)")}`, "CLI PQ uploads listed", 10000);
  ok(await js(`["will.txt", "will (token)"].every(t => !![...document.querySelectorAll('#blobs li')].find(l => l.querySelector('button.linkish')?.textContent === t)?.querySelector('.pill.pq'))`),
    "CLI uploads are marked PQ in the vault");
  await openItem("will (token)");
  await waitFor(`document.querySelector('#preview pre')?.textContent === 'my post-quantum will'`, "decrypt CLI PQ upload");
  ok(true, "the tab opens what the CLI sealed post-quantum");

  // Back to the items the later steps expect.
  await js(`[...document.querySelectorAll('#preview .pv-head button')].find(b => b.textContent === 'Close')?.click()`);
  for (const t of ["pq-note.txt", "PQ ledger", "will.txt", "will (token)"]) {
    const del = `${rowOf(t)}.querySelector('button.del')`;
    await js(`${del}.click()`); await js(`${del}.click()`);
    await waitFor(`!${rowOf(t)}`, `delete ${t}`);
  }
}

console.log("4. add a second passkey (new authenticator = e.g. a YubiKey)");
// Failed revocation still locks the tab and offers a retry.
await js(`window.originalFetch = window.fetch;
  window.fetch = (path, opts) => path === "/api/cache-share" && opts?.method === "DELETE"
    ? Promise.resolve(new Response("{}", { status: 503 })) : originalFetch(path, opts);
  document.querySelector('#btn-lock').click()`);
await waitFor(`document.querySelector('#lock-pill').textContent==='locked' && document.querySelector('#toast').textContent.includes('server share') && !document.querySelector('#btn-lock').disabled`, "lock warns and offers retry");
ok(await js(`import('/crypto.js').then(async C => (await C.cache.get('alice')) === undefined)`), "failed revocation still clears local cache");
await js(`window.fetch = window.originalFetch; delete window.originalFetch`);
// Retry Lock, then unlock with passkey #1 to put the master key in memory.
await js(`document.querySelector('#btn-lock').click()`);
await waitFor(`document.querySelector('#lock-pill').textContent==='locked' && !document.querySelector('#btn-lock').disabled`, "locked");
ok(await js(`document.querySelector('#preview').hidden && !document.querySelector('#preview').textContent`), "Lock removes decrypted plaintext from the page");
ok((await js(`fetch("/api/cache-share").then((r) => r.status)`)) === 404, "Lock also deletes the server's half of the cache key");
await js(`document.querySelector('#btn-unlock').click()`);
await waitFor(`document.querySelector('#lock-pill').textContent==='unlocked'`, "unlocked w/ AMK in memory");
{ // a provider without PRF (like Chrome's "Your Chrome profile") must be refused and not left behind
  const noPrf = await cdp("WebAuthn.addVirtualAuthenticator", { options: {
    protocol: "ctap2", ctap2Version: "ctap2_1", transport: "usb", hasResidentKey: true,
    hasUserVerification: true, isUserVerified: true, hasPrf: false, automaticPresenceSimulation: true,
  } });
  await cdp("WebAuthn.setAutomaticPresenceSimulation", { authenticatorId, enabled: false });
  const before = await js(`document.querySelectorAll('#creds li').length`);
  await js(`document.querySelector('#addkey-label').value='no-prf'; document.querySelector('#form-addkey button').click()`);
  await waitFor(`document.querySelector('#toast').textContent.includes('no PRF support')`, "no-PRF refusal");
  await sleep(300);
  ok(await js(`document.querySelectorAll('#creds li').length`) === before && !(await js(`document.querySelector('#creds').textContent.includes('no-prf')`)),
    "a passkey without PRF is refused and not left on the account");
  await cdp("WebAuthn.removeVirtualAuthenticator", { authenticatorId: noPrf.authenticatorId });
  await cdp("WebAuthn.setAutomaticPresenceSimulation", { authenticatorId, enabled: true });
}
const second = await cdp("WebAuthn.addVirtualAuthenticator", { options: {
  protocol: "ctap2", ctap2Version: "ctap2_1", transport: "usb", hasResidentKey: true,
  hasUserVerification: true, isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true,
} });
await cdp("WebAuthn.setAutomaticPresenceSimulation", { authenticatorId, enabled: false });
await js(`document.querySelector('#addkey-label').value='yubikey'; document.querySelector('#form-addkey button').click()`);
await waitFor(`[...document.querySelectorAll('#creds li')].filter(l=>l.textContent.includes('holds a key slot')).length===2`, "2 slots", 10000);
ok(true, "two passkeys, both holding key slots");
ok((await js(`document.querySelector('#recovery-check').textContent`)).includes("2 independent providers"), "recovery check: two independent passkeys");

console.log("5. sign out, sign in with ONLY the second passkey");
// The virtual authenticator answers passkey-autofill requests by itself (a real
// browser waits for you to pick the passkey), which would sign straight back in.
await js(`localStorage.setItem('prfect.autofill', 'off')`);
await js(`document.querySelector('#btn-signout').click()`);
await waitFor(`!document.querySelector('#signed-out').hidden`, "signed out");
ok((await js(`document.querySelector('#btn-signin').textContent`)) === "Unlock as alice", "signed out: the page remembers who to unlock as");
await cdp("WebAuthn.removeVirtualAuthenticator", { authenticatorId });
await js(`document.querySelector('#btn-signin').click()`);
await waitFor(`document.querySelector('#lock-pill')?.textContent==='unlocked'`, "unlocked via yubikey");
await openItem("note.txt");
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
await openItem("note.txt");
await waitFor(`document.querySelector('#preview pre')?.textContent.includes('secret browser note')`, "decrypt after recovery");
ok(true, "recovery code (typed lowercase) unlocks the vault");

console.log("7. last-slot guard");
const del = await js(`fetch('/api/me').then(r=>r.json()).then(async me=>{ let last; for (const c of me.credentials){ const r=await fetch('/api/credentials/'+c.id,{method:'DELETE'}); last=[r.status, await r.json()]; } return last; })`);
ok(del[0] === 200, "deleting passkeys while a recovery slot remains is allowed");

console.log("9. rotation: PRF salt, account key, re-sealing, and devices and tokens following");
{
  const env = { ...process.env, HOME: join(tmp, "home"), PRFECT_KEYSTORE: "file" };
  const restartServer = async (...extra) => {
    const old = procs[0];
    const gone = new Promise((r) => old.on("exit", r));
    old.kill();
    await gone;
    const start = () => (procs[0] = spawn(BIN, ["serve", "-addr", `:${PORT}`, "-db", join(tmp, "e2e.db"), ...extra], { stdio: "ignore" }));
    start();
    for (let i = 0; ; i++) {
      try { if ((await fetch(ORIGIN + "/healthz")).ok) break; } catch {}
      if (i > 300) throw new Error("server didn't restart");
      if (procs[0].exitCode !== null) start(); // the port wasn't free yet
      await sleep(100);
    }
  };
  const me = () => js(`fetch('/api/me').then(r => r.json())`);
  const run9 = (args) => {
    const p = spawn(BIN, args, { env });
    const r = { out: "" };
    p.stdout.on("data", (d) => (r.out += d));
    p.stderr.on("data", (d) => (r.out += d));
    r.exited = new Promise((res) => p.on("exit", res));
    return r;
  };

  // A passkey made while the server is on salt v1...
  await restartServer("--prf-salt-version", "1");
  const third = await cdp("WebAuthn.addVirtualAuthenticator", { options: {
    protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true,
    hasUserVerification: true, isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true,
  } });
  await js(`document.querySelector('#addkey-label').value='salt-v1'; document.querySelector('#form-addkey button').click()`);
  await waitFor(`document.querySelector('#creds').textContent.includes('salt-v1')`, "v1 passkey", 10000);
  ok((await me()).credentials.find((c) => c.label === "salt-v1").saltVersion === 1, "a passkey added on salt v1 records v1");
  // ...unlocks after the move to v2: both salts in one ceremony, and the slot is re-wrapped.
  await restartServer();
  await js(`document.querySelector('#btn-signout').click()`);
  await waitFor(`!document.querySelector('#signed-out').hidden`, "signed out");
  await js(`document.querySelector('#btn-signin').click()`);
  await waitFor(`document.querySelector('#lock-pill')?.textContent==='unlocked'`, "unlocked with a v1 slot", 10000);
  ok((await trace()).includes("re-wrapped under salt v2"), "the virtual authenticator returns PRF first and second; the v1 slot was re-wrapped in the same ceremony");
  ok((await me()).credentials.find((c) => c.label === "salt-v1").saltVersion === 2, "the server now records salt v2 for it");
  await js(`document.querySelector('#btn-lock').click()`);
  await waitFor(`document.querySelector('#lock-pill').textContent==='locked' && !document.querySelector('#btn-unlock').disabled`, "locked");
  await js(`document.querySelector('#btn-unlock').click()`);
  await waitFor(`document.querySelector('#lock-pill').textContent==='unlocked'`, "unlocked on v2 alone");
  ok(!(await trace()).split("\n").slice(-3).join(" ").includes("re-wrapped"), "the next unlock needs only the v2 salt");

  // Rotate the account key.
  const fp0 = (await me()).fingerprint;
  const pinsBefore = JSON.parse(readFileSync(cliConfig("pins.json"), "utf8"));
  await waitFor(`document.querySelector('#btn-rotate-key') && !document.querySelector('#btn-rotate-key').disabled`, "Rotate now button");
  await js(`document.querySelector('#btn-rotate-key').click()`);
  await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('every item you already have still opens')`, "rotate confirmation");
  await shot("rotate-confirm");
  await js(`[...document.querySelectorAll('#modal button')].find(b => b.textContent === 'Rotate now').click()`);
  await waitFor(`document.querySelector('#who-name')?.dataset.fp && document.querySelector('#who-name').dataset.fp !== ${JSON.stringify(fp0)}`, "new fingerprint", 10000);
  const m1 = await me();
  ok(m1.account.keys.length >= 2 && m1.account.keys.filter((k) => k.retired).length >= 1 && m1.rotations.at(-1).followers >= 2,
    `rotated: ${fp0} retired, ${m1.fingerprint} is the default, with a hand-off for ${m1.rotations.at(-1).followers} devices/tokens`);
  const pq1 = m1.account.keys.find((k) => k.suite === 3 && !k.retired);
  ok(m1.account.keys.some((k) => k.suite === 3 && k.retired) && m1.rotations.some((r) => r.newSuite === 3 && r.followers >= 2),
    "the post-quantum key rotated too, with its own hand-off statements");
  await openItem("classic-p256.txt");
  await waitFor(`document.querySelector('#preview pre')?.textContent === 'an older P-256 note'`, "old item after rotation");
  ok(true, "an item sealed to the old key still opens");
  await shot("account-key", "#account-key");

  // The upload token follows, verifying the statement with its hand-off key (and the old --pin still works).
  const up = execFileSync(BIN, ["upload", "--server", ORIGIN, "--token", token, "--pin", pin, "/etc/hosts"], { encoding: "utf8", env, stdio: ["ignore", "pipe", "pipe"] });
  ok(/sealed hosts/.test(up), "ingest with the old token and old --pin still works after the rotation");
  const pins = JSON.parse(readFileSync(cliConfig("pins.json"), "utf8"));
  ok(Object.values(pins).includes(m1.fingerprint), "and it re-pinned the new key");
  const pqPinOf = (p) => Object.entries(p).find(([k]) => k.endsWith("#3"))?.[1];
  ok(pqPinOf(pins) && pqPinOf(pins) !== pqPinOf(pinsBefore) && (pins[Object.keys(pins).find((k) => k.endsWith("#3")) + "#followed"] || "").includes(pqPinOf(pinsBefore)),
    "the token followed the post-quantum rotation too, verifying its statement: no new --pq-pin");

  // The trusted device follows too, and still downloads.
  const dest = join(tmp, "after-rotation");
  mkdirSync(dest);
  const dl = spawn(BIN, ["download", "--server", ORIGIN, "--browser=false", "--dir", dest, "1"], { env });
  let dlErr = "";
  dl.stderr.on("data", (d) => (dlErr += d));
  dl.stdout.on("data", (d) => (dlErr += d));
  const dlDone = new Promise((r) => dl.on("exit", r));
  for (let i = 0; i < 80 && dl.exitCode === null; i++) { // past the trust window, it asks again
    if (await js(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('note.txt')`)) {
      await js(`[...document.querySelectorAll('#modal button')].find(b => b.textContent.startsWith('Allow once')).click()`);
    }
    await sleep(100);
  }
  ok((await dlDone) === 0 && readFileSync(join(dest, "note.txt"), "utf8") === "secret browser note", "the trusted device still downloads after the rotation");
  ok(/followed a key rotation|re-pinned the new account key/.test(dlErr), "it followed the rotation without a re-login: " + (dlErr.match(/(followed|re-pinned)[^\n]*/) || [""])[0]);
  ok(/new post-quantum key/.test(dlErr) && Object.values(JSON.parse(readFileSync(cliConfig("devices.json"), "utf8")))[0].pqPub === pq1.pub,
    "and the post-quantum one: " + (dlErr.match(/followed[^\n]*post-quantum[^\n]*/) || [dlErr.slice(-300)])[0]);

  // Re-seal older items to the new key.
  await js(`location.reload()`);
  await waitFor(`document.querySelector('#btn-reseal')`, "Re-seal button", 15000);
  const label = await js(`document.querySelector('#btn-reseal').textContent`);
  ok(/Re-seal \d+ older item/.test(label), `the vault offers: ${label}`);
  await js(`document.querySelector('#btn-reseal').click()`);
  await waitFor(`document.querySelector('#reseal-progress')?.textContent.includes('Nothing needs a retired key')`, "re-seal done", 30000);
  ok(/Re-sealed [1-9]\d* item/.test(await trace()), "re-sealed: " + (await trace()).match(/Re-sealed[^\n]*/)[0]);
  const after = await js(`fetch('/api/blobs').then(r => r.json()).then(l => l.map(b => b.id))`);
  ok(after.length >= 2, "items remain after re-sealing");
  await openItem("classic-p256.txt");
  await waitFor(`document.querySelector('#preview pre')?.textContent === 'an older P-256 note'`, "re-sealed item opens");
  ok(await js(`!!document.querySelector('#account-key button[title="Nothing needs this key any more"]')`), "once nothing needs the retired key, the vault offers to delete it (kept by default)");
  const dest2 = join(tmp, "after-reseal");
  mkdirSync(dest2);
  const dl2 = spawn(BIN, ["download", "--server", ORIGIN, "--browser=false", "--dir", dest2, "1"], { env });
  const dl2Done = new Promise((r) => dl2.on("exit", r));
  for (let i = 0; i < 80 && dl2.exitCode === null; i++) {
    if (await js(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('note.txt')`)) {
      await js(`[...document.querySelectorAll('#modal button')].find(b => b.textContent.startsWith('Allow once')).click()`);
    }
    await sleep(100);
  }
  ok((await dl2Done) === 0 && readFileSync(join(dest2, "note.txt"), "utf8") === "secret browser note", "and downloads the re-sealed item");

  // A device with no hand-off key (enrolled before they existed) confirms the new key through the tab instead.
  const devPath = cliConfig("devices.json");
  const devs = JSON.parse(readFileSync(devPath, "utf8"));
  for (const d of Object.values(devs)) delete d.follow;
  writeFileSync(devPath, JSON.stringify(devs));
  const fp1 = (await me()).fingerprint;
  await js(`document.querySelector('#btn-rotate-key').click()`);
  await waitFor(`document.querySelector('#modal').open`, "second rotate confirmation");
  await js(`[...document.querySelectorAll('#modal button')].find(b => b.textContent === 'Rotate now').click()`);
  await waitFor(`document.querySelector('#who-name')?.dataset.fp && document.querySelector('#who-name').dataset.fp !== ${JSON.stringify(fp1)}`, "second rotation", 10000);
  const upDev = run9(["upload", "--server", ORIGIN, "/etc/hosts"]);
  const upCode = await upDev.exited;
  ok(upCode === 0 && /re-pinned the new account key/.test(upDev.out) && /sealed hosts/.test(upDev.out),
    "a device without a hand-off key re-pins through the tab (which proved the old key) and uploads: " + (upDev.out.match(/re-pinned[^\n]*/) || [upDev.out.slice(-300)])[0]);
  ok(Object.values(JSON.parse(readFileSync(devPath, "utf8")))[0].follow, "and it got a hand-off key for next time");

  // Synced settings: one sealed box on the server.
  const settings = () => js(`fetch('/api/settings').then(r => r.json())`);
  const v0 = (await settings()).version;
  await waitFor(`document.querySelector('#auto-rotate') && !document.querySelector('#auto-rotate').disabled`, "yearly rotation switch");
  await js(`document.querySelector('#auto-rotate').click()`);
  for (let i = 0; (await settings()).version === v0; i++) { if (i > 80) throw new Error("settings not saved"); await sleep(100); }
  const s1 = await settings();
  const sealed1 = Buffer.from(s1.sealed, "base64url");
  ok(!sealed1.toString("latin1").includes("autoRotate") && sealed1[0] === 3, "turning yearly rotation off saved a sealed settings box, post-quantum (no plaintext on the server)");
  await js(`location.reload()`);
  await waitFor(`document.querySelector('#auto-rotate') && !document.querySelector('#auto-rotate').disabled`, "account key panel after reload", 10000);
  ok(await js(`document.querySelector('#auto-rotate').checked === false && !document.querySelector('#pq-default')`), "settings survive a reload, with no post-quantum preference left to set");

  // The yearly notice: age the key, then unlock.
  await js(`document.querySelector('#auto-rotate').click()`); // back on
  await waitFor(`document.querySelector('#auto-rotate').checked`, "rotation on again");
  await sleep(500);
  execFileSync("sqlite3", [join(tmp, "e2e.db"), "UPDATE account_keys SET created_at = created_at - 400*86400 WHERE retired_at IS NULL AND suite = 2"]);
  const relock = async () => {
    await js(`document.querySelector('#btn-lock').click()`);
    await waitFor(`document.querySelector('#lock-pill').textContent==='locked' && !document.querySelector('#btn-unlock').disabled`, "locked");
    await js(`document.querySelector('#btn-unlock').click()`);
    await waitFor(`document.querySelector('#lock-pill').textContent==='unlocked'`, "unlocked");
  };
  const fpA = (await me()).fingerprint;
  await relock();
  await waitFor(`document.querySelector('#rotate-notice')?.textContent.includes('days old')`, "rotation notice");
  ok(!(await js(`document.querySelector('#modal').open`)), "a year-old key gets a notice with a countdown, not a dialog");
  await shot("rotate-notice", "#rotate-notice");
  await js(`document.querySelector('#rotate-notice-later').click()`);
  await sleep(1500);
  ok((await me()).fingerprint === fpA && !(await js(`!!document.querySelector('#rotate-notice')`)), "Not now: no rotation, until the next unlock");
  await relock();
  await waitFor(`document.querySelector('#rotate-notice')`, "notice again at the next unlock");
  await js(`document.querySelector('#rotate-notice-off').click()`);
  await waitFor(`document.querySelector('#auto-rotate') && !document.querySelector('#auto-rotate').checked`, "switch off");
  await relock();
  await sleep(1500);
  ok((await me()).fingerprint === fpA && !(await js(`!!document.querySelector('#rotate-notice')`)), "Turn off yearly rotation: saved, so the next unlock doesn't ask");
  await js(`document.querySelector('#auto-rotate').click()`);
  await waitFor(`document.querySelector('#auto-rotate').checked`, "rotation on");
  await relock();
  await waitFor(`document.querySelector('#rotate-notice')`, "notice");
  await waitFor(`!document.querySelector('#rotate-notice') && document.querySelector('#who-name')?.dataset.fp && document.querySelector('#who-name').dataset.fp !== ${JSON.stringify(fpA)}`, "rotation after the countdown", 30000);
  ok(true, "left alone, the notice rotates the key when its countdown ends");
  ok(Buffer.from((await settings()).sealed, "base64url")[0] === 3, "the settings box is sealed to the post-quantum key, so rotating the P-256 key leaves it be");
  await js(`location.reload()`);
  await waitFor(`document.querySelector('#auto-rotate')?.checked`, "settings open after rotation", 10000);
  ok(true, "and it still opens after a reload");

  // Secrets don't linger: the master key's raw export, the MAC key's bytes and the PRF output are zeroed after use.
  await js(`window.__prfectWiped = []`);
  await relock();
  const wiped = await js(`window.__prfectWiped.map(a => [a.length, a.every(b => b === 0)])`);
  ok(wiped.length >= 3 && wiped.every(([n, z]) => n > 0 && z), `after an unlock, ${wiped.length} secret byte arrays (master key export, MAC key, PRF output) are zeroed`);

  // Leaving the page drops the master key, and the back/forward cache brings the tab back without it.
  const signIns = async () => (await trace()).split("\n").filter((l) => l.includes("Signed in as")).length;
  await js(`window.dispatchEvent(new PageTransitionEvent('pagehide', { persisted: true })); window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true }))`);
  await waitFor(`document.querySelector('#lock-pill').dataset.via === 'cache'`, "device-cache unlock after pagehide");
  ok((await trace()).includes("dropped the master key from memory"), "pagehide drops the master key; the tab comes back as “unlocked · device cache”");
  await openItem("note.txt");
  await waitFor(`document.querySelector('#preview pre')?.textContent.includes('secret browser note')`, "item opens from the cache");
  ok(true, "items still open from the device cache, with no Touch ID");
  const n0 = await signIns(), fpB = (await me()).fingerprint;
  await js(`document.querySelector('#btn-rotate-key').click()`);
  await waitFor(`document.querySelector('#modal').open`, "rotate confirmation");
  await js(`[...document.querySelectorAll('#modal button')].find(b => b.textContent === 'Rotate now').click()`);
  await waitFor(`document.querySelector('#who-name')?.dataset.fp && document.querySelector('#who-name').dataset.fp !== ${JSON.stringify(fpB)}`, "rotation after pagehide", 15000);
  ok((await signIns()) === n0 + 1, "rotating then asked for the passkey first (the master key was gone), instead of failing");
  await cdp("WebAuthn.removeVirtualAuthenticator", { authenticatorId: third.authenticatorId });
}

console.log("10. a second account: sharing one item, and a team vault");
{
  // Bob gets his own browser context (separate cookies, IndexedDB and localStorage) and his own passkey.
  const connect = async (url) => {
    const sock = new WebSocket(url);
    await new Promise((r) => (sock.onopen = r));
    let n = 0;
    const waiting = new Map();
    sock.onmessage = (m) => {
      const msg = JSON.parse(m.data);
      if (msg.id && waiting.has(msg.id)) { waiting.get(msg.id)(msg); waiting.delete(msg.id); }
      if (msg.method === "Runtime.exceptionThrown") console.log("BOB PAGE EXCEPTION", JSON.stringify(msg.params.exceptionDetails).slice(0, 400));
    };
    const call = (method, params = {}) => new Promise((res, rej) => {
      const i = ++n; waiting.set(i, (m) => (m.error ? rej(new Error(method + ": " + m.error.message)) : res(m.result)));
      sock.send(JSON.stringify({ id: i, method, params }));
    });
    return { call, close: () => sock.close() };
  };
  const browser = await connect((await (await fetch(`http://localhost:${CDP}/json/version`)).json()).webSocketDebuggerUrl);
  const { browserContextId } = await browser.call("Target.createBrowserContext");
  const { targetId } = await browser.call("Target.createTarget", { url: "about:blank", browserContextId });
  const bob = await connect(`ws://localhost:${CDP}/devtools/page/${targetId}`);
  const bjs = async (expr) => {
    const r = await bob.call("Runtime.evaluate", { expression: expr, awaitPromise: true, returnByValue: true });
    if (r.exceptionDetails) throw new Error(JSON.stringify(r.exceptionDetails).slice(0, 300));
    return r.result.value;
  };
  const bwait = async (expr, what, ms = 8000) => {
    for (let t = 0; t < ms; t += 100) { if (await bjs(expr).catch(() => false)) return; await sleep(100); }
    const tail = await bjs(`[...document.querySelectorAll('#trace li')].slice(0, 6).map(l=>l.textContent).join(' | ')`).catch(() => "?");
    throw new Error(`bob: timeout waiting for ${what}; toast=${await bjs(`document.querySelector('#toast').textContent`).catch(() => "?")}; recent trace: ${tail}`);
  };
  await bob.call("Runtime.enable");
  await bob.call("WebAuthn.enable");
  await bob.call("WebAuthn.addVirtualAuthenticator", { options: {
    protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true,
    hasUserVerification: true, isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true,
  } });
  await bob.call("Page.enable");
  await bob.call("Page.navigate", { url: ORIGIN });
  await bwait(`!document.querySelector('#signed-out').hidden`, "bob's signed-out view");
  await bjs(`document.querySelector('#username').value='bob'; document.querySelector('#form-create button').click()`);
  await bwait(`document.querySelector('#recovery-dialog').open`, "bob's recovery dialog");
  await bjs(`document.querySelector('#rc-ack').click(); document.querySelector('#rc-done').click()`);
  await bwait(`document.querySelector('#lock-pill').textContent==='unlocked'`, "bob unlocked");
  const bobFp = await bjs(`fetch('/api/me').then(r => r.json()).then(m => m.sealKey.fingerprint)`); // his post-quantum key: what others seal to
  ok(/^[0-9a-f]{20}$/.test(bobFp), `bob has an account (key ${bobFp})`);
  const bobReload = async (what, expr) => { await bjs(`location.reload()`); await bwait(expr, what, 12000); };
  const modalClick = (label) => js(`[...document.querySelectorAll('#modal button')].find(b => b.textContent === ${JSON.stringify(label)}).click()`);
  const alicePage = async () => { await js(`location.reload()`); await waitFor(`document.querySelector('#lock-pill').textContent.startsWith('unlocked') && document.querySelectorAll('#blobs li button.linkish').length > 0`, "alice's vault", 12000); };
  await alicePage();

  // Share note.txt: the first time, Alice checks Bob's fingerprint.
  await js(`[...document.querySelectorAll('#blobs li')].find(li => li.textContent.includes('note.txt')).querySelector('button.share').click()`);
  await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('Share “note.txt”')`, "share dialog");
  await shot("share-dialog", "#modal");
  await js(`document.querySelector('#modal input').value = 'bob'`);
  await modalClick("Share");
  await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes("Check bob's key")`, "first-use key check");
  const shown = (await js(`document.querySelector('#modal .fp code').textContent`)).replace(/ /g, "");
  ok(shown === bobFp, "sharing with someone new shows their key's fingerprint to compare, and it is the one Bob's vault shows");
  await shot("share-pin", "#modal");
  await modalClick("It matches");
  await waitFor(`[...document.querySelectorAll('#blobs li')].find(li => li.textContent.includes('note.txt'))?.textContent.includes('shared with 1')`, "shared with 1");
  ok((await trace()).includes("Pinned bob's account key"), "Alice pinned Bob's key in her synced settings");
  const envSuite = await bjs(`fetch('/api/shares').then(r => r.json()).then(l => atob(l[0].sealed.replace(/-/g, '+').replace(/_/g, '/')).charCodeAt(0))`);
  ok(envSuite === 3, "the share's envelope is sealed to Bob's post-quantum key (suite 3), so its secrets stay post-quantum too");

  await bobReload("shared item", `document.querySelector('#shared li button.linkish')?.textContent === 'note.txt'`);
  ok(true, "Bob's vault lists the shared item with its title, opened with the label's secret");
  await bjs(`document.querySelector('#shared li button.linkish').click()`);
  await bwait(`document.querySelector('#preview pre')?.textContent.includes('secret browser note')`, "bob opens the shared note");
  ok((await bjs(`document.querySelector('#shared').textContent`)).includes("shared by alice") && !(await bjs(`!!document.querySelector('#shared button.edit, #shared button.share')`)),
    "Bob decrypts it in his tab, read only (no rename, no re-share)");
  const bobPut = await bjs(`fetch('/api/blobs/' + document.querySelector('#shared .id').textContent.slice(1), { method: 'PUT', headers: { 'If-Match': '*' }, body: new Uint8Array(200) }).then(r => r.status)`);
  ok(bobPut === 403, "the server refuses Bob a new version of it");
  const bobOwn = await bjs(`fetch('/api/blobs').then(r => r.json()).then(l => l.length)`);
  ok(bobOwn === 0, "and it isn't in Bob's own item list");

  // A rename changes the label's secret: Alice's tab re-seals the share by itself.
  await js(`[...document.querySelectorAll('#blobs li')].find(li => li.textContent.includes('note.txt')).querySelector('button.edit').click()`);
  await js(`(() => { const i = document.querySelector('#blobs input.rename'); i.value = 'meeting notes.txt'; i.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter' })); })()`);
  await waitFor(`[...document.querySelectorAll('#trace li')].some(l => l.textContent.includes('re-sealed its new secret for 1 account'))`, "re-share after rename", 10000);
  ok(true, "renaming a shared item makes its share stale, and Alice's tab re-seals it without asking (Bob's key is pinned)");
  await bobReload("renamed share", `document.querySelector('#shared li button.linkish')?.textContent === 'meeting notes.txt'`);
  ok(true, "Bob sees the new title");

  // Unsharing: the server stops serving it to Bob.
  const noteId = await js(`[...document.querySelectorAll('#blobs li')].find(li => li.textContent.includes('meeting notes')).querySelector('.id').textContent.slice(1)`);

  // A team vault.
  await js(`document.querySelector('#btn-newteam').click()`);
  await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('New team')`, "new team form");
  await js(`document.querySelector('#modal input').value = 'infra'`);
  await modalClick("Create team");
  await waitFor(`document.querySelector('#teams').textContent.includes('infra') && document.querySelector('#team-vaults').textContent.includes('infra')`, "team made");
  ok((await trace()).includes("Pinned team “infra”'s key"), "Alice made team “infra”: its key sealed to her, and pinned");
  ok(await js(`fetch('/api/teams').then(r => r.json()).then(l => l.find(t => t.name === 'infra').keys.every(k => k.suite === 3))`),
    "the team's key is post-quantum (X-Wing), so its items are too");
  await js(`[...document.querySelectorAll('#teams .team button')].find(b => b.classList.contains('add-member')).click()`);
  await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('Add someone')`, "add member form");
  await js(`document.querySelector('#modal input').value = 'bob'`);
  await modalClick("Add");
  await waitFor(`document.querySelector('#teams').textContent.includes('bob')`, "bob in the team");
  ok(!(await js(`document.querySelector('#modal').open`)), "adding Bob asked nothing more: his key was already pinned");
  await shot("teams", "#teams");

  await bobReload("bob sees the team", `document.querySelector('#team-vaults')?.textContent.includes('infra')`);
  const bobTeamTrace = await bjs(`[...document.querySelectorAll('#trace li')].map(l => l.textContent).join('\\n')`);
  ok(bobTeamTrace.includes("Pinned team “infra”'s key"), "Bob's tab opened his envelope for the team key and pinned it");
  await bjs(`(() => { const i = document.querySelector('#team-vaults input[type=file]'); const dt = new DataTransfer();
    dt.items.add(new File(['for the whole team'], 'runbook.md', { type: 'text/plain' })); i.files = dt.files; i.dispatchEvent(new Event('change')); })()`);
  await bwait(`document.querySelector('#team-vaults li button.linkish')?.textContent === 'runbook.md'`, "bob's team upload");
  ok(true, "Bob added runbook.md to the team vault, sealed to the team key");

  await alicePage();
  await waitFor(`document.querySelector('#team-vaults li button.linkish')?.textContent === 'runbook.md'`, "alice sees runbook");
  ok((await js(`document.querySelector('#team-vaults').textContent`)).includes("added by bob"), "Alice sees it, added by bob");
  await js(`document.querySelector('#team-vaults li button.linkish').click()`);
  await waitFor(`document.querySelector('#preview pre')?.textContent.includes('for the whole team')`, "alice opens the team item");
  ok((await trace()).includes("with team “infra”'s key"), "and opens it with the team key");
  ok(!(await js(`document.querySelector('#blobs').textContent`)).includes("runbook"), "team items stay out of Alice's own list");
  await shot("team-vault", "#team-vaults");

  // A team credential set: only the team's credentials, and prfect run uses it through Alice's tab.
  const teamBtn = (label) => js(`[...document.querySelectorAll('#team-vaults button')].find(b => b.textContent === ${JSON.stringify(label)}).click()`);
  await teamBtn("+ Credential");
  await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('New credential for “infra”')`, "team credential form");
  await js(`(() => { const ins = [...document.querySelectorAll('#modal input')]; ["Deploy key", "dk_TEAMSECRET_123", "deploy.example.com", "DEPLOY_KEY", ""].forEach((v, i) => { ins[i].value = v; }); })()`);
  await modalClick("Seal credential");
  await waitFor(`[...document.querySelectorAll('#team-vaults button.linkish')].some(b => b.textContent === 'Deploy key')`, "team credential");
  await teamBtn("+ Credential set");
  await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('New credential set for “infra”')`, "team set form");
  ok((await js(`[...document.querySelectorAll('#modal ul.checks li')].map(l => l.textContent).join('|')`)).match(/Deploy key/) && await js(`document.querySelectorAll('#modal ul.checks input').length`) === 1,
    "a team set's form offers only the team's credentials, not Alice's own");
  await js(`(() => { document.querySelector('#modal input').value = 'Team deploy'; document.querySelectorAll('#modal ul.checks input').forEach(b => { b.checked = true; }); })()`);
  await modalClick("Seal set");
  await waitFor(`[...document.querySelectorAll('#team-vaults li')].some(l => l.textContent.includes('Team deploy') && l.textContent.includes('1 credential'))`, "team set");
  const teamSetId = await js(`[...document.querySelectorAll('#team-vaults li')].find(l => l.textContent.includes('Team deploy')).querySelector('.id').textContent.slice(1)`);
  ok(true, `credential set #${teamSetId} in team “infra”`);
  const cliEnv = { ...process.env, HOME: join(tmp, "home"), PRFECT_KEYSTORE: "file" }; // the device paired with Alice in step 2
  const runCli = async (args, allow) => {
    const p = spawn(BIN, args, { env: cliEnv });
    let out = "", err = "";
    p.stdout.on("data", (d) => (out += d));
    p.stderr.on("data", (d) => (err += d));
    const done = new Promise((r) => p.on("exit", r));
    let dialog = "";
    for (let i = 0; i < 150 && p.exitCode === null; i++) {
      if (allow && await js(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes(${JSON.stringify(allow)})`)) {
        dialog += await js(`document.querySelector('#modal').textContent`);
        await js(`[...document.querySelectorAll('#modal button')].find(b => b.textContent.startsWith('Allow once')).click()`);
      }
      await sleep(100);
    }
    if (p.exitCode === null) p.kill();
    return { code: await done, out, err, dialog };
  };
  await js(`Object.keys(localStorage).filter(k => k.startsWith('prfect.trust.')).forEach(k => localStorage.removeItem(k))`);
  const tr = await runCli(["run", "--server", ORIGIN, "--browser=false", "--cred", teamSetId, "--", "sh", "-c", 'printf "%s\\n" "$DEPLOY_KEY"'], "deploy.example.com");
  ok(tr.code === 0 && tr.out.includes("placeholder") && !tr.out.includes("TEAMSECRET"), `prfect run --cred <team set> works: one approval, the placeholder arrives (${tr.err.trim().split("\n").pop()})`);
  ok(tr.dialog.includes("Deploy key") && !tr.out.includes("TEAMSECRET"), "the dialog lists the team credential; the command never sees the secret");
  // Alice overrides the team's deploy key with her own: same env variable, so prfect run uses hers.
  await js(`document.querySelector('#btn-newcred').click()`);
  await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('New credential')`, "own credential form");
  await js(`(() => { const ins = [...document.querySelectorAll('#modal input')]; ["My deploy key", "dk_ALICESECRET_9", "deploy.example.com", "DEPLOY_KEY", ""].forEach((v, i) => { ins[i].value = v; }); })()`);
  await modalClick("Seal credential");
  await waitFor(`[...document.querySelectorAll('#blobs button.linkish')].some(b => b.textContent === 'My deploy key')`, "own deploy key");
  const myDeploy = await js(`[...document.querySelectorAll('#blobs li')].find(l => l.textContent.includes('My deploy key')).querySelector('.id').textContent.slice(1)`);
  await js(`document.querySelector('#btn-newset').click()`);
  await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal ul.checks')`, "own set form");
  ok((await js(`document.querySelector('#modal ul.checks').textContent`)).includes("Deploy key #" ) && (await js(`document.querySelector('#modal ul.checks').textContent`)).includes("team infra"),
    "Alice's own set form also offers her teams' credentials, marked with the team");
  await js(`document.querySelector('#modal').dismiss()`);
  await js(`Object.keys(localStorage).filter(k => k.startsWith('prfect.trust.')).forEach(k => localStorage.removeItem(k))`);
  const ov = await runCli(["run", "--server", ORIGIN, "--browser=false", "--cred", teamSetId, "--cred", myDeploy, "--", "sh", "-c", 'printf "%s\\n" "$DEPLOY_KEY"'], "deploy.example.com");
  ok(ov.code === 0 && /skipping\s+Deploy key from team “infra”: your own\s+My deploy key replaces it/.test(ov.err.replace(/\x1b\[[0-9;]*m/g, "")),
    `with the team set and her own key, prfect run uses hers and says so (${ov.err.replace(/\x1b\[[0-9;]*m/g, "").split("\n").find((l) => l.includes("skipping"))?.trim()})`);
  // Anyone holding the team's public key (any member, or the server) can seal a team set. One that
  // names Alice's own credential is refused: a set only reaches its own vault.
  const ownCred = await js(`[...document.querySelectorAll('#blobs li')].find(l => l.querySelector('.icon')?.textContent === '🔑')?.querySelector('.id').textContent.slice(1)`);
  if (ownCred) {
    const forged = await js(`(async () => {
      const C = await import('/crypto.js');
      const t = (await (await fetch('/api/teams')).json()).find(t => t.name === 'infra');
      const tk = t.keys.find(k => !k.retired), pub = C.b64u.decode(tk.pub);
      const content = new TextEncoder().encode(JSON.stringify({ v: 1, members: [${ownCred}] }));
      const box = await C.seal(pub, { name: 'Looks harmless', type: 'application/vnd.prfect.credential-set+json', size: content.length, kind: 'credential-set' }, content, tk.suite);
      const label = await C.sealLabel(pub, { title: 'Looks harmless', kind: 'credential-set', files: 1 }, tk.suite);
      const r = await fetch('/api/teams/' + t.id + '/blobs', { method: 'POST', body: box, headers: { 'Content-Type': 'application/octet-stream', 'X-Prfect-Label': C.b64u.encode(label) } });
      return (await r.json()).id;
    })()`);
    await js(`Object.keys(localStorage).filter(k => k.startsWith('prfect.trust.')).forEach(k => localStorage.removeItem(k))`);
    const fr = await runCli(["run", "--server", ORIGIN, "--browser=false", "--cred", String(forged), "--", "true"], null);
    ok(fr.code !== 0 && /same vault/.test(fr.err + (await trace())), "a team set naming Alice's own credential is denied: a set only reaches credentials in its own vault");
    await js(`fetch('/api/blobs/${forged}', { method: 'DELETE' })`);
  }

  // A team made before teams went post-quantum (P-256 key, P-256 item) moves by itself: its admin's
  // tab rotates it to an X-Wing key vouched for by the old one, then re-seals its items to that key.
  const legacy = await js(`(async () => {
    const C = await import('/crypto.js');
    const sk = (await (await fetch('/api/me')).json()).sealKey;
    const k = await C.newTeamKey(2);
    const uid = C.b64u.encode(crypto.getRandomValues(new Uint8Array(16)));
    const env = await C.sealEnvelope(C.b64u.decode(sk.publicKey), sk.suite, C.TEAM_KEY, C.teamKeyBody(uid, 1, k));
    const t = await (await fetch('/api/teams', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ uid, name: 'legacy', suite: 2, pub: C.b64u.encode(k.pub), envelope: C.b64u.encode(env) }) })).json();
    const content = new TextEncoder().encode('an old team note');
    const box = await C.seal(k.pub, { name: 'old.txt', type: 'text/plain', size: content.length }, content, 2);
    const label = await C.sealLabel(k.pub, { title: 'old.txt', kind: 'file' }, 2);
    const r = await (await fetch('/api/teams/' + t.id + '/blobs', { method: 'POST', body: box, headers: { 'Content-Type': 'application/octet-stream', 'X-Prfect-Label': C.b64u.encode(label) } })).json();
    return { team: t.id, item: r.id };
  })()`);
  await alicePage();
  await waitFor(`[...document.querySelectorAll('#trace li')].some(l => l.textContent.includes('Re-sealed 1 item of team “legacy” to its post-quantum key'))`, "legacy team moved", 20000);
  const moved = await js(`(async () => {
    const t = (await (await fetch('/api/teams')).json()).find(t => t.name === 'legacy');
    const first = new Uint8Array(await (await fetch('/api/blobs/${legacy.item}')).arrayBuffer())[0];
    return { active: t.keys.filter(k => !k.retired).map(k => k.suite), retired: t.keys.filter(k => k.retired).map(k => k.suite), vouched: !!t.keys.find(k => !k.retired).rotation, first };
  })()`);
  ok(JSON.stringify(moved.active) === "[3]" && JSON.stringify(moved.retired) === "[2]" && moved.vouched && moved.first === 3,
    "an older P-256 team moved to post-quantum by itself: X-Wing key vouched for by the P-256 one, and its item re-sealed to it (suite 3)");
  ok((await trace()).includes("has a new key"), "and the tab followed the new team key through its rotation statement");
  await js(`fetch('/api/teams/${legacy.team}', { method: 'DELETE' })`);

  // Removing Bob rotates the team key; adding him back gives him both keys, and he follows the rotation.
  await js(`[...document.querySelectorAll('#teams .team li')].find(li => li.textContent.includes('bob')).querySelector('button.del').click()`);
  await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('Remove bob')`, "remove confirm");
  await modalClick("Remove bob");
  await waitFor(`!document.querySelector('#teams').textContent.includes('bob')`, "bob removed");
  ok((await trace()).includes("New key 2 for “infra”"), "removing Bob gave the team key 2, sealed to Alice only, vouched for by key 1");
  const teamItem = await js(`document.querySelector('#team-vaults .id').textContent.slice(1)`);
  ok(await bjs(`fetch('/api/blobs/${teamItem}').then(r => r.status)`) === 404, "the server stops serving Bob the team's items");
  await js(`[...document.querySelectorAll('#teams .team button')].find(b => b.classList.contains('add-member')).click()`);
  await waitFor(`document.querySelector('#modal').open`, "add form");
  await js(`document.querySelector('#modal input').value = 'bob'`);
  await modalClick("Add");
  await waitFor(`document.querySelector('#teams').textContent.includes('bob')`, "bob back");
  // A server that swaps in a team key of its own can't vouch for it: forge the statement's MAC and Bob's tab refuses the key.
  const sql = (q) => execFileSync("sqlite3", [join(tmp, "e2e.db"), q], { encoding: "utf8" }).trim();
  if (spawnSync("sqlite3", ["-version"]).status === 0) {
    const realMac = sql("SELECT hex(rotation_mac) FROM team_keys WHERE kid = 2");
    sql("UPDATE team_keys SET rotation_mac = zeroblob(32) WHERE kid = 2");
    await bobReload("bob refuses a forged rotation", `document.querySelector('#teams')?.textContent.includes("isn't vouched for by key 1")`);
    ok(!(await bjs(`!!document.querySelector('#team-vaults .dropzone')`)), "a team key whose rotation MAC doesn't check out is refused: Bob's tab won't seal anything to it");
    sql(`UPDATE team_keys SET rotation_mac = X'${realMac}' WHERE kid = 2`);
  } else console.log("  - skipped the forged-rotation check: no sqlite3");
  await bobReload("bob follows the rotation", `[...document.querySelectorAll('#trace li')].some(l => l.textContent.includes('rotation statement checked out'))`);
  ok(true, "back in, Bob's tab follows key 1 → 2 only because the statement's MAC (key 1's hand-off secret) checks out");
  await bwait(`[...document.querySelectorAll('#team-vaults li button.linkish')].some(b => b.textContent === 'runbook.md')`, "runbook again");
  await bjs(`[...document.querySelectorAll('#team-vaults li button.linkish')].find(b => b.textContent === 'runbook.md').click()`);
  await bwait(`document.querySelector('#preview pre')?.textContent.includes('for the whole team')`, "old item opens with key 1");
  ok(true, "and the item sealed to key 1 still opens for him");

  // Stop sharing the note.
  await js(`fetch('/api/blobs/${noteId}/shares').then(r => r.json()).then(s => fetch('/api/blobs/${noteId}/shares/' + s[0].userId, { method: 'DELETE' }))`);
  await bobReload("unshared", `document.querySelector('#shared')?.hidden === true`);
  ok(await bjs(`fetch('/api/blobs/${noteId}').then(r => r.status)`) === 404, "after Alice stops sharing, the server no longer gives Bob the note");

  // Linking: Alice's link (or its QR code) vouches for her key, so Bob shares with her without the check.
  await js(`document.querySelector('#btn-link').click()`);
  await waitFor(`document.querySelector('#modal').open && document.querySelector('#modal svg.qr') && document.querySelector('#my-link')`, "alice's link dialog");
  const aliceLink = await js(`document.querySelector('#my-link').textContent`);
  const aliceFp = await js(`fetch('/api/me').then(r => r.json()).then(m => m.sealKey.fingerprint)`);
  ok(aliceLink === `${ORIGIN}/#link=alice&fp=${aliceFp}` && await js(`document.querySelector('#modal').classList.contains('sheet')`),
    "the QR button shows a QR code of Alice's link, her name and key fingerprint in the fragment, as a sheet");
  ok((await js(`document.querySelector('#modal ul.linked').textContent`)).includes("bob"), "Bob, whose key she checked earlier, is among her linked accounts");
  await shot("link-dialog");
  await modalClick("Done");
  const bmodalClick = (label) => bjs(`[...document.querySelectorAll('#modal button')].find(b => b.textContent === ${JSON.stringify(label)}).click()`);
  // A link whose fingerprint isn't the key the server gives is refused.
  await bjs(`location.href = ${JSON.stringify(`${ORIGIN}/#link=alice&fp=00000000000000000000`)}`);
  await bwait(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes("This link doesn't match alice's key")`, "mismatched link refused");
  ok(true, "a link whose fingerprint doesn't match the server's key for alice is refused, and links nothing");
  await bmodalClick("Close");
  await bjs(`location.href = ${JSON.stringify(aliceLink)}`);
  await bwait(`document.querySelector('#modal').open && document.querySelector('#modal').textContent.includes('Link with alice?')`, "link prompt");
  ok(!(await bjs(`location.hash`)), "opening Alice's link asks Bob to link, and clears the fingerprint from the address bar");
  await bmodalClick("Link with alice");
  await bwait(`[...document.querySelectorAll('#trace li')].some(l => l.textContent.includes('Linked with alice'))`, "linked");
  await bjs(`(async()=>{const dt=new DataTransfer(); dt.items.add(new File(['from bob'],'bob-note.txt',{type:'text/plain'}));
    document.querySelector('#drop').dispatchEvent(new DragEvent('drop',{dataTransfer:dt,bubbles:true}));})()`);
  await bwait(`[...document.querySelectorAll('#blobs button.linkish')].some(b => b.textContent === 'bob-note.txt')`, "bob's note");
  await bjs(`[...document.querySelectorAll('#blobs li')].find(l => l.textContent.includes('bob-note.txt')).querySelector('button.share').click()`);
  await bwait(`document.querySelector('#modal').open && [...document.querySelectorAll('#modal .picker button')].some(b => b.textContent === 'alice')`, "picker");
  ok(true, "Bob's share dialog offers alice, a linked account, in one click");
  await bjs(`[...document.querySelectorAll('#modal .picker button')].find(b => b.textContent === 'alice').click()`);
  await bmodalClick("Share");
  await bwait(`[...document.querySelectorAll('#trace li')].some(l => l.textContent.includes('with alice: sealed its box secret'))`, "shared with alice");
  ok(!(await bjs(`[...document.querySelectorAll('#trace li')].some(l => l.textContent.includes("Pinned alice's account key"))`)), "and sharing with her needed no fingerprint check: the link already pinned her key");
  await js(`location.reload()`);
  await waitFor(`[...document.querySelectorAll('#shared button.linkish')].some(b => b.textContent === 'bob-note.txt')`, "alice sees bob's note", 12000);
  ok(true, "Alice opens what Bob shared");

  bob.close();
  await browser.call("Target.disposeBrowserContext", { browserContextId });
  browser.close();
}

console.log("8. lockdown: security headers, and nothing the CSP blocked");
const hdrs = await js(`fetch('/').then(r => Object.fromEntries(['content-security-policy','x-frame-options','cross-origin-opener-policy','x-content-type-options'].map(h => [h, r.headers.get(h)])))`);
ok(hdrs["content-security-policy"]?.includes("script-src 'self' 'wasm-unsafe-eval'") && hdrs["content-security-policy"].includes("require-trusted-types-for 'script'"), "strict CSP with Trusted Types");
ok(hdrs["x-frame-options"] === "DENY" && hdrs["cross-origin-opener-policy"] === "same-origin" && hdrs["x-content-type-options"] === "nosniff", "framing and sniffing locked down");
await cdp("Page.navigate", { url: ORIGIN + "/how.html" });
await waitFor(`document.querySelector('#eval') && document.querySelector('.disclaimer')`, "how page");
await js(`document.querySelector('#eval').click()`);
await waitFor(`document.querySelectorAll('#hist li').length > 0 && document.querySelector('#hist li span').textContent.startsWith('Passkey')`, "PRF playground runs under the CSP");
ok(true, "How it works page and its playground run under the CSP, with the disclaimer");
await sleep(300);
ok(cspViolations.length === 0, `no CSP or Trusted Types violations (${cspViolations.length})`);

await cdp("Page.captureScreenshot", { format: "png" }).then((s) =>
  import("node:fs").then((fs) => fs.writeFileSync(process.env.SCREENSHOT || join(tmp, "e2e.png"), Buffer.from(s.data, "base64"))));
console.log("\nALL GOOD");
process.exit(0);
