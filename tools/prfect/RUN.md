# `prfect run`: use a credential without handing it over

**Status: prototype.** A command can use an API key from your vault without ever seeing it. That's handy for scripts, and especially for AI agents: they can call an API while the key stays out of their reach, out of their logs, and out of anything they might send elsewhere.

```sh
prfect run --cred 12 -- gh api user
prfect run --cred 14 --for 1h -- python agent.py       # 14: a credential set
prfect run --cred 12 --docker -- docker run --rm my-image
eval "$(prfect run --cred 12)"                         # no command: print the variables, keep serving
```

## How it works

1. **You make a credential** in the vault with **+ New credential**. It holds the secret, the **hosts** it may be sent to, and how the tool reads it: an env variable (`GH_TOKEN`), a header (`Authorization: Bearer {secret}`), or both. It's sealed like any other item, so the server learns nothing about it, not even the hosts.
2. **The tab approves it.** `prfect run` is a trusted device asking over the same channel as `prfect download` (see `pair.go`). The dialog names the command and the hosts. The secret is decrypted into the CLI's memory only, never to disk.
3. **The command gets a placeholder.** The env variable holds something like `ghp_prfect_placeholder_3f9c…`. It keeps a well-known prefix such as `ghp_` or `sk-ant-` so tools that check it are happy. The placeholder is never part of the real secret.
4. **A proxy on 127.0.0.1 makes the swap.** `HTTPS_PROXY` points the command at it.
   - **The credential's hosts:** the proxy answers the TLS connection itself, with a certificate from a CA made for this run. It replaces the placeholder with the secret in headers, Basic auth (for git) and the query string, adds the header if the credential has one, and makes the real HTTPS request, checking the real certificate as usual.
   - **Every other host:** tunnelled untouched. A placeholder sent anywhere else is worthless.
   - **Responses:** if an API echoes the key back in a header, it's swapped back to the placeholder.
5. **It works for 15 minutes,** unless the person approving picks **1 hour** or **12 hours** in the dialog. `--for` asks for a length, and the dialog starts on the shortest choice that covers it, but what's picked in the tab wins. After that, requests to the credential's hosts get `403`, and `prfect run` says so.
6. **When the command exits,** the proxy stops, and the CA and secret go with the process. `prfect run` prints how many requests each credential went into, and to which hosts.

## Credential sets

**+ Credential set** groups credentials, the way a folder groups files. `prfect run --cred <set>` asks for all of them in **one** dialog. It lists each credential and the hosts it goes to, and one length covers them all. The tab then hands over each member as the CLI asks, with no more prompts. Each secret still goes only to its own hosts.

- **A set holds references, not copies.** It's a sealed list of credential ids, so one credential can be in several sets, and changing a credential changes every set it's in.
- **Opening a set** shows its members, and **Edit** re-seals it in place.
- **Missing members:** if a member was deleted, the request is denied and says which member is missing.
- **`--cred` repeats,** so sets and single credentials mix.

## Containers (`--docker`)

`--docker` lets containers use the proxy:

- **`docker run …` is rewritten automatically.** That includes `docker container run`, `create`, podman and nerdctl. Two things are added: `--env-file` with the proxy, the placeholders and the CA variables, and a read-only mount of the CA bundle (system roots plus this run's CA) over `/etc/ssl/certs/ca-certificates.crt`. That's the standard bundle on Debian, Ubuntu and Alpine images, and `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS` and friends point at it for everything else. Nothing in the image changes, and nothing is installed into it.
- **Other tools** (Compose, scripts) get `$PRFECT_DOCKER_ENV`, `$PRFECT_DOCKER_CA_BUNDLE` and `$PRFECT_DOCKER_ARGS` to wire in themselves.
- **How the container reaches the proxy:**
  - **Docker Desktop and OrbStack:** containers use `host.docker.internal`, which they forward to the host's 127.0.0.1.
  - **Linux:** the proxy also listens on `docker0`'s address, still behind the run's password.
- **What the env file holds:** the proxy password and the placeholders, never a secret. It's mode 0600 and removed with the rest of the run's files.

Checked on OrbStack with a `FROM scratch` image holding only a static Go client, so the mounted bundle is the only way it can trust anything. The secret reached httpbin.org, and the container held only the placeholder (`TestRunInDocker`).

## The run's CA

The CA is generated in memory for each run, and its private key never touches disk. Its certificate is written to a temporary folder that is removed afterwards.

- **Name-constrained.** The CA is valid only for the credential's hosts, and for no IP address, so even a leaked copy can't vouch for any other site.
- **Added for the command only, not system-wide.** The command trusts it through these variables:

| Variable | Used by |
| --- | --- |
| `SSL_CERT_FILE` (system roots + this CA) | OpenSSL, Python `ssl`, Go, Ruby |
| `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO` | curl, git |
| `REQUESTS_CA_BUNDLE` | Python requests |
| `NODE_EXTRA_CA_CERTS`, plus `NODE_USE_ENV_PROXY=1` so Node's `fetch` uses the proxy | Node |

Checked on macOS with curl, Python's urllib, Node's `fetch` and `gh`:

```sh
PRFECT_TOOLS_TEST=1 go test -run RealTools -v
```

This test sends a made-up token to httpbin.org and api.github.com. With Docker running, it also runs the container test. Tools that ignore these variables or pin certificates won't work this way. That covers Java, which has its own trust store, and Rust tools that bundle their own roots (webpki).

## Base-URL mode

For tools that take a base URL instead of honoring `HTTPS_PROXY`, the proxy also answers plain HTTP:

```
http://127.0.0.1:PORT/<run password>/<host>/<path>   →   https://<host>/<path>, with the secret
```

- `PRFECT_RUN_BASE` holds the address prefix.
- A credential can set `base_url` and `base_url_env`, e.g. `https://api.openai.com/v1` and `OPENAI_BASE_URL`, and the variable is filled in for you.
- No certificate is involved, but only hosts the credential names are forwarded.

## Who can use the proxy

- **Your command and its children.** The proxy wants a password made for each run, which is in its `HTTPS_PROXY` (and in the base-URL path).
- **Not other local users.** Without that password they get `407`.
- **Not much protection from other programs running as you.** They can read the command's environment, or the CLI's memory. That's the same limit as every local secret (see DEVICE-KEYS.md). What this does stop is the command itself leaking the secret: printing it, logging it, committing it, or sending it to the wrong host.

## Limits

- **Your approval hands the secret to the device.** The tab gives the secret to `prfect` on that device for the run. A modified `prfect` binary could keep it, so the tab's trust in the device is what matters, as it is for downloads. For the same reason, the length you pick is enforced by `prfect` itself, not by the tab. The **Trust for 15 min** window auto-approves credentials too, but only for the default 15 minutes; anything longer needs the dialog.
- **Only HTTP over TLS.** No SSH, database connections or other protocols.
- **HTTP/1.1 only towards the command.** Upstream can use HTTP/2.
- **Only headers and the query string are rewritten.** The placeholder isn't replaced in request bodies (e.g. an OAuth form post). Echoed secrets are only scrubbed from response headers, not bodies.
- **An existing corporate proxy (`HTTPS_PROXY`) isn't chained.** The CLI connects to the real hosts directly.
- **Why the per-run CA beats one you trust system-wide:** many tools ignore the system store anyway. Python's requests and pip use certifi's bundle, and Node and Java bundle their own. The per-run CA reaches them through their own variables, lives only as long as the run, and is limited to the credentials' hosts.

## Credential format

The sealed content of an item of kind `credential` (`application/vnd.prfect.credential+json`):

```json
{
  "v": 1,
  "secret": "ghp_…",
  "hosts": ["api.github.com", "*.githubusercontent.com", "ghe.example.com:8443"],
  "env": "GH_TOKEN",
  "header": "Authorization: Bearer {secret}",
  "base_url": "https://api.openai.com/v1",
  "base_url_env": "OPENAI_BASE_URL"
}
```

- `env` and `header` are each optional, but one is required.
- **A credential set** (kind `credential-set`, `application/vnd.prfect.credential-set+json`) is `{"v": 1, "members": [12, 13]}`.
- A bare host means port 443.
- Anyone who can upload can seal an item, so `run.go` validates everything (`parseCredential`) before it uses anything.

## Next steps

- Body rewriting for form-encoded and JSON bodies.
- Chaining an existing `HTTPS_PROXY`.
- Credentials that always ask, ignoring the trust window.
- Short-lived tokens: the tab exchanges a stored refresh token for a fresh access token, so the long-lived secret never leaves the browser at all.
