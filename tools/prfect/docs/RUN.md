# `prfect run`: use a credential without handing it over

**Status: prototype.** A command can use an API key from your vault without ever seeing it. That's handy for scripts, and especially for AI agents: they can call an API while the key stays out of their reach, out of their logs, and out of anything they might send elsewhere.

```sh
prfect run --cred 12 -- gh api user
prfect run --cred 14 -- python agent.py                # 14: a credential set
prfect run --cred 12 --docker -- docker run --rm my-image
eval "$(prfect run --cred 12 --for 6h)"                # no command: print the variables, serve for 6h
```

## How it works

1. **You make a credential** in the vault with **+ New credential**. It holds the secret, the **hosts** it may be sent to, and how the tool reads it: an env variable (`GH_TOKEN`), a header (`Authorization: Bearer {secret}`), or both. It's sealed like any other item, so the server learns nothing about it, not even the hosts.
2. **The tab approves it.** `prfect run` is a trusted device asking over the same channel as `prfect download` (see `pair.go`). The dialog names the command and the hosts. The secret is decrypted into the CLI's memory only, never to disk.
3. **The command gets a placeholder.** The env variable holds something like `ghp_prfect_placeholder_3f9c…`. It keeps a well-known prefix such as `ghp_` or `sk-ant-` so tools that check it are happy. The placeholder is never part of the real secret.
4. **A proxy on 127.0.0.1 makes the swap.** There are two ways in:
   - **A credential with a base URL** (OpenAI, Anthropic, any SDK that takes one): its variable, such as `OPENAI_BASE_URL`, points the tool at the proxy over plain HTTP. The proxy makes the real HTTPS request with the secret. No certificate is involved. See [Base-URL mode](#base-url-mode).
   - **gh:** its own config sends everything over a Unix socket prfect listens on, also without a certificate. See [gh](#gh-no-ca).
   - **Every other credential:** `HTTPS_PROXY` points the command at the proxy, as described below.
   - **The credential's hosts, through `HTTPS_PROXY`:** the proxy answers the TLS connection itself, with a certificate from a CA made for this run. It replaces the placeholder with the secret in headers, Basic auth (for git) and the query string, adds the header if the credential has one, and makes the real HTTPS request, checking the real certificate as usual.
   - **Every other host:** tunnelled untouched. A placeholder sent anywhere else is worthless.
   - **Responses:** if an API echoes the key back in a header, it's swapped back to the placeholder.
5. **It works until the command exits.** That ends everything the run made, because each run gets its own placeholders, proxy password and CA, and none of them work after it. A timer on top would mostly break long jobs.
   - **`--for` sets a limit when you want one.** It takes `30m`, `6h`, `1h30m` or `2d`. After that, requests to the credential's hosts get `403`, and `prfect run` says so.
   - **With no command, or for a detached container (`docker run -d`),** nothing else would end the run, so it serves for `--for`, **1 hour** by default, or until Ctrl-C.
   - **The dialog says which:** "until the command exits" or "for 6 hours". You approve or deny.
6. **When the command exits,** the proxy stops, and the CA and secret go with the process. `prfect run` prints how many requests each credential went into, and to which hosts.

## Seeing and stopping runs

```
$ prfect runs
PID    CREDENTIALS              UNTIL             REQUESTS  COMMAND
41233  GitHub #4                command exits     12        gh pr list
41301  GitHub #4, Anthropic #7  16:57 (detached)  3         docker run -d my-agent

$ prfect runs stop 41301      # or --all
```

- **Each run keeps a record** in the user's cache folder (`prfect/runs/<pid>.json`, mode 0600 in a 0700 folder). It holds which credentials, their hosts, the command, the limit and how many requests each secret went into. It never holds a secret, a placeholder or the proxy password.
- **The record goes when the run exits.** If a run was killed outright, `prfect runs` notices that the process is gone, or that its pid now belongs to another program, and clears the record.
- **`prfect runs stop` sends the run SIGTERM.** The run passes it on to the command it wraps, so stopping a run stops its command too. A detached container keeps running, but without the proxy.
- **`--json`** prints the records for scripts.

### From the tab

Runs also show up in the vault under **Trusted devices**, under the device running them, with a **Stop** button. The listing shows the command, credentials, limit and requests, and works from any browser signed in to the vault.

- **What a run reports:** a run registers with the server and checks in every 5 seconds (`runs.go`; the server's side is `runreg.go`). Its report is the same record as `prfect runs`, plus the machine's name, sealed to the account key. The server learns only that a device has a run and when it last checked in. It keeps that in memory, so after a restart each run registers again.
- **Its own key:** registering returns a key that only checks this run in or ends it. A long run doesn't need the device key again, so it doesn't prompt for Touch ID. The exception is registering again after a server restart, once its 30-minute device token has expired.
- **How Stop works:** Stop marks the run on the server. The run sees it at its next check-in, within about 5 seconds, and stops as if `prfect runs stop` had been run: the command it wraps gets SIGTERM.
- **Stopping is best-effort.** A run that can't reach the server keeps working, since the secret is already in its memory, and shows as **not checking in**. A server could also hold back a Stop. On the machine, `prfect runs stop` is the sure way.
- **Other limits:** removing a device removes its runs from the list, and a run that's been silent for 10 minutes is dropped.

## Credential sets

**+ Credential set** groups credentials, the way a folder groups files. `prfect run --cred <set>` asks for all of them in **one** dialog. It lists each credential and the hosts it goes to. The tab then hands over each member as the CLI asks, with no more prompts. Each secret still goes only to its own hosts.

- **A set holds references, not copies.** It's a sealed list of credential ids, so one credential can be in several sets, and changing a credential changes every set it's in.
- **Opening a set** shows its members, and **Edit** re-seals it in place.
- **Missing members:** if a member was deleted, the request is denied and says which member is missing.
- **`--cred` repeats,** so sets and single credentials mix.
- **Team sets.** A team vault has its own **+ Credential set**, built from that team's credentials, and any member can use or edit it (see [SHARING.md](SHARING.md)).
- **A team set stays in its team.** The tab denies a team set that names a credential from anywhere else. Anyone holding the team's public key (any member, or the server) can seal a team set, so without this rule a set that looks harmless could ask for your own GitHub token.
- **Your own sets can use your teams' credentials.** Only you can open your own set, so it may mix your credentials with your teams'.
- **Yours win.** When one run gets both a team's credential and one of your own for the same env variable, or the same header on an overlapping host, `prfect run` drops the team's and says so: `skipping Deploy key from team “infra”: your own My deploy key replaces it`. So a team keeps one set for everyone, and you run it with `--cred <team set> --cred <yours>`, or a set of your own that includes it, to swap in your key. The tab tells the CLI where each credential lives when it hands it over.

## Containers (`--docker`)

`--docker` lets containers use the proxy:

- **With only base-URL credentials, a container needs nothing but the env file.** No bundle is mounted and no CA variable is set, so the image's own trust store is left alone.
- **`docker run …` is rewritten automatically.** That includes `docker container run`, `create`, podman and nerdctl. Two things are added: `--env-file` with the proxy, the placeholders and the CA variables, and, when a credential is intercepted, a read-only mount of the CA bundle (system roots plus this run's CA) over `/etc/ssl/certs/ca-certificates.crt`. That's the standard bundle on Debian, Ubuntu and Alpine images, and `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS` and friends point at it for everything else. Nothing in the image changes, and nothing is installed into it.
- **Detached containers (`docker run -d`):** the `docker` CLI exits right away while the container keeps running, so `prfect run` keeps the proxy up for `--for`, 1 hour by default (Ctrl-C to stop sooner). Only the options before the image count, so `docker run img ls -d` isn't treated as detached.
- **Other tools** (Compose, scripts) get `$PRFECT_DOCKER_ENV`, `$PRFECT_DOCKER_CA_BUNDLE` and `$PRFECT_DOCKER_ARGS` to wire in themselves.
- **How the container reaches the proxy:**
  - **Docker Desktop and OrbStack:** containers use `host.docker.internal`, which they forward to the host's 127.0.0.1.
  - **Linux:** the proxy also listens on `docker0`'s address, still behind the run's password.
- **What the env file holds:** the proxy password and the placeholders, never a secret. It's mode 0600 and removed with the rest of the run's files.

Checked on OrbStack with a `FROM scratch` image holding only a static Go client, so the mounted bundle is the only way it can trust anything. The secret reached httpbin.org, and the container held only the placeholder (`TestRunInDocker`).

## The run's CA

The CA is generated in memory for each run, and its private key never touches disk. Its certificate is written to a temporary folder that is removed afterwards.

- **P-384.** The CA and its leaf certificates use ECDSA P-384, past the 256-bit curves the NSA advisory flags ([POST-QUANTUM.md](POST-QUANTUM.md)).
- **Name-constrained.** The CA is valid only for the hosts of the credentials it intercepts, and for no IP address, so even a leaked copy can't vouch for any other site. With nothing intercepted, it's limited to `.invalid` (RFC 6761) and vouches for nothing real.
- **Only when something needs it.** A run whose credentials all have a base URL writes no CA file and sets none of the variables below.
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

The tool calls the proxy directly, over plain HTTP, instead of being intercepted on its way to the real host:

```
http://127.0.0.1:PORT/<run password>/<host>/<path>   →   https://<host>/<path>, with the secret
```

- **A credential sets `base_url` and `base_url_env`,** for example `https://api.openai.com/v1` and `OPENAI_BASE_URL`, and the variable is filled in for you. The OpenAI, Anthropic and Cloudflare (`CLOUDFLARE_API_BASE_URL` for Wrangler) presets (`prfect add`, and **+ New credential** in the tab) set them. New Cloudflare API-token imports also enable HTTPS interception for clients like curl. Wrangler OAuth uses the local base URL alone. `prfect add custom` takes `--base-url` and `--base-url-env`.
- **`PRFECT_RUN_BASE`** holds the address prefix, for anything else: `$PRFECT_RUN_BASE/<host>/<path>`.
- **No certificate is involved.** Plain HTTP on 127.0.0.1 is safe here: only root can watch loopback traffic, and root could read the secret anyway. Containers reach the proxy at `host.docker.internal` (or `docker0`), and need no CA either.
- **Only hosts the credential names are forwarded.**
- **This is the default for such a credential.** Its hosts aren't in the run's CA, so `HTTPS_PROXY` never adds its secret. A tool that ignores the variable and goes through `HTTPS_PROXY` anyway is tunneled to the real host with its placeholder. It gets a `401` from there, and `prfect run` says once which variable the tool ignored.
- **`"intercept": true`** on the credential lends it through `HTTPS_PROXY` as well, for tools that don't read the variable. `prfect run` then notes when a tool used `HTTPS_PROXY` instead of the base URL. `"intercept": false` on a credential without a base URL means it's reached only at `$PRFECT_RUN_BASE`.
- **In a Rex session,** each pane's base URL names the pane (`…/<password>/@rex-<block>/<host>/…`), the way its `HTTPS_PROXY` user does, so the request you're asked about says which pane wants it.

## gh (no CA)

gh doesn't use `HTTPS_PROXY` or the CA. gh's own config has `http_unix_socket`, which sends every request gh makes over a Unix socket, as plain HTTP, `https://api.github.com` included. When a run (or a Rex session) has a credential for `api.github.com`:

- **gh gets its own config folder.** `GH_CONFIG_DIR` points at a copy of your `config.yml` (aliases, editor, `git_protocol`) with `http_unix_socket` set to a socket prfect listens on. In a Rex session each pane has its own, so the request you're asked about says which pane wants it.
- **prfect forwards each request over TLS** to the host it names, adding the credential to the credential's hosts only, as it would through `HTTPS_PROXY`. It won't go to `localhost`, `*.localhost` or an IP address: the socket is gh's way to GitHub, not to your own services.
- **Your gh login stays out of it.** The copy has no `hosts.yml`, so gh uses `GH_TOKEN` (the placeholder), never your keychain login.
- **git remotes don't change.** gh still recognises `github.com` remotes, and `gh repo clone` saves normal URLs.
- **Not in containers.** Docker Desktop can't reliably carry a Unix socket from the Mac into a container, so gh in a container uses `HTTPS_PROXY` and the CA as before.
- **git itself isn't covered.** It has its own transport, so over HTTPS it still goes through `HTTPS_PROXY` and the CA. Over SSH it goes through prfect's agent, with no CA.

Why not `GH_HOST=github.localhost`, which gh also calls over plain HTTP? It would need `github.localhost` taken out of `NO_PROXY`. Go, curl and Python treat a `localhost` entry as covering every `*.localhost` name, so that would mean sending your local services through prfect too. gh would also skip the proxy and call port 80, where something else (OrbStack, a dev server) may be listening.

Checked with the real gh, whose `HTTPS_PROXY` pointed nowhere and whose `SSL_CERT_FILE` was missing (`PRFECT_TOOLS_TEST=1 go test -run GHOverItsSocket`).

## `NO_PROXY`

prfect sets `NO_PROXY` (and `no_proxy`) to `localhost,.localhost,127.0.0.1,::1`, so requests to this machine's own services never go through the proxy, and then adds the entries of yours it lacks: whatever you already keep off proxies (a corporate network, local service names) stays off prfect's. In a Rex session, your own value comes back when the broker goes.

## AWS (`"sign": "aws-sigv4"`)

AWS SDKs never send their secret: they sign each request with it (Signature Version 4). So the proxy doesn't swap anything. It signs the request again with the real key.

```sh
prfect add aws --profile work          # or --from-env AWS_SECRET_ACCESS_KEY, or it prompts
prfect run --cred 21 -- aws s3 ls
```

- **The command gets:**
  - a placeholder access key ID (`AKIAPRFECT…`) and a throwaway secret, which it signs with;
  - `AWS_SESSION_TOKEN` blanked, so a token from your shell can't go out with the placeholder;
  - `AWS_ENDPOINT_URL=$PRFECT_RUN_BASE/aws`.
- **The proxy finds the real host** from the region and service the request was signed for: `s3.us-west-2.amazonaws.com`, `sts.…`, `dynamodb.…`; global services such as IAM and Route 53 without a region; `.amazonaws.com.cn` in China. A few services sign under another service's name (Bedrock's runtime signs as `bedrock`), so they get their own variable naming the host: `AWS_ENDPOINT_URL_BEDROCK_RUNTIME=$PRFECT_RUN_BASE/aws=bedrock-runtime`, and the same for Bedrock agents and SageMaker runtime.
- **It re-signs** with the same date, scope and signed headers the SDK chose, adds the credential's session token if it has one, and sends the request on. No certificate is involved.
- **Checked with boto3** (S3 put and list with awkward keys, STS, Bedrock runtime, DynamoDB): botocore itself verifies each signature the upstream received (`PRFECT_TOOLS_TEST=1 go test -run AWSWithBoto3`).
- **The credential** is `{"v":1, "sign":"aws-sigv4", "secret":"<secret access key>", "aws_access_key_id":"AKIA…", "aws_session_token":"…" (optional), "hosts":["*.amazonaws.com"]}`. `"intercept": true` also lends it through `HTTPS_PROXY`, with `AWS_CA_BUNDLE` set, for tools that ignore `AWS_ENDPOINT_URL`.
- **Not yet:**
  - chunk-signed uploads (`STREAMING-AWS4-HMAC-SHA256-PAYLOAD`), where each chunk carries its own signature. They're refused with a clear error. boto3 doesn't use them.
  - presigned URLs: they'd point at the proxy, not AWS.
  - SSO and role profiles, which hold no long-lived key.

## Google (`"sign": "google"`)

Google's client libraries never send a key either: they trade it for a short-lived access token. On Google Cloud they get that token from the GCE metadata server. prfect plays that server.

```sh
prfect add google --file deployer-key.json     # a service account key
prfect add google --from-gcloud                # your gcloud application default credentials
prfect run --cred 22 -- python list_buckets.py
```

- **The command gets `GCE_METADATA_HOST`** (and `GCE_METADATA_IP`) pointing at the proxy, over plain HTTP. It gets no key file and needs no CA. Also:
  - `GOOGLE_APPLICATION_CREDENTIALS` is blanked;
  - `CLOUDSDK_CONFIG` points at an empty folder, so your own gcloud login and ADC file aren't found ahead of prfect;
  - `METADATA_SERVER_DETECTION=assume-present`, so Node doesn't probe;
  - `GOOGLE_CLOUD_PROJECT` and `CLOUDSDK_CORE_PROJECT` are set when the key names a project (or with `--project`).
- **The proxy makes the token:**
  - for a service account, it signs the JWT assertion with the real key;
  - for a gcloud user login, it sends the refresh token.

  Either way it asks `oauth2.googleapis.com` and hands the command the access token, kept until 5 minutes before it expires. ID tokens for an audience (`…/identity?audience=`) work for service accounts.
- **The command holds an access token (an hour at most), never the key.** The token goes straight to Google's APIs, gRPC included, so nothing else passes through prfect. In a Rex session, the first token request is what asks you; the project and account names don't.
- **The password:** `GCE_METADATA_HOST` is a host, not a URL, and Node's library drops any path in it. Locally the run's password is the first label of a `*.localhost` name, `<password>[.<pane>].gce.localhost:PORT`, which resolves to loopback. Containers can't resolve that to the host, so they get `host.docker.internal:PORT/<password>/gce`, which Python's and Go's libraries keep but Node's doesn't.
- **Checked** with Python's `google-auth` and Node's `google-auth-library` against a fake token endpoint that verifies the assertion (`PRFECT_TOOLS_TEST=1 go test -run GCEWithGoogleAuth`). gcloud reads the metadata server the same way, but wasn't installed to check.
- **Not covered:** workload identity federation and other `external_account` credentials.

## JWTs (`"sign": "jwt"`)

Some APIs want a short-lived JWT signed with a private key you hold: App Store Connect, Snowflake key-pair auth, Tableau connected apps. The secret is the key, and the proxy mints the token.

```sh
prfect add jwt --name "App Store Connect" --hosts api.appstoreconnect.apple.com \
  --file AuthKey_ABC123.p8 --alg ES256 --kid ABC123 \
  --claim iss=<issuer id> --claim aud=appstoreconnect-v1 --ttl 20m
```

- **Minting:** a request to the credential's hosts gets a fresh token in its header (default `Authorization: Bearer {secret}`), or in place of the placeholder wherever the command put it. The token is kept until a minute before its `exp`.
- **Algorithms:** RS256, ES256, ES384, EdDSA, and HS256 for a shared secret. `iat` (30 seconds early, for clock drift) and `exp` (`--ttl`, at most an hour) are added; `"jti": true` adds a random `jti` to each token.
- **Lent like any header credential:** through `HTTPS_PROXY` with the CA, or by base URL with `--base-url`.
- **The credential:** `{"v":1, "sign":"jwt", "secret":"<PEM>", "hosts":[…], "header":"Authorization: Bearer {secret}", "jwt":{"alg":"ES256", "kid":"…", "claims":{"iss":"…", "aud":"…"}, "ttl":1200}}`. The tab's **+ New credential** form can't take a multi-line PEM yet, so use `prfect add jwt`.

## Who can use the proxy

- **Your command and its children.** The proxy wants a password made for each run, which is in its `HTTPS_PROXY` (and in the base-URL path).
- **Not other local users.** Without that password they get `407`.
- **Not much protection from other programs running as you.** They can read the command's environment, or the CLI's memory. That's the same limit as every local secret (see DEVICE-KEYS.md). What this does stop is the command itself leaking the secret: printing it, logging it, committing it, or sending it to the wrong host.

## Limits

- **Your approval hands the secret to the device.** The tab gives the secret to `prfect` on that device for the run. A modified `prfect` binary could keep it, so the tab's trust in the device is what matters, as it is for downloads. For the same reason, `--for` is enforced by `prfect` itself, not by the tab. The **Allow & auto-approve for 15 min** window approves credentials too, whatever length the run asks for. Its 15 minutes is how long the device's requests skip the dialog, not how long a run lasts.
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
  "base_url_env": "OPENAI_BASE_URL",
  "intercept": false
}
```

- `intercept` is optional. Left out, it's `true` for a credential without a base URL, and `false` for one with a base URL ([Base-URL mode](#base-url-mode)).

- `env` and `header` are each optional, but one is required.
- **A credential set** (kind `credential-set`, `application/vnd.prfect.credential-set+json`) is `{"v": 1, "members": [12, 13]}`.
- A bare host means port 443.
- Anyone who can upload can seal an item, so `run.go` validates everything (`parseCredential`) before it uses anything.

## Next steps

- git over HTTPS with no CA. `url.<base>.insteadOf` can send git to the proxy, but gh reads remotes with the rewrite applied: it then only recognises the repository when the remote is exactly `http://github.localhost/…`, on port 80. git honours `NO_PROXY` even for a URL given its own `http.<url>.proxy`, so it can't be routed to prfect from there. The options are SSH through prfect's agent (`url.git@github.com:.insteadOf`), or short-lived GitHub App tokens given to git directly.
- Body rewriting for form-encoded and JSON bodies.
- Chaining an existing `HTTPS_PROXY`.
- Credentials that always ask, ignoring the trust window.
- Short-lived tokens: the tab exchanges a stored refresh token for a fresh access token, so the long-lived secret never leaves the browser at all.
