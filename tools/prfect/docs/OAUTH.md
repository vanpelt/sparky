# OAuth: sign in once, lend short-lived tokens

`prfect add oauth <url>` signs in to a service that speaks OAuth 2.1, the way remote MCP servers do, and keeps the **refresh token** sealed in your vault. A session never holds a login of its own. When a request to the server needs one, prfect trades the refresh token for a short-lived **access token** and puts it in the request's `Authorization` header. An agent that copies what it was given has a token that expires within the hour, for that one server.

This is prfect acting as the OAuth client that agents aren't: the standards in the [MCP authorization spec](https://modelcontextprotocol.io/specification/draft/basic/authorization) (and the wider agent-auth work it builds on) assume a client that keeps its tokens safe. Coding agents keep them in files and environment variables any process running as you can read.

```
$ prfect add oauth https://mcp.linear.app/mcp
Sign in at:
  https://mcp.linear.app/authorize?client_id=…&code_challenge=…&resource=…
✓ sealed Linear as #31: prfect refreshes its tokens for requests to mcp.linear.app
  Signed in with https://mcp.linear.app (client registered: dynamic). Sessions get short-lived access tokens, never the refresh token.
```

The prfect app has the same thing under **New Credential → MCP Server (OAuth)**, and `prfect audit` (and the app's "On This Mac") suggests it for each remote MCP server in Claude Code's `~/.claude.json` or Codex's `~/.codex/config.toml`.

## GitHub through gh

Use a version of gh that supports `gh auth login --expiring` and `gh auth status --no-refresh`. In a terminal outside a broker session, run one of these commands.

- To upgrade an existing vault item, run `prfect relogin github --expiring` (or `prfect relogin '#3' --expiring` for item 3). Complete gh's browser login. This uses HTTPS for Git. The new item replaces the old one in sessions. It does not revoke the old grant at GitHub.
- For a new item, run `gh auth login --hostname github.com --web --expiring` if needed. Then use **New Credential → GitHub → Rotating gh login** or `prfect add github --from-gh --expiring`. Without the flag, import accepts either static or rotating logins. With it, a static login stops the import.

Stop other gh commands first. prfect checks the active github.com account and takes the refresh credential from its keyring or hosts.yml. After the vault accepts it, prfect replaces the local login with a placeholder. There is no `--keep` or restore for a rotating login. If cleanup fails, stop using that login and check the reported store before continuing. A fresh sign-in is required for independent gh use.

In a [broker session](REX.md), gh receives a placeholder and uses the local Unix socket where available. The broker refreshes on demand using GitHub CLI's device client, caches the short-lived access token and seals each replacement refresh token. Use one broker per login. Separate brokers on different machines cannot coordinate a single-use refresh token. If the grant expires or is revoked, repeat the relogin command.

## Cloudflare through Wrangler

In the Mac app, choose **New Credential → Cloudflare → Wrangler OAuth**. The command line equivalent is `prfect add cloudflare --from-wrangler`. Both use the default production login. A new API token is still an option.

- **Discovery** checks `~/.wrangler/config/default.toml` if the legacy directory exists. Otherwise it uses `$XDG_CONFIG_HOME/.wrangler/config/default.toml`, normally `~/Library/Preferences/.wrangler/config/default.toml` on macOS or `~/.config/.wrangler/config/default.toml` on Linux. Named profiles and encrypted stores are unsupported.
- **Transfer** seals the refresh token, discards the old access token and clears the local login after the vault accepts the upload. Stop other Wrangler commands first. If the file changed during upload, prfect warns and leaves it alone. There is no `--keep` or `prfect restore` for this login. Two clients using the same rotating refresh token can invalidate each other. To use Wrangler independently again, run `wrangler login` outside prfect.
- **Use** Wrangler in a prfect session. It sees a placeholder in `CLOUDFLARE_API_TOKEN` and a local `CLOUDFLARE_API_BASE_URL`. prfect clears the inherited `CLOUDFLARE_API_KEY` and `CF_API_KEY` variables in that session because Wrangler prefers global keys. On first approved use, prfect exchanges the refresh token at `https://dash.cloudflare.com/oauth2/token` using Wrangler’s public client ID. The proxy sends the access token to `https://api.cloudflare.com/client/v4`. No interception certificate is needed.
- **Rotation** uses the same cache and resealing as other OAuth credentials. Prefer one prfectd for concurrent sessions. Separate brokers and machines do not coordinate refresh. If saving a rotated token fails, the new token survives only in the running proxy. For an expired or revoked login, `prfect relogin Cloudflare` prints the commands to sign in separately and replace the vault item.

For a login that requires approval, keep `--require-approval` in the replacement command printed by `prfect relogin`. The flag is available for both `--from-wrangler` and `--from-gh`.

If you also have a Cloudflare API token in Keychain, test the OAuth login before removing any unused token. The Cloudflare CLI can keep an encryption key in Keychain too. Leave that key in place.

## Signing in: from the URL alone

| Step | What prfect does | Standard |
| --- | --- | --- |
| Discovery | Asks the URL without a token. Its 401's `WWW-Authenticate: Bearer resource_metadata="…"` says where the server's metadata is; else the well-known URL (with the path, then without). The metadata names its authorization server and scopes. | RFC 9728 |
| | Reads the authorization server's metadata (`oauth-authorization-server`, then OpenID Connect's `openid-configuration`), and checks it names the issuer prfect asked for. | RFC 8414 §3.3 |
| | A server with no metadata at all gets MCP's first spec's defaults: `/authorize`, `/token`, `/register` at its own origin. | MCP 2025-03-26 |
| Registration | If the server takes client ID metadata documents, prfect's client ID is a URL: `<vault>/oauth/client.json` (`https://prfect.cvp.sh/oauth/client.json`), which `prfect serve` answers. The server's consent screen then names prfect's domain. prfect uses it only if the document answers and the fixed loopback port is free. | CIMD (draft) |
| | Else dynamic registration: a public client (`token_endpoint_auth_method: none`), for this sign-in's redirect URI. | RFC 7591 |
| | Else a client you registered yourself: `--client-id` (and `--client-secret` to be prompted for its secret). | |
| Sign-in | The authorization code flow with PKCE (S256) in your browser, back to `http://127.0.0.1:47614/callback` (any free port when that's taken). prfect refuses a server that doesn't say it does S256. | OAuth 2.1, RFC 7636, RFC 8252 |
| | The answer must carry the right `state`, and, when the server sends one, the right `iss`. | RFC 9207 |
| | Every authorization and token request names the server the tokens are for: `resource`, as the server's metadata wrote it. | RFC 8707 |
| | `offline_access` is added to the scopes when the server lists it: a refresh token is the point. A server that issues none is refused, with that hint. | |

What's sealed: `{"sign": "oauth", "secret": <refresh token>, "hosts": [<server's host>], "header": "Authorization: Bearer {secret}", "oauth": {issuer, token_endpoint, client_id, resource, scope, registration, …}}`. A client secret, if there is one, is in `oauth` too, so it's sealed with the rest.

Checked against real servers (discovery only): Linear, Notion and Sentry offer both CIMD and dynamic registration; Atlassian offers dynamic registration; GitHub's MCP server (`api.githubcopilot.com/mcp/`) signs in at `github.com/login/oauth`, which offers neither, so it needs an OAuth App you register (`--client-id`).

## Lending

The credential is intercepted (`HTTPS_PROXY`, prfect's per-session CA), like any header credential. For each request to its host that has no `Authorization` of its own, the proxy adds `Bearer <access token>`:

- **Refreshing.** An access token is used until a minute before it expires (ten minutes when the server didn't say). Requests that need one at the same moment wait for one refresh, never several: a rotating server accepts each refresh token once, and some revoke the whole login when one is used twice. Both hold for the login, not the vault item: after a rotation, sessions lent the old item and the new one share the same access token.
- **Rotation.** When a server rotates its refresh token, prfect immediately uses the replacement in memory. It waits for `prfect oauth-reseal` to seal the new version before forwarding the request. Each successful save points to the previous saved item with `replaces`, even when the session still holds the original lease. The tab hides earlier versions from the catalog. If the history branches, the newest item in the connected rotation history wins.
- **Refused.** A 401 from the server drops the access token it refused, so the next request refreshes. Wrangler’s API-token type check at `GET /client/v4/user/tokens/verify` is an exception. prfect passes its response through without invalidating the OAuth login. `invalid_grant` (or `invalid_client`) when refreshing means the login expired or was revoked: prfectd's health says so, the app offers **Sign In Again**, and `prfect relogin <name>` runs the sign-in again and seals the result with `replaces`.
- **A client's own login wins.** A request that already carries an `Authorization` header (an MCP client that signed in by itself) is left alone. To let prfect lend, remove the client's own login for that server (in Claude Code, from `/mcp`).

What your tab shares with prfectd for the catalog is where the credential signs in (issuer, token endpoint, client ID, resource, scope), never a token or a client secret.

## Limits

- **Your MCP client has to go through prfect.** Sessions get `HTTPS_PROXY`, `NODE_USE_ENV_PROXY=1` and `NODE_EXTRA_CA_CERTS`, which Node's `fetch` honors. That Claude Code's and Codex's MCP clients do too is expected but not yet verified.
- **Bearer tokens.** The access token is still a bearer token while it lasts. Binding it to a key the agent can't reach (DPoP, RFC 9449) is the next step where servers support it.
- **Rotation adds items.** Each rotation creates a new vault item with a new number. Earlier items stay in the vault but may contain unusable tokens. Older tabs omit OAuth metadata. For those tabs the broker shows the highest numbered personal Wrangler OAuth entry when all catalog fields except the ID match. Give different Cloudflare accounts distinct names so older tabs can distinguish them.
- **Concurrent commands.** Use one daemon for shared sessions. Standalone commands sharing a config directory claim each refresh token by digest in `oauth-claims/`. A conflicting or stale command stops before sending the token. Retry with the latest item. A crash during refresh can require a fresh login. Separate machines cannot coordinate this way.
- **One server per credential.** The credential is for the server you signed in to, and its tokens name it (`resource`). A second MCP server, even on the same authorization server, is another `prfect add oauth`.
- **CIMD needs the deployed vault.** prfect's client ID metadata document is served by `prfect serve`; until the vault you use serves it, prfect registers dynamically.

## Next

- Step-up: a server's `403 insufficient_scope` could ask you, in the tab, for the extra scope, and retry, so the agent never sees a consent flow.
- Revoke at the server (RFC 7009) when a credential is deleted, and when a session ends for tokens minted only for it.
- Narrower tokens per session: token exchange (RFC 8693) or `authorization_details` (RFC 9396) where servers support them, with the session as the actor.
