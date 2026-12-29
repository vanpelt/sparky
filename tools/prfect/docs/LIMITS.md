# Limits: what a credential may be used for

A credential's **hosts** say where its secret may go. Its **limits** say which requests there may carry it. prfect refuses anything else with a 403 and doesn't send it. The code is in `limits.go`.

```sh
prfect add github --from-gh --allow read
prfect add oauth https://mcp.linear.app/mcp --allow "MCP /mcp list_*,get_*"
prfect add custom --name Deploys --hosts api.example.com --env DEPLOY_TOKEN \
    --allow "GET /v1/**" --allow "POST /v1/apps/*/deploys"
```

In the vault, open a credential and choose **Limit**, or fill in **Limit to** when you make one. The approval dialogs, `prfect want`, `prfect rex status` and the Mac app show a credential's limits.

## Rules

A request needs to match one rule. No rules means any request to the credential's hosts.

| Rule | Allows |
|---|---|
| `read` | `GET`, `HEAD` and `OPTIONS` on any path, git fetches and clones, and GraphQL queries at a path ending in `/graphql` |
| `GET,HEAD /repos/**` | those methods on those paths. `*` as the method means any |
| `MCP /mcp search_*,get_issue` | an MCP server at that path: its protocol messages, and calls to those tools only |
| `GRAPHQL /graphql` | GraphQL queries at that path, never a mutation or subscription |

In a path, `*` matches within one segment and `**` matches any number of segments. Paths are matched decoded and case-sensitively. A rule covers every host the credential has.

`read` trusts the service to use methods as intended. An API that changes something on a `GET` still can.

## What's refused to be safe

A rule only allows what prfect can read the same way the service will. So a credential with limits also refuses:

- paths with `..`, `//`, `\` or control characters, even encoded more than once
- headers and parameters that change the method (`X-HTTP-Method-Override`, `_method`)
- WebSockets and other upgraded connections
- MCP and GraphQL bodies that aren't plain, uncompressed `application/json`, are over 8 MB, or repeat a key
- GraphQL by persisted-query hash, or with a query string
- MCP methods prfect doesn't know

## Where it's checked

1. **The session's broker, before it asks you,** using the list your tab shared. A request that can't be sent never becomes a question.
2. **The proxy, as it adds the secret,** using the sealed credential itself. `prfect run` has only this check.

Refusals carry `X-Prfect: not-allowed` and say what the limits are. An MCP call gets a JSON-RPC error, so the client sees a refused tool, not a broken server.

A request that carries no secret isn't limited: it's the program's own.

## Changing limits

A lease keeps the limits it was granted with until it ends. Revoke it to apply new ones at once. Limits survive OAuth rotation and `prfect relogin`.

**Older versions refuse these credentials.** One with limits is sealed as version 2. A prfect from before limits answers "unknown credential version 2" and doesn't lend it unlimited. Upgrade every device, and every teammate's, that uses it.

## What can't be limited

- **Google credentials.** Commands get access tokens from the metadata server and make their own requests.
- **AWS, mostly.** Rules work for S3 and other REST-style services. Many others send every action as `POST /`, so use IAM for those.
- **GitHub Apps.** GitHub enforces their permissions (`prfect want --perm`).
- **SSH keys.**
- **Whoever can open the credential.** Limits hold programs that go through the proxy. They don't bind a person or device that can download the item itself.
