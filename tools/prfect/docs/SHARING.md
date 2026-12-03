# Sharing: one item with another account, and team vaults

**Status (Nov 2026): built**, in the web vault (`teams.go`, the teams section of `web/app.js`, envelopes in `web/crypto.js`). `prfect download` and `prfect run` work on team and shared items through your tab. There's no CLI upload to a team yet.

There are two ways to give someone else access:

- **Share one item** with another prfect account. They can open that item and nothing else, read-only.
- **A team vault**: a set of items that every member can open, add to, and edit.

Neither one re-encrypts anything you already have, and the server never holds a key that opens anything.

## Sharing one item

### How it works

Every item is already an HPKE box sealed to your account key (`seal.go`). Opening a box takes two steps:

1. Your private key **decapsulates** the box's ephemeral key into a 32-byte **shared secret**.
2. The secret runs through a key schedule, which gives the AES key and nonce for that box.

The secret is unique to the box. It opens that box and no other, and it says nothing about your private key. `prfect download` already uses it: the tab hands the CLI one box's secret, never the key (`boxSecret` in `crypto.js`, `hpkeKeyNonce` in `pair.go`).

Sharing hands the same secret to another account:

```
your tab:  box ─decap(your private key)→ secret ─seal to Bob's account key→ envelope ─→ server (shares table)
Bob's tab: envelope ─open with Bob's keyring→ secret ─HPKE key schedule→ AES key, nonce ─→ opens the box
```

- **The envelope** is an ordinary sealed box to Bob's post-quantum (X-Wing) account key, or his default key if he has none yet (the server's `SealKey`), named `prfect-share`. It holds the secret for the item and the secret for its title box (the label), plus the item id and owner. Bob's tab refuses an envelope whose id or owner doesn't match the row it came with.
- **It costs about 200 bytes**, whatever the item's size. Nothing is re-encrypted.
- **Opening it** uses `openWithSecret` in `crypto.js`. It runs RFC 9180's base-mode key schedule with WebCrypto HMAC and is checked against Go's `hpkeKeyNonce` in `teams_test.go`, for both suites.

### What each side can do

| | Owner | Recipient | Anyone else |
|---|---|---|---|
| Open it | yes | yes | no (404) |
| Save a new version, rename | yes | no (403) | no |
| Delete it | yes | removes it from their own list only | no |
| Share it with someone else | yes | no: only the owner shares | no |

The server enforces all of this (`BlobAccess` in `teams.go`). Every item route goes through that one check, including `prfect download`'s grant.

### When the item changes

A save, a rename or a re-seal makes a new box, with a new secret. So:

1. The server marks that item's shares **stale** (`ReplaceItem`, `SetItemLabel`).
2. The owner's list shows "shared with N (updating)".
3. The owner's tab seals the new secrets to each recipient whose key it has pinned, in the background (`reshareStale`). It doesn't ask, because the recipient's key is the one already confirmed.
4. Until that happens, the recipient sees "changed: it opens once their vault re-shares it". Their old secret opens nothing on the server any more.

If a recipient's key changed meanwhile, say because they rotated it, the owner's tab doesn't re-seal quietly. It notes this in the activity trace, and the next **Share** dialog asks the owner to confirm the new key.

### Unsharing

**Unsharing deletes the envelope, and the server stops serving the box to that account.** It can't take back:

- a copy they downloaded
- the secret, if they kept it, together with a copy of the ciphertext they kept

That last pair can only come from a recipient who saved the box itself while they had access. Re-saving the item gives it a new secret, which closes this off for future versions.

## Team vaults

### How it works

A team has its own **keyring** (`team_keys`), just like an account: X-Wing key pairs (P-256 for keys from before December 2026), one active, with retired ones kept so older items still open.

- **The server holds only the public keys.** Each private key reaches each member as an **envelope** (`team_envelopes`): a sealed box to that member's account key, named `prfect-team-key`. The envelope holds:
  - the team's uid and the key's number
  - the public and private key
  - a random 32-byte **hand-off secret**
- **Team items are ordinary sealed boxes**, sealed to the team's active key (`blobs.team_id`). A member's tab opens its envelopes into a team ring and opens items with it, the same way it opens its own with the account ring.
- **Opening an envelope is checked.** The tab refuses an envelope whose team uid, key number or public key differs from what the server lists, or whose private key doesn't match its public key (`openTeamKey`).

### Who can do what

| | Admin | Member | Former member | Anyone else |
|---|---|---|---|---|
| Open, add, save, rename items | yes | yes | no | no |
| Delete an item | any | the ones they added | no | no |
| Add people, change roles, remove people, delete the team | yes | no | no | no |
| Leave | yes, if another admin stays | yes | | |

Team vaults hold the same kinds of items as your own: files, databases, credentials, and credential sets. A team credential set holds only that team's credentials, and the tab refuses one that reaches outside its team. Your own sets may include your teams' credentials, and in a run your own credential replaces a team's for the same env variable or header (RUN.md).

A team always keeps at least one admin. The last member deletes the team rather than leaving it. Deleting a team deletes its items for everyone.

### Adding someone

The admin's tab seals **every** team key, retired ones included, to the new member, so they can open everything already in the vault. The server refuses the add unless there's an envelope for each key.

### Removing someone: the team key rotates

Removing someone makes a new team key, so they can't open anything added from then on:

1. The admin's tab makes a new key pair and seals it to everyone who **stays**. The server refuses a rotation unless the envelopes cover exactly the remaining members.
2. It writes a **rotation statement**, "key *n* → key *n+1*", and MACs it with key *n*'s hand-off secret:

   ```
   MAC = HMAC-SHA256(handoff_n, "prfect/v1/team-rotation" ‖ 0 ‖ team uid ‖ 0 ‖ kid ‖ 0 ‖ rotationMessage(old suite, old pub, new suite, new pub, time))
   ```

   `rotationMessage` is the account-rotation statement from `rotation.go`.
3. The server stores the new key, the MAC, the envelopes, and the removal, in one transaction (`RotateTeamKey`). It checks that the old key is still the active one and that the key number is the next one.

**Leaving** removes your own envelopes and marks the team `needs_rotation`. The next time an admin's vault is unlocked, its tab rotates the key by itself.

The removed member keeps whatever they could already open: items they downloaded, and the old team keys if they saved them. The server stops serving them the team's items. Re-sealing old team items to the new key isn't built yet.

## Whose key is it? Pinning

The server answers two questions: "what is Bob's account key?" (`GET /api/users/{name}`) and "what is this team's key?". A dishonest server could answer either one with a key of its own, and then read everything sealed to it. The tab pins both answers in your **synced settings** (the sealed settings box: see ROTATION.md), so all your browsers know them.

### Other accounts' keys

- **The first time you seal something to someone**, whether a share, a team invite or a rotation, the tab shows their key's fingerprint and asks you to compare it with theirs. They read theirs behind the QR button next to their name: by phone, or in person.
- **"It matches"** pins it (`contacts` in the settings). From then on it's silent.
- **Or link first.** The QR button shows your link, `…/#link=<name>&fp=<fingerprint>`, and its QR code. Someone who scans it or opens it gets your key from the server and checks it against the fingerprint in the link. A match pins it, exactly as "It matches" would, and a mismatch is refused. The link came straight from you, so it does the comparing for them. The fingerprint is in the URL fragment, so the server never sees it. Pinned accounts are your **linked accounts**: the QR dialog lists them (and unlinks them), and the share and add-someone dialogs offer them in one click.
- **If the server later reports a different key**, the tab warns you before sealing anything to it. Rotating their account key causes this too, so the dialog says both. Background re-shares never accept a changed key.

### Team keys

- **The first time a member's tab opens a team**, it pins the team's current key (`teamPins`, by team uid). That's trust on first use, like SSH. The team card shows the key's fingerprint, to compare with another member if you want to be sure.
- **After that, the tab follows a new team key only through a chain of rotation statements** whose MACs check out with the hand-off secrets it holds (`verifyTeamKey`).
- **If the chain doesn't check out**, the team shows a warning, and the tab refuses to seal anything to that team. Its items still open, because reading is safe: the tab only opens what its own envelopes allow. The e2e checks this by forging a MAC in the database.

### Why this works against the server

- It never sees a hand-off secret: those live only inside envelopes. So it can't forge a rotation.
- It can't make an envelope for a key the tab has pinned, because it doesn't have the private key.
- What it **can** do: refuse service, drop envelopes, or substitute a key at first contact, before anything is pinned. Comparing fingerprints closes the first-contact gap for people. For teams, a member can compare the team fingerprint with another member.

### What it doesn't cover

- **A removed member colluding with the server.** They still hold the old key's hand-off secret. Together they could forge "old key → a key we control" for members who haven't yet followed the real rotation. Members whose tabs already followed it pinned the real key, so this works only against tabs that haven't been opened since the removal. Fixing it would mean admins signing rotations with a key that leaving members never held, which is a design pass of its own.
- **Who sent it isn't proven.** Envelopes and boxes are sealed to a public key, and anyone can do that. So the server could:
  - make up an item and list it as "shared by alice"
  - add an item to a team and say bob added it

  This reads nothing of yours, because sealing needs no secret. That's the same as an upload token filling your own vault with junk. But don't treat a shared or team item as proof of who wrote it. Signing envelopes with a per-account signing key would fix that.
- **A malicious admin** can add anyone, including an account the server controls. Team trust is only as good as its admins.
- **Malicious JavaScript in your own tab** (see How it works) sees everything you can, as always.

## What the server learns

- **Shares:** who shared which item with whom, and when it changed.
- **Teams:** each team's name (plaintext), who is in it and their role, how many keys it has had, who added each item, and every item's size and time.
- **Never:** item contents, titles, the secrets, or any private key. The *What the server stores* panel shows your shares, teams and envelopes the way the server holds them.

Team names are plaintext so the server can show them before anything is unlocked. Sealing them per member is possible later.

## Post-quantum

- **Envelopes go to the recipient's X-Wing key.** `GET /api/users/{name}`, team member rows and share recipients give each account's `SealKey`: its active suite-3 key once it has one (made at its first passkey unlock), else its default. That is also the fingerprint you compare and pin, and the one your own link and QR code show (`sealKey` in `/api/me`). A contact pinned on their P-256 key from before shows as "key changed" once: compare again.
- **Team keys are X-Wing,** so team items are suite 3. `newTeamKey` makes them; the envelope holds the 32-byte seed, and `openTeamKey` checks it derives the listed public key.
- **Older P-256 teams move by themselves.** When an admin's tab opens a team whose active key is P-256, it rotates it to a new X-Wing key: an ordinary team rotation (`oldSuite: 2`, `suite: 3`), MAC'd with the P-256 key's hand-off secret, so members follow it as they follow any rotation. The server accepts that one move, never back (`RotateTeamKey`).
- **Then its items move.** A member's tab re-seals each of the team's older items, and its title, to the X-Wing key (`moveTeamItem`). The server allows a team item's new version to change suite only when its old suite has no active key in the team. Saving or renaming one re-seals it the same way. A personal item still keeps its suite.

## The API

| Route | Who | What |
|---|---|---|
| `GET /api/users/{name}` | any session | the public-key directory: id, and the key to seal to (`SealKey`: post-quantum if they have one) and its fingerprint |
| `GET /api/shares` | recipient | items shared with you, with your envelopes |
| `GET /api/blobs/{id}/shares` | owner | recipients, their keys, stale or not |
| `PUT /api/blobs/{id}/shares/{uid}` | owner | add or refresh one envelope |
| `DELETE /api/blobs/{id}/shares/{uid}` | owner, or that recipient | unshare |
| `GET /api/teams` | member | your teams: members and their keys, the keyring, your envelopes |
| `POST /api/teams` | any session | `{uid, name, suite, pub, envelope}`: a team, its kid 1, you as admin |
| `DELETE /api/teams/{id}` | admin | the team and its items |
| `POST /api/teams/{id}/members` | admin | `{user, role, envelopes: {kid: …}}`, one for every key |
| `PATCH /api/teams/{id}/members/{uid}` | admin | `{role}`; a team keeps one admin |
| `DELETE /api/teams/{id}/members/me` | member | leave; marks the team for rotation |
| `POST /api/teams/{id}/rotate` | admin | `{kid, suite, pub, at, mac, oldPub, oldSuite, envelopes: {user id: …}, remove: […]}`; `oldSuite` 2 with `suite` 3 moves the team to post-quantum |
| `GET`/`POST /api/teams/{id}/blobs` | member | list or upload team items |

Team items otherwise use the usual `/api/blobs/{id}` routes (`GET`, `PUT`, `PATCH`, `DELETE`), which check `BlobAccess`.

## Tests

- **Go** (`teams_test.go`):
  - the team API: creating, adding (an envelope for every key), roles, member and outsider access, who may delete, rotation (exactly the members who stay, the active old key, the next kid), leaving, the last admin, deleting
  - the share API: owner-only sharing, read-only recipients, stale on replace, refreshing, unsharing
  - **under Node, `crypto.js` unmodified:**
    - a share envelope opens for the recipient and not the owner
    - a secret opens its box and no other
    - suite 3 boxes open from their secret
    - team envelopes refuse a wrong team, kid or key, and a private key that doesn't match
    - Go opens the browser's boxes with the browser's secrets
    - the team rotation statement and MAC match Go's
- **`e2e.mjs` step 10**, Alice and Bob in two browser contexts, each with their own virtual passkey:
  - Alice shares a note, after comparing Bob's fingerprint
  - Bob opens it read-only, and can't save it
  - Alice renames it: the share re-seals by itself, and Bob sees the new title
  - a team: Bob uploads, Alice opens it
  - a team credential set: only the team's credentials are offered, `prfect run` uses it, and a forged team set naming Alice's own credential is denied
  - Alice's own deploy key replaces the team's in a run that has both
  - linking: Alice's QR dialog shows her link (its QR code decodes to it); Bob opens it and links; a link with the wrong fingerprint is refused; Bob then shares with her from the picker, with no fingerprint check
  - removing Bob rotates the key, and he loses access
  - adding him back: his tab refuses a forged rotation MAC, then follows the real one, and the item sealed to key 1 still opens
  - unsharing

## Next

- `prfect upload --team`: a trusted device seals to a team key it pins the way it pins the account key.
- Re-sealing a team's old items to its new key after someone leaves, as **Re-seal** does for account keys.
- Admin-signed team rotations, to close the removed-member collusion gap above.
- Post-quantum team keys, and envelopes that match the item's suite.
