# SQLite databases in the vault

**Stage 1 is built.** Stages 2 and 3 are design notes.

## Stage 1: snapshots (built)

A database is a vault item whose content is a plain SQLite file (`kind: "database"`).

- **Creating.** **+ New database** in the vault makes one. Dropping a `.sqlite`/`.db` file, or `prfect upload`-ing one, also works: it's recognised by the `SQLite format 3\0` header.
- **Editing happens in the tab.**
  - It runs on SQLite's official WebAssembly build (`@sqlite.org/sqlite-wasm`, vendored in `web/vendor/sqlite/` by `sqlite-build/`), loaded only when a database is opened.
  - The database lives **in memory only** (`sqlite3_deserialize`). Nothing goes to OPFS or anywhere else on disk, so no plaintext copy is left behind.
  - `web/db.js` turns on SQLite's defensive mode and `trusted_schema=OFF`, because a database file can come from anyone with an upload token.
- **UI.** A table list, and a grid with editable cells (double-click), **+ Row**, and row delete. There's also a SQL console (⌘/Ctrl+Enter).
- **Saving** (button, or ⌘/Ctrl+S) seals the whole file (`sqlite3_js_db_export`) and `PUT`s it as a new version of the same item.
  - **Versions.** `If-Match: <version>` makes the save compare-and-swap. A stale save gets `409` with the current version, and the UI offers *Save as a copy* or *Overwrite theirs*.
  - **Failure-safe.** The server stores the new object, swaps the row in one transaction, and only then deletes the old object, so a failed save never loses the last good version.
- **Leaving with unsaved changes.** Closing, locking or switching items asks first, and reloading the page warns.
- **The CLI gets a plain `.sqlite` file.** `prfect download <id>` works through the paired tab, like any other item.

**Limits.** Every save re-uploads the whole database, which is fine up to tens of MB (the item limit is 64 MB). There's one writer at a time, with no merging: the version check only stops silent overwrites.

## Stage 2: an encrypted change log ("Litestream, end to end")

The server can't do any of Litestream's server-side work (reading the WAL, compacting, restoring), because it can't read anything. So all of it moves to clients, and the server stores opaque segments in order.

- **A per-database data key.** A random AES-256 key, wrapped to the account key with an HPKE envelope, the same pattern as sharing. Changes are encrypted with it. Sharing a database later means wrapping the key for another account, and a trusted device can be given *one database's* key for a while to sync natively (`prfect db sync`) without the account key.
- **Capture changes with a custom SQLite VFS (storage layer) instead of parsing the WAL.** The VFS sees each page written. On commit it collects the changed pages into a segment: `{seq, prevHash, pages[]}`.
  - Each segment is AES-GCM under the data key, with `(db id, seq, prevHash)` as associated data, so the segments form a hash chain.
  - The server can't read, edit or reorder segments. It *can* withhold the newest ones (a rollback), and catching that needs a counter the devices remember.
- **Storage: a sealed base snapshot plus an append-only list of sealed segments**, ideally uploaded straight to the object store with presigned URLs.
  - **Compaction is client-side:** any unlocked device writes a fresh snapshot and drops old segments.
  - **Restore** = snapshot + segments, decrypted and applied in order.
- **Autosave** every few seconds, with a single-writer **lease** from the server.
- **What leaks:** when you write, and roughly how much (pages per segment). Padding segments to size buckets helps.

The Stage 1 format moves forward cleanly: today's snapshot becomes the first base snapshot.

## Stage 3: editing on several devices at once

Page-level replication assumes one writer. Merging concurrent edits means syncing *logical* changes instead:

- **SQLite's session extension** records row-level changesets and has conflict handlers. Seal each changeset and you have encrypted logical replication.
- **Or a CRDT layer** such as cr-sqlite, where concurrent edits merge automatically.
- **Evolu** already does local-first SQLite in WebAssembly with end-to-end encrypted CRDT sync. The plan would be to borrow its browser-side layers and implement the sync backend ourselves, in Go, on top of the relay and blob store we already have.

## Even further: large databases you don't have to download

Encrypt **each page** separately: AES-GCM with the page number and version as associated data, each page an object or a range in one. Then a read-only VFS fetches pages with HTTP range requests, like `sql.js-httpvfs` but encrypted. A query on a 10 GB database downloads only the pages it touches. The server learns which pages are read, but nothing in them.
