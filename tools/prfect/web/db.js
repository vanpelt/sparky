// Database items: a SQLite file, edited in this tab with SQLite's official
// WebAssembly build (web/vendor/sqlite, see sqlite-build/), entirely in
// memory. Nothing is written to OPFS or anywhere else on disk; Save seals a
// snapshot (sqlite3_js_db_export) back into the vault.
//
// Stage 1 of docs/DATABASES.md: whole-file snapshots. Stage 2 would swap Save for
// encrypted page or changeset segments.

let loading;
/** SQLite's WASM module, loaded the first time a database is opened. */
export function loadSQLite(opts = {}) {
  return (loading ??= import("./vendor/sqlite/sqlite3.mjs").then((m) => m.default({ print: () => {}, printErr: () => {}, ...opts })));
}

export const quote = (name) => `"${String(name).replaceAll('"', '""')}"`;

export class Database {
  constructor(sqlite3, db) {
    this.sqlite3 = sqlite3;
    this.db = db;
  }

  /** Open a copy of `bytes` (a SQLite file), or a new empty database. */
  static async open(bytes, opts) {
    const sqlite3 = await loadSQLite(opts);
    const db = new sqlite3.oo1.DB(":memory:");
    const { capi, wasm } = sqlite3;
    if (bytes?.length) {
      const p = wasm.allocFromTypedArray(bytes);
      const rc = capi.sqlite3_deserialize(db.pointer, "main", p, bytes.length, bytes.length,
        capi.SQLITE_DESERIALIZE_FREEONCLOSE | capi.SQLITE_DESERIALIZE_RESIZEABLE);
      db.checkRc(rc);
    }
    // The file may come from anyone with an upload token: SQLite's hardening
    // for untrusted database files (no writable schema tricks, no untrusted
    // functions in schema-defined views/triggers).
    capi.sqlite3_db_config(db.pointer, capi.SQLITE_DBCONFIG_DEFENSIVE, 1, 0);
    db.exec("PRAGMA trusted_schema = OFF");
    if (bytes?.length) db.selectValue("PRAGMA schema_version"); // touch it: fails fast if it isn't a database
    return new Database(sqlite3, db);
  }

  /** Changes since open, as a string: compare two to know if there's anything to save. */
  mark() {
    return `${this.sqlite3.capi.sqlite3_total_changes(this.db.pointer)}:${this.db.selectValue("PRAGMA schema_version")}`;
  }

  tables() {
    return this.db.selectObjects(
      `SELECT name, type FROM sqlite_schema WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite_%' ORDER BY type, name`);
  }

  count(table) {
    return this.db.selectValue(`SELECT count(*) FROM ${quote(table)}`);
  }

  /** Up to `limit` rows, with rowid when the table has one (so cells can be edited). */
  browse(table, limit = 500) {
    const run = (sql) => {
      const rows = [];
      const columns = [];
      this.db.exec({ sql, rowMode: "array", resultRows: rows, columnNames: columns });
      return { columns, rows };
    };
    try {
      const r = run(`SELECT rowid AS __rowid, * FROM ${quote(table)} LIMIT ${limit}`);
      return { columns: r.columns.slice(1), rows: r.rows.map((x) => x.slice(1)), rowids: r.rows.map((x) => x[0]) };
    } catch {
      const r = run(`SELECT * FROM ${quote(table)} LIMIT ${limit}`); // views and WITHOUT ROWID tables: read-only here
      return { ...r, rowids: null };
    }
  }

  /** Run what's typed in the console: all statements; returns the result set (if any) and rows changed. */
  run(sql) {
    const before = this.sqlite3.capi.sqlite3_total_changes(this.db.pointer);
    const rows = [];
    const columns = [];
    this.db.exec({ sql, rowMode: "array", resultRows: rows, columnNames: columns });
    return { columns, rows, changed: this.sqlite3.capi.sqlite3_total_changes(this.db.pointer) - before };
  }

  update(table, rowid, column, value) {
    this.db.exec({ sql: `UPDATE ${quote(table)} SET ${quote(column)} = ? WHERE rowid = ?`, bind: [value, rowid] });
  }

  insert(table) {
    this.db.exec(`INSERT INTO ${quote(table)} DEFAULT VALUES`);
  }

  remove(table, rowid) {
    this.db.exec({ sql: `DELETE FROM ${quote(table)} WHERE rowid = ?`, bind: [rowid] });
  }

  /** The whole database as a SQLite file. */
  export() {
    return this.sqlite3.capi.sqlite3_js_db_export(this.db);
  }

  close() {
    this.db.close();
  }
}

export const isSQLite = (bytes) => bytes?.length >= 16 && new TextDecoder().decode(bytes.slice(0, 16)) === "SQLite format 3\0";
