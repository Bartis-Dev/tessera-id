import { test } from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const SCRIPT = fileURLToPath(new URL("../scripts/import-pocketid.mjs", import.meta.url));
const MIGRATION = readFileSync(new URL("../migrations/0001_init.sql", import.meta.url), "utf8");
const MIGRATION2 = readFileSync(new URL("../migrations/0002_admin_api.sql", import.meta.url), "utf8");

function fixture({ restrictedWithoutGroups = false, noRestrictedColumn = false, extended = false } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "tessera-import-"));
  const path = join(dir, "pocket.db");
  const db = new DatabaseSync(path);
  db.exec(`
    CREATE TABLE users (id TEXT PRIMARY KEY, created_at DATETIME, username TEXT, email TEXT, first_name TEXT NOT NULL, last_name TEXT NOT NULL, display_name TEXT NOT NULL, is_admin BOOLEAN, disabled BOOLEAN);
    CREATE TABLE user_groups (id TEXT PRIMARY KEY, created_at DATETIME, friendly_name TEXT, name TEXT);
    CREATE TABLE user_groups_users (user_id TEXT, user_group_id TEXT);
    CREATE TABLE webauthn_credentials (id TEXT PRIMARY KEY, created_at DATETIME, name TEXT, credential_id BLOB, public_key BLOB, attestation_type TEXT, transport BLOB, user_id TEXT, backup_eligible BOOLEAN, backup_state BOOLEAN, aaguid BLOB);
    CREATE TABLE oidc_clients (id TEXT PRIMARY KEY, created_at DATETIME, name TEXT, callback_urls BLOB${noRestrictedColumn ? "" : ", is_group_restricted BOOLEAN"});
    CREATE TABLE oidc_clients_allowed_user_groups (user_group_id TEXT, oidc_client_id TEXT);
  `);
  db.exec(`
    INSERT INTO users VALUES ('u-1', '2026-11-10 12:34:56.789+00:00', 'alice', 'alice@o''example.com', 'Alice', 'Smith', 'Alice Smith', 1, 0);
    INSERT INTO users VALUES ('u-2', '2026-11-11 08:00:00+00:00', 'bob', NULL, 'Bob', '', 'Bob', 0, 1);
    INSERT INTO user_groups VALUES ('g-1', '2026-11-10 12:00:00+00:00', 'Filer', 'filer2');
    INSERT INTO user_groups VALUES ('g-2', '2026-11-10 12:00:00+00:00', 'Lab', 'labextend');
    INSERT INTO user_groups VALUES ('g-3', 'garbage', 'Lab admins', 'labextend-admins');
    INSERT INTO user_groups_users VALUES ('u-1', 'g-1'), ('u-1', 'g-2'), ('u-2', 'g-2');
    INSERT INTO oidc_clients VALUES ('c-1', '2026-11-10 12:00:00+00:00', 'filer2', '["https://f.example/cb","http://localhost:8080/auth/callback"]'${noRestrictedColumn ? "" : ", 1"});
    INSERT INTO oidc_clients VALUES ('c-2', '2026-11-10 12:00:00+00:00', 'labextend', '["https://l.example/cb"]'${noRestrictedColumn ? "" : `, ${restrictedWithoutGroups ? 1 : 0}`});
    INSERT INTO oidc_clients_allowed_user_groups VALUES ('g-1', 'c-1');
  `);
  if (extended) {
    db.exec(`
      ALTER TABLE users ADD COLUMN email_verified BOOLEAN;
      ALTER TABLE oidc_clients ADD COLUMN logout_callback_urls BLOB;
      ALTER TABLE oidc_clients ADD COLUMN is_public BOOLEAN;
      ALTER TABLE oidc_clients ADD COLUMN pkce_enabled BOOLEAN;
      UPDATE users SET email_verified = 0 WHERE id = 'u-1';
      UPDATE users SET email_verified = 1 WHERE id = 'u-2';
      UPDATE oidc_clients SET logout_callback_urls = '["https://f.example/out","http://evil.example/out","https://f.example/x#frag"]', is_public = 1, pkce_enabled = 0 WHERE id = 'c-1';
      UPDATE oidc_clients SET callback_urls = '["http://l.example/cb","https://u:p@l.example/cb"]', logout_callback_urls = '[]', is_public = 0, pkce_enabled = 1 WHERE id = 'c-2';
      INSERT INTO oidc_clients VALUES ('c-3', '2026-11-10 12:00:00+00:00', 'mixed', '["ftp://x.example/cb","https://m.example/cb","https://m.example/cb"]', 0, '[]', 0, 1);
    `);
  }
  const ins = db.prepare("INSERT INTO webauthn_credentials VALUES (?,?,?,?,?,?,?,?,?,?,?)");
  ins.run("w-1", "2026-11-10 13:00:00+00:00", "  ", new Uint8Array([1, 2, 255, 0, 16]), new Uint8Array([0xa5, 1, 2, 3]), "none", Buffer.from('["internal","hybrid","bogus"]'), "u-1", 1, 1, null);
  ins.run("w-2", "2026-11-10 14:00:00+00:00", "Key", new Uint8Array([9, 8, 7]), new Uint8Array([0xa5, 9]), "none", Buffer.from("not json"), "u-2", 0, 0, null);
  ins.run("w-3", "2026-11-10 14:00:00+00:00", "Key", new Uint8Array([4, 4]), new Uint8Array([0xa5, 7]), "none", Buffer.from("[]"), "u-2", 0, 0, null);
  db.close();
  return { dir, path };
}

const run = (dbPath, out) => spawnSync(process.execPath, [SCRIPT, dbPath, out], { encoding: "utf8" });

test("imports Pocket ID data into the tessera schema", () => {
  const { dir, path } = fixture();
  const out = join(dir, "out.sql");
  const r = run(path, out);
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /users: 2/);
  assert.match(r.stdout, /rotate the secret of filer2 in the admin UI/);
  assert.match(r.stderr, /1 unparseable date/);
  assert.doesNotMatch(r.stdout + r.stderr, /alice@|AQL/);

  const db = new DatabaseSync(":memory:");
  db.exec(MIGRATION);
  db.exec(MIGRATION2);
  db.exec(readFileSync(out, "utf8"));
  const n = (t) => db.prepare(`SELECT count(*) AS n FROM ${t}`).get().n;
  assert.deepEqual([n("users"), n("groups"), n("group_members"), n("credentials"), n("clients"), n("client_groups")], [2, 3, 3, 3, 2, 1]);

  const alice = db.prepare("SELECT * FROM users WHERE id = 'u-1'").get();
  assert.equal(alice.email, "alice@o'example.com");
  assert.equal(alice.is_admin, 1);
  assert.equal(alice.disabled_at, null);
  assert.equal(alice.created_at, Date.UTC(2026, 10, 10, 12, 34, 56) / 1000);
  const bob = db.prepare("SELECT * FROM users WHERE id = 'u-2'").get();
  assert.equal(bob.email, null);
  assert.equal(bob.last_name, "");
  assert.ok(bob.disabled_at > 1.7e9);

  const c1 = db.prepare("SELECT * FROM credentials WHERE user_id = 'u-1'").get();
  assert.equal(c1.id, Buffer.from([1, 2, 255, 0, 16]).toString("base64url"));
  assert.deepEqual(Buffer.from(c1.public_key), Buffer.from([0xa5, 1, 2, 3]));
  assert.equal(c1.transports, '["internal","hybrid"]');
  assert.equal(c1.name, "Passkey");
  assert.equal(c1.sign_count, 0);
  assert.equal(c1.backup_eligible, 1);
  const c2 = db.prepare("SELECT transports FROM credentials WHERE id = ?").get(Buffer.from([9, 8, 7]).toString("base64url"));
  assert.equal(c2.transports, "[]");

  const clients = db.prepare("SELECT * FROM clients ORDER BY id").all();
  assert.deepEqual(JSON.parse(clients[0].redirect_uris), ["https://f.example/cb", "http://localhost:8080/auth/callback"]);
  assert.match(clients[0].secret_hash, /^[A-Za-z0-9_-]{43}$/);
  assert.notEqual(clients[0].secret_hash, clients[1].secret_hash);
  assert.deepEqual(db.prepare("SELECT * FROM client_groups").all().map((x) => ({ ...x })), [{ client_id: "c-1", group_id: "g-1" }]);
  // 0002 ran before the import, so the importer itself must set the restriction.
  assert.deepEqual(clients.map((c) => c.is_group_restricted), [1, 0]);
  assert.deepEqual(db.prepare("SELECT id, friendly_name FROM groups ORDER BY id").all().map((x) => ({ ...x })), [
    { id: "g-1", friendly_name: "Filer" }, { id: "g-2", friendly_name: "Lab" }, { id: "g-3", friendly_name: "Lab admins" },
  ]);
});

function importInto(opts) {
  const { dir, path } = fixture(opts);
  const out = join(dir, "out.sql");
  const r = run(path, out);
  assert.equal(r.status, 0, r.stderr);
  const db = new DatabaseSync(":memory:");
  db.exec(MIGRATION);
  db.exec(MIGRATION2);
  db.exec(readFileSync(out, "utf8"));
  return db;
}

test("without Pocket ID's flag column, clients with groups are restricted", () => {
  const db = importInto({ noRestrictedColumn: true });
  assert.deepEqual(db.prepare("SELECT id, is_group_restricted AS r FROM clients ORDER BY id").all().map((x) => ({ ...x })), [{ id: "c-1", r: 1 }, { id: "c-2", r: 0 }]);
});

test("restricted client without groups imports as restricted (admits nobody)", () => {
  const db = importInto({ restrictedWithoutGroups: true });
  assert.equal(db.prepare("SELECT is_group_restricted AS r FROM clients WHERE id = 'c-2'").get().r, 1);
  assert.equal(db.prepare("SELECT count(*) AS n FROM client_groups WHERE client_id = 'c-2'").get().n, 0);
});

test("imports display_name, email_verified, logout URLs, public and PKCE flags; validates URLs; skips clients without a valid callback", () => {
  const { dir, path } = fixture({ extended: true });
  const out = join(dir, "out.sql");
  const r = run(path, out);
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stderr, /callback URL of client labextend skipped.*http:\/\/l\.example/);
  assert.match(r.stderr, /callback URL of client mixed skipped.*ftp:\/\/x\.example/);
  assert.match(r.stderr, /logout URL of client filer2 skipped.*evil\.example/);
  assert.match(r.stderr, /logout URL of client filer2 skipped.*#frag/);
  assert.match(r.stderr, /client labextend skipped: no valid callback URL left/);
  assert.doesNotMatch(r.stdout, /rotate the secret of filer2|labextend/);
  const db = new DatabaseSync(":memory:");
  db.exec(MIGRATION);
  db.exec(MIGRATION2);
  db.exec(readFileSync(out, "utf8"));
  const u = db.prepare("SELECT id, display_name, email_verified FROM users ORDER BY id").all().map((x) => ({ ...x }));
  assert.deepEqual(u, [{ id: "u-1", display_name: "Alice Smith", email_verified: 0 }, { id: "u-2", display_name: "Bob", email_verified: 1 }]);
  const c = db.prepare("SELECT id, secret_hash, redirect_uris, logout_redirect_uris, is_public, pkce_required FROM clients ORDER BY id").all();
  assert.deepEqual(c.map((x) => x.id), ["c-1", "c-3"]);
  assert.deepEqual([c[0].secret_hash, c[0].is_public, c[0].pkce_required, c[0].logout_redirect_uris], ["", 1, 0, '["https://f.example/out"]']);
  assert.deepEqual(JSON.parse(c[1].redirect_uris), ["https://m.example/cb"]);
  assert.match(c[1].secret_hash, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(c[1].pkce_required, 1);
});

test("without the newer Pocket ID columns, defaults apply", () => {
  const db = importInto();
  assert.deepEqual({ ...db.prepare("SELECT display_name, email_verified FROM users WHERE id = 'u-1'").get() }, { display_name: "Alice Smith", email_verified: 1 });
  assert.deepEqual({ ...db.prepare("SELECT is_public, pkce_required, logout_redirect_uris FROM clients WHERE id = 'c-1'").get() }, { is_public: 0, pkce_required: 1, logout_redirect_uris: "[]" });
});
