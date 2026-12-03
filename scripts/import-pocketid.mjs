// Usage: node scripts/import-pocketid.mjs <pocket-id.db> <out.sql>
// Apply with: npx wrangler d1 execute tessera --remote --file out.sql
import { DatabaseSync } from "node:sqlite";
import { randomBytes, createHash } from "node:crypto";
import { writeFileSync } from "node:fs";

const [dbPath, outPath] = process.argv.slice(2);
if (!dbPath || !outPath) {
  console.error("usage: import-pocketid.mjs <pocket-id.db> <out.sql>");
  process.exit(2);
}

const importTime = Math.floor(Date.now() / 1000);
let badDates = 0;

const q = (s) => `'${String(s).replaceAll("'", "''")}'`;
const qn = (s) => (s === null || s === undefined ? "NULL" : q(s));
const text = (v) => (v instanceof Uint8Array ? Buffer.from(v).toString("utf8") : String(v ?? ""));
const b64url = (buf) => Buffer.from(buf).toString("base64url");
const bool = (v) => (Number(v) ? 1 : 0);

// Pocket ID DATETIME: text such as "2026-11-10 12:34:56.789+00:00", or a number.
function ts(v) {
  let ms = NaN;
  if (typeof v === "number" || typeof v === "bigint") {
    const n = Number(v);
    ms = n > 1e11 ? n : n * 1000;
  } else if (typeof v === "string") {
    const m = v.trim().match(/^(\d{4}-\d\d-\d\d)[ T](\d\d:\d\d:\d\d)(\.\d+)?\s*(Z|[+-]\d\d:?\d\d)?/);
    if (m) {
      const off = m[4] ? (m[4] === "Z" ? "Z" : m[4].replace(/^([+-]\d\d)(\d\d)$/, "$1:$2")) : "Z";
      ms = Date.parse(`${m[1]}T${m[2]}${(m[3] ?? "").slice(0, 4)}${off}`);
    }
  }
  if (Number.isNaN(ms)) {
    badDates++;
    return importTime;
  }
  return Math.floor(ms / 1000);
}

const ALLOWED_TRANSPORTS = ["usb", "nfc", "ble", "internal", "hybrid", "smart-card", "cable"];
function transports(v) {
  try {
    const a = JSON.parse(text(v));
    if (!Array.isArray(a) || !a.every((x) => typeof x === "string")) return [];
    return a.filter((x) => ALLOWED_TRANSPORTS.includes(x));
  } catch {
    return [];
  }
}

function urls(v) {
  const a = JSON.parse(text(v));
  if (!Array.isArray(a) || !a.every((x) => typeof x === "string")) throw new Error("callback_urls is not a string array");
  return a;
}

// Same rules as validateUris in src/admin.ts: https, or http on localhost/127.0.0.1, no fragment or credentials.
function validUri(u) {
  try {
    const url = new URL(u);
    const local = url.protocol === "http:" && (url.hostname === "localhost" || url.hostname === "127.0.0.1");
    return !u.includes("#") && !url.username && !url.password && (url.protocol === "https:" || local);
  } catch {
    return false;
  }
}
// Keeps the valid, de-duplicated entries (at most 10 like the app) and warns for each dropped one.
function cleanUris(list, what) {
  const out = [];
  for (const raw of list) {
    const u = raw.trim();
    if (!u || out.includes(u)) continue;
    if (!validUri(u) || out.length >= 10) console.warn(`warning: ${what} skipped (invalid or over the limit of 10): ${u}`);
    else out.push(u);
  }
  return out;
}

const db = new DatabaseSync(dbPath, { readOnly: true });
const all = (sql) => db.prepare(sql).all();
const sql = [];
const counts = {};
const add = (table, stmt) => {
  sql.push(stmt);
  counts[table] = (counts[table] ?? 0) + 1;
};

try {
  // Older Pocket ID versions lack some columns: the Tessera defaults apply then.
  const cols = (t) => new Set(all(`PRAGMA table_info(${t})`).map((col) => col.name));
  const uc = cols("users");
  const users = all(`SELECT id, created_at, username, email, first_name, last_name, is_admin, disabled, ${uc.has("display_name") ? "display_name" : "NULL AS display_name"}, ${uc.has("email_verified") ? "email_verified" : "NULL AS email_verified"} FROM users ORDER BY created_at, id`);
  const groups = all("SELECT id, created_at, name, friendly_name FROM user_groups ORDER BY created_at, id");
  const members = all("SELECT user_id, user_group_id FROM user_groups_users");
  const creds = all("SELECT id, created_at, name, credential_id, public_key, transport, user_id, backup_eligible, backup_state FROM webauthn_credentials ORDER BY created_at, id");
  // Older Pocket ID versions have no is_group_restricted column: then "has allowed groups" means restricted.
  const cc = cols("oidc_clients");
  const hasFlag = cc.has("is_group_restricted");
  const opt = (c) => (cc.has(c) ? c : `NULL AS ${c}`);
  const clients = all(`SELECT id, created_at, name, callback_urls, ${opt("is_group_restricted")}, ${opt("logout_callback_urls")}, ${opt("is_public")}, ${opt("pkce_enabled")} FROM oidc_clients ORDER BY created_at, id`);
  const allowed = all("SELECT user_group_id, oidc_client_id FROM oidc_clients_allowed_user_groups");

  const groupsOf = new Map();
  for (const a of allowed) {
    if (!groupsOf.has(a.oidc_client_id)) groupsOf.set(a.oidc_client_id, []);
    groupsOf.get(a.oidc_client_id).push(a.user_group_id);
  }
  const restricted = (c) => (hasFlag ? bool(c.is_group_restricted) : groupsOf.get(c.id)?.length ? 1 : 0);

  for (const u of users) {
    const t = ts(u.created_at);
    const verified = u.email_verified === null || u.email_verified === undefined ? 1 : bool(u.email_verified);
    add("users",
      `INSERT INTO users (id, username, email, first_name, last_name, display_name, email_verified, is_admin, disabled_at, created_at, updated_at) VALUES (${q(u.id)}, ${q(u.username)}, ${qn(u.email || null)}, ${q(u.first_name ?? "")}, ${q(u.last_name ?? "")}, ${q(u.display_name ?? "")}, ${verified}, ${bool(u.is_admin)}, ${bool(u.disabled) ? importTime : "NULL"}, ${t}, ${t});`);
  }
  for (const g of groups) {
    add("groups", `INSERT INTO groups (id, name, friendly_name, created_at) VALUES (${q(g.id)}, ${q(g.name)}, ${q(String(g.friendly_name ?? "").trim() || g.name)}, ${ts(g.created_at)});`);
  }
  for (const m of members) {
    add("group_members", `INSERT INTO group_members (group_id, user_id) VALUES (${q(m.user_group_id)}, ${q(m.user_id)});`);
  }
  for (const c of creds) {
    const name = (String(c.name ?? "").trim() || "Passkey").slice(0, 64);
    add("credentials",
      `INSERT INTO credentials (id, user_id, public_key, sign_count, transports, backup_eligible, backup_state, name, created_at) VALUES (${q(b64url(c.credential_id))}, ${q(c.user_id)}, X'${Buffer.from(c.public_key).toString("hex")}', 0, ${q(JSON.stringify(transports(c.transport)))}, ${bool(c.backup_eligible)}, ${bool(c.backup_state)}, ${q(name)}, ${ts(c.created_at)});`);
  }
  const rotate = [];
  const skipped = new Set();
  for (const c of clients) {
    const uris = cleanUris(urls(c.callback_urls), `callback URL of client ${c.name}`);
    if (!uris.length) {
      console.warn(`warning: client ${c.name} skipped: no valid callback URL left`);
      skipped.add(c.id);
      continue;
    }
    const logout = cleanUris(c.logout_callback_urls == null ? [] : urls(c.logout_callback_urls), `logout URL of client ${c.name}`);
    const isPublic = c.is_public == null ? 0 : bool(c.is_public);
    const pkce = c.pkce_enabled == null ? 1 : bool(c.pkce_enabled);
    // Random secret nobody knows: a confidential client stays unusable until an admin rotates it; public clients have none.
    const unusable = isPublic ? "" : createHash("sha256").update(randomBytes(32)).digest("base64url");
    add("clients",
      `INSERT INTO clients (id, name, secret_hash, redirect_uris, logout_redirect_uris, is_public, pkce_required, is_group_restricted, created_at) VALUES (${q(c.id)}, ${q(c.name)}, ${q(unusable)}, ${q(JSON.stringify(uris))}, ${q(JSON.stringify(logout))}, ${isPublic}, ${pkce}, ${restricted(c)}, ${ts(c.created_at)});`);
    if (!isPublic) rotate.push(`rotate the secret of ${c.name} in the admin UI`);
    // Kept even when the client is not restricted, like Pocket ID does.
    for (const gid of groupsOf.get(c.id) ?? []) {
      add("client_groups", `INSERT INTO client_groups (client_id, group_id) VALUES (${q(c.id)}, ${q(gid)});`);
    }
  }

  // Last statement shows the row counts, so a truncated run is obvious.
  sql.push("SELECT (SELECT count(*) FROM users) AS users, (SELECT count(*) FROM groups) AS groups, (SELECT count(*) FROM group_members) AS group_members, (SELECT count(*) FROM credentials) AS credentials, (SELECT count(*) FROM clients) AS clients, (SELECT count(*) FROM client_groups) AS client_groups;");
  writeFileSync(outPath, sql.join("\n") + "\n");

  for (const t of ["users", "groups", "group_members", "credentials", "clients", "client_groups"]) {
    console.log(`${t}: ${counts[t] ?? 0}`);
  }
  if (badDates) console.warn(`warning: ${badDates} unparseable date(s) replaced with the import time`);
  for (const r of rotate) console.log(r);
} catch (e) {
  console.error(`import failed: ${e.message}`);
  process.exitCode = 1;
} finally {
  db.close();
}
