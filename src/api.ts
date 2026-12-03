import { GROUP } from "./admin";
import type { Env } from "./env";
import { createLoginLink, MAX_LINK_TTL } from "./links";
import { clientRoutes } from "./api-clients";
import { json, newId, now, readJson, sha256 } from "./util";

export type Role = "scoped" | "admin";
export type Handler = (req: Request, env: Env, m: RegExpMatchArray, role: Role) => Promise<Response>;

const apiGroups = (env: Env) => new Set(env.API_GROUPS.split(",").map((g) => g.trim()).filter(Boolean));
export const err = (message: string, status: number) => json({ error: message }, status);
export const USERNAME = /^[A-Za-z0-9_.@-]{1,64}$/;
export const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

type UserRow = {
  id: string; username: string; email: string | null; first_name: string; last_name: string;
  display_name: string; email_verified: number; is_admin: number; disabled_at: number | null; locale: string | null;
};
const USER_COLS = "id, username, email, first_name, last_name, display_name, email_verified, is_admin, disabled_at, locale";
// Scoped keys keep seeing exactly the old shape (filer2).
const legacyDto = (u: UserRow) => ({ id: u.id, username: u.username, email: u.email, firstName: u.first_name, lastName: u.last_name === "" ? null : u.last_name });
export type GroupRow = { id: string; name: string; friendly_name: string; created_at: number; n: number };
export const groupDto = (g: GroupRow) => ({
  id: g.id, name: g.name, friendlyName: g.friendly_name, createdAt: new Date(g.created_at * 1000).toISOString(), userCount: g.n, customClaims: [], ldapId: null,
});
const userDto = (u: UserRow, groups?: GroupRow[]) => ({
  ...legacyDto(u), displayName: u.display_name, emailVerified: u.email_verified === 1, isAdmin: u.is_admin === 1, disabled: u.disabled_at !== null,
  locale: u.locale, ...(groups ? { userGroups: groups.map(groupDto) } : {}), customClaims: [], ldapId: null,
});
export const GROUP_COLS = "g.id, g.name, g.friendly_name, g.created_at, (SELECT COUNT(*) FROM group_members WHERE group_id = g.id) AS n";
const LOCALE = /^[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8})*$/;

export async function body(req: Request): Promise<Record<string, unknown>> {
  const b = await readJson(req, 64 * 1024);
  if (typeof b !== "object" || b === null || Array.isArray(b)) throw err("Body must be a JSON object", 400);
  return b as Record<string, unknown>;
}

export function paging(req: Request): { page: number; limit: number } | Response {
  const q = new URL(req.url).searchParams;
  const read = (k: string, def: number, max: number) => {
    const raw = q.get(k);
    if (raw === null) return def;
    const n = Number(raw);
    return /^\d+$/.test(raw) && n >= 1 && n <= max ? n : NaN;
  };
  const page = read("pagination[page]", 1, 1_000_000);
  const limit = read("pagination[limit]", 20, 100);
  if (Number.isNaN(page) || Number.isNaN(limit)) return err("Invalid pagination", 400);
  return { page, limit };
}

export const pagination = (total: number, page: number, limit: number) => ({
  totalPages: Math.ceil(total / limit), currentPage: page, itemsPerPage: limit, totalItems: total,
});

const isAdmin = (role: Role) => role === "admin";
const udto = (role: Role, u: UserRow, groups?: GroupRow[]) => (isAdmin(role) ? userDto(u, groups ?? []) : legacyDto(u));

async function userGroups(env: Env, id: string): Promise<GroupRow[]> {
  const { results } = await env.DB.prepare(
    `SELECT ${GROUP_COLS} FROM group_members gm JOIN groups g ON g.id = gm.group_id WHERE gm.user_id = ?1 ORDER BY g.name, g.id`,
  ).bind(id).all<GroupRow>();
  return results;
}

async function userWithGroups(env: Env, id: string): Promise<Response> {
  const u = await env.DB.prepare(`SELECT ${USER_COLS} FROM users WHERE id = ?1`).bind(id).first<UserRow>();
  return u ? json(userDto(u, await userGroups(env, id))) : err("User not found", 404);
}

async function listUsers(req: Request, env: Env, _m: RegExpMatchArray, role: Role) {
  const p = paging(req);
  if (p instanceof Response) return p;
  const total = (await env.DB.prepare("SELECT COUNT(*) AS n FROM users").first<{ n: number }>())!.n;
  const { results } = await env.DB.prepare(`SELECT ${USER_COLS} FROM users ORDER BY username, id LIMIT ?1 OFFSET ?2`)
    .bind(p.limit, (p.page - 1) * p.limit).all<UserRow>();
  return json({ data: results.map((u) => udto(role, u)), pagination: pagination(total, p.page, p.limit) });
}

type Fields = { username: string; email: string | null; first: string; last: string; display: string; verified: number; admin: number; locale: string | null; disabled: number };

// Shared by create and full-replace update. Scoped keys keep today's strict rules.
function parseUser(b: Record<string, unknown>, role: Role): Fields | Response {
  const { username, email, firstName, lastName, displayName, emailVerified, isAdmin: adm, locale, disabled } = b;
  const admin = isAdmin(role);
  if (typeof username !== "string" || !USERNAME.test(username)) return err("Invalid username", 400);
  // Terraform omits empty strings, so an admin key may leave firstName out.
  if (!(admin && firstName === undefined) && (typeof firstName !== "string" || firstName.length > 100)) return err("firstName must be at most 100 characters", 400);
  if (lastName != null && (typeof lastName !== "string" || lastName.length > 100)) return err("lastName must be at most 100 characters", 400);
  const noEmail = email == null || (admin && email === "");
  if (!noEmail && (typeof email !== "string" || email.length > 254 || !EMAIL.test(email))) return err("Invalid email", 400);
  if (displayName != null && (typeof displayName !== "string" || displayName.length > 100)) return err("displayName must be at most 100 characters", 400);
  for (const [k, v] of [["emailVerified", emailVerified], ["isAdmin", adm], ["disabled", disabled]] as const)
    if (v !== undefined && typeof v !== "boolean") return err(`${k} must be a boolean`, 400);
  if (locale != null && (typeof locale !== "string" || !LOCALE.test(locale))) return err("Invalid locale", 400);
  if (adm && !admin) return err("API keys cannot create admins", 400);
  return {
    username, email: noEmail ? null : (email as string), first: (firstName as string | undefined) ?? "", last: (lastName as string | null | undefined) ?? "",
    display: (displayName as string | null | undefined) ?? "", // Scoped keys cannot vouch for an address: a verified flag would let a leaked key impersonate by email.
    verified: !admin || emailVerified === false ? 0 : 1, admin: adm ? 1 : 0, locale: (locale as string | null | undefined) ?? null, disabled: disabled ? 1 : 0,
  };
}

async function createUser(req: Request, env: Env, _m: RegExpMatchArray, role: Role) {
  const f = parseUser(await body(req), role);
  if (f instanceof Response) return f;
  const id = newId();
  const t = now();
  // One statement so the case-insensitive uniqueness check cannot race another insert.
  const r = await env.DB.prepare(
    `INSERT INTO users (id, username, email, first_name, last_name, display_name, email_verified, is_admin, locale, disabled_at, created_at, updated_at)
     SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, CASE WHEN ?10 = 1 THEN ?11 END, ?11, ?11
     WHERE NOT EXISTS (SELECT 1 FROM users WHERE lower(username) = lower(?2))`,
  ).bind(id, f.username, f.email, f.first, f.last, f.display, f.verified, f.admin, f.locale, f.disabled, t).run();
  if (r.meta.changes !== 1) return err("Username already exists", 409);
  if (!isAdmin(role)) return json(legacyDto({ id, username: f.username, email: f.email, first_name: f.first, last_name: f.last } as UserRow), 201);
  const res = await userWithGroups(env, id);
  return json(await res.json(), 201);
}

async function getUser(_req: Request, env: Env, m: RegExpMatchArray) {
  return userWithGroups(env, m[1]);
}

// "Active admin" = is_admin and not disabled. Every guard below is part of the single UPDATE/DELETE
// statement, so two concurrent requests cannot both remove the last one. ?1 must be the target user id.
const OTHER_ACTIVE_ADMIN = "EXISTS (SELECT 1 FROM users o WHERE o.id != ?1 AND o.is_admin = 1 AND o.disabled_at IS NULL)";
export const LAST_ADMIN = "cannot remove the last active admin";
// `removing` is a SQL condition that is true when the statement takes the admin role away (demote, disable, delete).
export const keepLastAdmin = (removing: string) => `(NOT (is_admin = 1 AND disabled_at IS NULL AND (${removing})) OR ${OTHER_ACTIVE_ADMIN})`;

// A disabled user must not keep any live credential (login links would work again after re-enabling).
export const disabledCleanup = (env: Env, id: string) =>
  ["sessions", "access_tokens", "auth_codes", "login_links"].map((tbl) =>
    env.DB.prepare(`DELETE FROM ${tbl} WHERE user_id = ?1 AND EXISTS (SELECT 1 FROM users WHERE id = ?1 AND disabled_at IS NOT NULL)`).bind(id));

// Codes and tokens carry no FK to clients, so a deleted client id would hand them to a re-created one.
export const clientDeleteStatements = (env: Env, id: string) => [
  env.DB.prepare("DELETE FROM auth_codes WHERE client_id = ?1").bind(id),
  env.DB.prepare("DELETE FROM access_tokens WHERE client_id = ?1").bind(id),
  env.DB.prepare("DELETE FROM clients WHERE id = ?1").bind(id),
];

async function updateUser(req: Request, env: Env, m: RegExpMatchArray, role: Role) {
  const f = parseUser(await body(req), role);
  if (f instanceof Response) return f;
  const id = m[1];
  const t = now();
  const [r] = await env.DB.batch([
    env.DB.prepare(
      `UPDATE users SET username = ?2, email = ?3, first_name = ?4, last_name = ?5, display_name = ?6, email_verified = ?7, is_admin = ?8, locale = ?9,
         disabled_at = CASE WHEN ?10 = 1 THEN COALESCE(disabled_at, ?11) END, updated_at = ?11
       WHERE id = ?1
         AND NOT EXISTS (SELECT 1 FROM users o WHERE o.id != ?1 AND lower(o.username) = lower(?2))
         AND ${keepLastAdmin("?8 = 0 OR ?10 = 1")}`,
    ).bind(id, f.username, f.email, f.first, f.last, f.display, f.verified, f.admin, f.locale, f.disabled, t),
    ...disabledCleanup(env, id),
  ]);
  if (r.meta.changes === 1) return userWithGroups(env, id);
  if (!(await env.DB.prepare("SELECT 1 FROM users WHERE id = ?1").bind(id).first())) return err("User not found", 404);
  const taken = await env.DB.prepare("SELECT 1 FROM users WHERE id != ?1 AND lower(username) = lower(?2)").bind(id, f.username).first();
  return err(taken ? "Username already exists" : LAST_ADMIN, 409);
}

async function deleteUser(_req: Request, env: Env, m: RegExpMatchArray) {
  const id = m[1];
  const r = await env.DB.prepare(
    `DELETE FROM users WHERE id = ?1 AND ${keepLastAdmin("1 = 1")}`,
  ).bind(id).run();
  // changes also counts FK-cascaded rows, so test > 0 rather than === 1.
  if (r.meta.changes > 0) return new Response(null, { status: 204 });
  return (await env.DB.prepare("SELECT 1 FROM users WHERE id = ?1").bind(id).first()) ? err(LAST_ADMIN, 409) : err("User not found", 404);
}

// D1 allows at most 100 bound parameters per statement, so ids are looked up in chunks.
export async function allExist(env: Env, table: "users" | "groups", ids: string[]): Promise<boolean> {
  const checks = [];
  for (let i = 0; i < ids.length; i += 90) {
    const chunk = ids.slice(i, i + 90);
    checks.push(env.DB.prepare(`SELECT id FROM ${table} WHERE id IN (${chunk.map((_, j) => "?" + (j + 1)).join(",")})`).bind(...chunk));
  }
  let n = 0;
  if (checks.length) for (const r of await env.DB.batch<{ id: string }>(checks)) n += r.results.length;
  return n === ids.length;
}

export const idList = (v: unknown): string[] | null => (Array.isArray(v) && v.every((x) => typeof x === "string") ? [...new Set(v as string[])] : null);

async function setUserGroups(req: Request, env: Env, m: RegExpMatchArray) {
  const ids = idList((await body(req)).userGroupIds);
  if (!ids) return err("userGroupIds must be an array of strings", 400);
  if (!(await env.DB.prepare("SELECT 1 FROM users WHERE id = ?1").bind(m[1]).first())) return err("User not found", 404);
  if (!(await allExist(env, "groups", ids))) return err("Unknown group id", 400);
  await env.DB.batch([
    env.DB.prepare("DELETE FROM group_members WHERE user_id = ?1").bind(m[1]),
    ...ids.map((g) => env.DB.prepare("INSERT INTO group_members (group_id, user_id) VALUES (?1, ?2)").bind(g, m[1])),
  ]);
  return userWithGroups(env, m[1]);
}

async function listGroups(req: Request, env: Env, _m: RegExpMatchArray, role: Role) {
  const p = paging(req);
  if (p instanceof Response) return p;
  const total = (await env.DB.prepare("SELECT COUNT(*) AS n FROM groups").first<{ n: number }>())!.n;
  const { results } = await env.DB.prepare(`SELECT ${GROUP_COLS} FROM groups g ORDER BY g.name, g.id LIMIT ?1 OFFSET ?2`)
    .bind(p.limit, (p.page - 1) * p.limit).all<GroupRow>();
  const data = results.map((g) => (isAdmin(role) ? groupDto(g) : { id: g.id, name: g.name, friendlyName: g.name }));
  return json({ data, pagination: pagination(total, p.page, p.limit) });
}

async function getGroup(_req: Request, env: Env, m: RegExpMatchArray, role: Role) {
  const g = await env.DB.prepare(`SELECT ${GROUP_COLS} FROM groups g WHERE g.id = ?1`).bind(m[1]).first<GroupRow>();
  if (!g) return err("Group not found", 404);
  const { results } = await env.DB.prepare(
    `SELECT ${USER_COLS.split(", ").map((c) => "u." + c).join(", ")} FROM group_members gm JOIN users u ON u.id = gm.user_id WHERE gm.group_id = ?1 ORDER BY u.username, u.id`,
  ).bind(g.id).all<UserRow>();
  if (!isAdmin(role)) return json({ id: g.id, name: g.name, users: results.map((u) => ({ id: u.id, username: u.username })) });
  return json({ ...groupDto(g), users: results.map((u) => userDto(u)) });
}

function parseGroup(b: Record<string, unknown>): { name: string; friendly: string } | Response {
  const { name, friendlyName } = b;
  if (typeof name !== "string" || !GROUP.test(name)) return err("Invalid group name (lowercase letters, digits, - and _, up to 63 characters)", 400);
  if (typeof friendlyName !== "string" || friendlyName.length < 1 || friendlyName.length > 100) return err("friendlyName must be 1 to 100 characters", 400);
  return { name, friendly: friendlyName };
}

async function createGroup(req: Request, env: Env, _m: RegExpMatchArray, role: Role) {
  const f = parseGroup(await body(req));
  if (f instanceof Response) return f;
  const id = newId();
  const r = await env.DB.prepare("INSERT INTO groups (id, name, friendly_name, created_at) SELECT ?1, ?2, ?3, ?4 WHERE NOT EXISTS (SELECT 1 FROM groups WHERE name = ?2)")
    .bind(id, f.name, f.friendly, now()).run();
  if (r.meta.changes !== 1) return err("Group name already exists", 409);
  return json(await (await getGroup(req, env, [id, id], role)).json(), 201);
}

async function updateGroup(req: Request, env: Env, m: RegExpMatchArray, role: Role) {
  const f = parseGroup(await body(req));
  if (f instanceof Response) return f;
  const r = await env.DB.prepare("UPDATE groups SET name = ?2, friendly_name = ?3 WHERE id = ?1 AND NOT EXISTS (SELECT 1 FROM groups WHERE name = ?2 AND id != ?1)")
    .bind(m[1], f.name, f.friendly).run();
  if (r.meta.changes === 1) return getGroup(req, env, m, role);
  return (await env.DB.prepare("SELECT 1 FROM groups WHERE id = ?1").bind(m[1]).first()) ? err("Group name already exists", 409) : err("Group not found", 404);
}

async function deleteGroup(_req: Request, env: Env, m: RegExpMatchArray) {
  const r = await env.DB.prepare("DELETE FROM groups WHERE id = ?1").bind(m[1]).run();
  return r.meta.changes > 0 ? new Response(null, { status: 204 }) : err("Group not found", 404);
}

async function setMembers(req: Request, env: Env, m: RegExpMatchArray, role: Role) {
  const b = await body(req);
  const unique = idList(b.userIds);
  if (!unique) return err("userIds must be an array of strings", 400);
  const group = await env.DB.prepare("SELECT name FROM groups WHERE id = ?1").bind(m[1]).first<{ name: string }>();
  if (!group) return err("Group not found", 404);
  // A leaked scoped key must not be able to put someone into an admin-ish group (e.g. LabExtend's).
  if (!isAdmin(role) && !apiGroups(env).has(group.name)) return err("group not managed by API keys", 403);
  if (!(await allExist(env, "users", unique))) return err("Unknown user id", 400);
  await env.DB.batch([
    env.DB.prepare("DELETE FROM group_members WHERE group_id = ?1").bind(m[1]),
    ...unique.map((u) => env.DB.prepare("INSERT INTO group_members (group_id, user_id) VALUES (?1, ?2)").bind(m[1], u)),
  ]);
  return isAdmin(role) ? getGroup(req, env, m, role) : new Response(null, { status: 204 });
}

// Seconds as an integer (filer2) or a Go-style duration like "15m" or "1h30m" (Terraform provider).
function parseTtl(v: unknown): number | null {
  if (typeof v === "number") return Number.isInteger(v) ? v : null;
  const d = typeof v === "string" && v !== "" ? v.match(/^(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?$/) : null;
  return d ? Number(d[1] ?? 0) * 3600 + Number(d[2] ?? 0) * 60 + Number(d[3] ?? 0) : null;
}

async function accessToken(req: Request, env: Env, m: RegExpMatchArray, role: Role) {
  const b = await body(req);
  const ttl = parseTtl(b.ttl);
  if (ttl === null || ttl < 1 || ttl > MAX_LINK_TTL) return err(`ttl must be 1 to ${MAX_LINK_TTL} seconds or a duration like "15m"`, 400);
  const u = await env.DB.prepare("SELECT is_admin, disabled_at FROM users WHERE id = ?1").bind(m[1]).first<{ is_admin: number; disabled_at: number | null }>();
  if (!u) return err("User not found", 404);
  if (!isAdmin(role)) {
    // A leaked scoped key must not become an admin session: the link session could register its own passkey.
    if (u.is_admin) return err("cannot create links for admin users", 403);
  }
  if (u.disabled_at !== null) return err("user is disabled", 400);
  if (!isAdmin(role)) {
    // Links are only for invites: a user with a passkey or outside the API-managed groups could be taken over.
    const { results: gs } = await env.DB.prepare("SELECT g.name FROM group_members gm JOIN groups g ON g.id = gm.group_id WHERE gm.user_id = ?1").bind(m[1]).all<{ name: string }>();
    const creds = (await env.DB.prepare("SELECT COUNT(*) AS n FROM credentials WHERE user_id = ?1").bind(m[1]).first<{ n: number }>())!.n;
    const allowed = apiGroups(env);
    if (creds > 0 || !gs.every((g) => allowed.has(g.name))) return err("links only for new users of API-managed groups", 403);
  }
  return json({ token: await createLoginLink(env, m[1], ttl) }, 201);
}

// Third element: minimum role. Scoped keys get 403 on admin rows.
const table: [string, RegExp, Handler, Role][] = [
  ["GET", /^\/api\/users$/, listUsers, "scoped"],
  ["POST", /^\/api\/users$/, createUser, "scoped"],
  ["GET", /^\/api\/users\/([^/]+)$/, getUser, "admin"],
  ["PUT", /^\/api\/users\/([^/]+)$/, updateUser, "admin"],
  ["DELETE", /^\/api\/users\/([^/]+)$/, deleteUser, "admin"],
  ["PUT", /^\/api\/users\/([^/]+)\/user-groups$/, setUserGroups, "admin"],
  ["GET", /^\/api\/user-groups$/, listGroups, "scoped"],
  ["POST", /^\/api\/user-groups$/, createGroup, "admin"],
  ["GET", /^\/api\/user-groups\/([^/]+)$/, getGroup, "scoped"],
  ["PUT", /^\/api\/user-groups\/([^/]+)$/, updateGroup, "admin"],
  ["DELETE", /^\/api\/user-groups\/([^/]+)$/, deleteGroup, "admin"],
  ["PUT", /^\/api\/user-groups\/([^/]+)\/users$/, setMembers, "scoped"],
  ["POST", /^\/api\/users\/([^/]+)\/one-time-access-token$/, accessToken, "scoped"],
  ...clientRoutes,
];

async function authenticate(req: Request, env: Env): Promise<Response | Role> {
  const ip = req.headers.get("cf-connecting-ip") ?? "unknown";
  const unauthorized = async () => ((await env.API_LIMIT.limit({ key: "api-ip:" + ip })).success ? err("unauthorized", 401) : err("rate limited", 429));
  const key = req.headers.get("x-api-key");
  if (!key) return unauthorized();
  const hash = await sha256(key);
  const row = await env.DB.prepare("SELECT role FROM api_keys WHERE key_hash = ?1").bind(hash).first<{ role: Role }>();
  if (!row) return unauthorized();
  return (await env.API_LIMIT.limit({ key: "api:" + hash })).success ? row.role : err("rate limited", 429);
}

async function api(req: Request, env: Env): Promise<Response> {
  const role = await authenticate(req, env);
  if (role instanceof Response) return role;
  const { pathname } = new URL(req.url);
  try {
    for (const [method, re, h, min] of table) {
      const m = req.method === method ? pathname.match(re) : null;
      if (!m) continue;
      if (min === "admin" && role !== "admin") return err("requires an admin API key", 403);
      return await h(req, env, m, role);
    }
  } catch (e) {
    if (e instanceof Response) return e;
    throw e;
  }
  return err("Not found", 404);
}

export const apiRoutes: [string, RegExp, typeof api][] = ["GET", "POST", "PUT", "PATCH", "DELETE"].map((m) => [m, /^\/api(\/.*)?$/, api]);
