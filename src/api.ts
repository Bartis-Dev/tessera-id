import type { Env } from "./env";
import { createLoginLink, MAX_LINK_TTL } from "./links";
import { json, newId, now, readJson, sha256 } from "./util";

type Handler = (req: Request, env: Env, m: RegExpMatchArray) => Promise<Response>;

const apiGroups = (env: Env) => new Set(env.API_GROUPS.split(",").map((g) => g.trim()).filter(Boolean));
const err = (message: string, status: number) => json({ error: message }, status);
export const USERNAME = /^[A-Za-z0-9_.@-]{1,64}$/;
export const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

type UserRow = { id: string; username: string; email: string | null; first_name: string; last_name: string };
const dto = (u: UserRow) => ({ id: u.id, username: u.username, email: u.email, firstName: u.first_name, lastName: u.last_name === "" ? null : u.last_name });

async function body(req: Request): Promise<Record<string, unknown>> {
  const b = await readJson(req, 64 * 1024);
  if (typeof b !== "object" || b === null || Array.isArray(b)) throw err("Body must be a JSON object", 400);
  return b as Record<string, unknown>;
}

function paging(req: Request): { page: number; limit: number } | Response {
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

const pagination = (total: number, page: number, limit: number) => ({
  totalPages: Math.ceil(total / limit), currentPage: page, itemsPerPage: limit, totalItems: total,
});

async function listUsers(req: Request, env: Env) {
  const p = paging(req);
  if (p instanceof Response) return p;
  const total = (await env.DB.prepare("SELECT COUNT(*) AS n FROM users").first<{ n: number }>())!.n;
  const { results } = await env.DB.prepare("SELECT id, username, email, first_name, last_name FROM users ORDER BY username, id LIMIT ?1 OFFSET ?2")
    .bind(p.limit, (p.page - 1) * p.limit).all<UserRow>();
  return json({ data: results.map(dto), pagination: pagination(total, p.page, p.limit) });
}

async function createUser(req: Request, env: Env) {
  const b = await body(req);
  const { username, email, firstName, lastName, isAdmin } = b;
  if (typeof username !== "string" || !USERNAME.test(username)) return err("Invalid username", 400);
  if (typeof firstName !== "string" || firstName.length > 100) return err("firstName must be at most 100 characters", 400);
  if (lastName != null && (typeof lastName !== "string" || lastName.length > 100)) return err("lastName must be at most 100 characters", 400);
  if (email != null && (typeof email !== "string" || email.length > 254 || !EMAIL.test(email))) return err("Invalid email", 400);
  if (isAdmin !== undefined && typeof isAdmin !== "boolean") return err("isAdmin must be a boolean", 400);
  if (isAdmin) return err("API keys cannot create admins", 400);
  const id = newId();
  const t = now();
  // One statement so the case-insensitive uniqueness check cannot race another insert.
  const r = await env.DB.prepare(
    `INSERT INTO users (id, username, email, first_name, last_name, is_admin, created_at, updated_at)
     SELECT ?1, ?2, ?3, ?4, ?5, 0, ?6, ?6 WHERE NOT EXISTS (SELECT 1 FROM users WHERE lower(username) = lower(?2))`,
  ).bind(id, username, email ?? null, firstName, lastName ?? "", t).run();
  if (r.meta.changes !== 1) return err("Username already exists", 409);
  return json(dto({ id, username, email: (email as string | null | undefined) ?? null, first_name: firstName, last_name: (lastName as string | null | undefined) ?? "" }), 201);
}

async function listGroups(req: Request, env: Env) {
  const p = paging(req);
  if (p instanceof Response) return p;
  const total = (await env.DB.prepare("SELECT COUNT(*) AS n FROM groups").first<{ n: number }>())!.n;
  const { results } = await env.DB.prepare("SELECT id, name FROM groups ORDER BY name, id LIMIT ?1 OFFSET ?2")
    .bind(p.limit, (p.page - 1) * p.limit).all<{ id: string; name: string }>();
  return json({ data: results.map((g) => ({ id: g.id, name: g.name, friendlyName: g.name })), pagination: pagination(total, p.page, p.limit) });
}

async function getGroup(_req: Request, env: Env, m: RegExpMatchArray) {
  const g = await env.DB.prepare("SELECT id, name FROM groups WHERE id = ?1").bind(m[1]).first<{ id: string; name: string }>();
  if (!g) return err("Group not found", 404);
  const { results } = await env.DB.prepare(
    "SELECT u.id, u.username FROM group_members gm JOIN users u ON u.id = gm.user_id WHERE gm.group_id = ?1 ORDER BY u.username, u.id",
  ).bind(g.id).all<{ id: string; username: string }>();
  return json({ id: g.id, name: g.name, users: results });
}

async function setMembers(req: Request, env: Env, m: RegExpMatchArray) {
  const b = await body(req);
  const ids = b.userIds;
  if (!Array.isArray(ids) || !ids.every((x) => typeof x === "string")) return err("userIds must be an array of strings", 400);
  const group = await env.DB.prepare("SELECT name FROM groups WHERE id = ?1").bind(m[1]).first<{ name: string }>();
  if (!group) return err("Group not found", 404);
  // A leaked API key must not be able to put someone into an admin-ish group (e.g. LabExtend's).
  if (!apiGroups(env).has(group.name)) return err("group not managed by API keys", 403);
  const unique = [...new Set(ids as string[])];
  // Chunked: D1 allows at most 100 bound parameters per statement.
  const found = new Set<string>();
  const checks = [];
  for (let i = 0; i < unique.length; i += 90) {
    const chunk = unique.slice(i, i + 90);
    checks.push(env.DB.prepare(`SELECT id FROM users WHERE id IN (${chunk.map((_, j) => "?" + (j + 1)).join(",")})`).bind(...chunk));
  }
  if (checks.length) for (const r of await env.DB.batch<{ id: string }>(checks)) for (const row of r.results) found.add(row.id);
  if (found.size !== unique.length) return err("Unknown user id", 400);
  await env.DB.batch([
    env.DB.prepare("DELETE FROM group_members WHERE group_id = ?1").bind(m[1]),
    ...unique.map((u) => env.DB.prepare("INSERT INTO group_members (group_id, user_id) VALUES (?1, ?2)").bind(m[1], u)),
  ]);
  return new Response(null, { status: 204 });
}

async function accessToken(req: Request, env: Env, m: RegExpMatchArray) {
  const b = await body(req);
  const ttl = b.ttl;
  if (typeof ttl !== "number" || !Number.isInteger(ttl) || ttl < 1 || ttl > MAX_LINK_TTL) return err(`ttl must be an integer from 1 to ${MAX_LINK_TTL}`, 400);
  const u = await env.DB.prepare("SELECT is_admin, disabled_at FROM users WHERE id = ?1").bind(m[1]).first<{ is_admin: number; disabled_at: number | null }>();
  if (!u) return err("User not found", 404);
  // A leaked API key must not become an admin session: the link session could register its own passkey.
  if (u.is_admin) return err("cannot create links for admin users", 403);
  if (u.disabled_at !== null) return err("user is disabled", 400);
  // Links are only for invites: a user with a passkey or outside the API-managed groups could be taken over.
  const { results: gs } = await env.DB.prepare("SELECT g.name FROM group_members gm JOIN groups g ON g.id = gm.group_id WHERE gm.user_id = ?1").bind(m[1]).all<{ name: string }>();
  const creds = (await env.DB.prepare("SELECT COUNT(*) AS n FROM credentials WHERE user_id = ?1").bind(m[1]).first<{ n: number }>())!.n;
  const allowed = apiGroups(env);
  if (creds > 0 || !gs.every((g) => allowed.has(g.name))) return err("links only for new users of API-managed groups", 403);
  return json({ token: await createLoginLink(env, m[1], ttl) }, 201);
}

const table: [string, RegExp, Handler][] = [
  ["GET", /^\/api\/users$/, listUsers],
  ["POST", /^\/api\/users$/, createUser],
  ["GET", /^\/api\/user-groups$/, listGroups],
  ["GET", /^\/api\/user-groups\/([^/]+)$/, getGroup],
  ["PUT", /^\/api\/user-groups\/([^/]+)\/users$/, setMembers],
  ["POST", /^\/api\/users\/([^/]+)\/one-time-access-token$/, accessToken],
];

async function authenticate(req: Request, env: Env): Promise<Response | null> {
  const ip = req.headers.get("cf-connecting-ip") ?? "unknown";
  const unauthorized = async () => ((await env.API_LIMIT.limit({ key: "api-ip:" + ip })).success ? err("unauthorized", 401) : err("rate limited", 429));
  const key = req.headers.get("x-api-key");
  if (!key) return unauthorized();
  const hash = await sha256(key);
  const row = await env.DB.prepare("SELECT 1 FROM api_keys WHERE key_hash = ?1").bind(hash).first();
  if (!row) return unauthorized();
  return (await env.API_LIMIT.limit({ key: "api:" + hash })).success ? null : err("rate limited", 429);
}

async function api(req: Request, env: Env): Promise<Response> {
  const denied = await authenticate(req, env);
  if (denied) return denied;
  const { pathname } = new URL(req.url);
  try {
    for (const [method, re, h] of table) {
      const m = req.method === method ? pathname.match(re) : null;
      if (m) return await h(req, env, m);
    }
  } catch (e) {
    if (e instanceof Response) return e;
    throw e;
  }
  return err("Not found", 404);
}

export const apiRoutes: [string, RegExp, typeof api][] = ["GET", "POST", "PUT", "PATCH", "DELETE"].map((m) => [m, /^\/api(\/.*)?$/, api]);
