import type { Env } from "./env";
import { esc, html, now, randomToken, redirect, safeEqual, sha256 } from "./util";

export type User = {
  id: string;
  username: string;
  email: string | null;
  first_name: string;
  last_name: string | null;
  is_admin: number;
  disabled_at: number | null;
};

const COOKIE = "__Host-idp_session";
const TTL = 7 * 24 * 3600;
const FRESH = 900;
const attrs = "HttpOnly; Secure; SameSite=Lax; Path=/";

function cookieValue(req: Request): string | null {
  for (const part of (req.headers.get("cookie") ?? "").split(";")) {
    const i = part.indexOf("=");
    if (i < 0) continue;
    if (part.slice(0, i).trim() === COOKIE) return part.slice(i + 1).trim() || null;
  }
  return null;
}

export async function createSession(env: Env, userId: string, viaPasskey: boolean): Promise<string> {
  const token = randomToken();
  const t = now();
  await env.DB.prepare("INSERT INTO sessions (id_hash, user_id, created_at, expires_at, passkey_at) VALUES (?1, ?2, ?3, ?4, ?5)")
    .bind(await sha256(token), userId, t, t + TTL, viaPasskey ? t : null)
    .run();
  return `${COOKIE}=${token}; ${attrs}; Max-Age=${TTL}`;
}

export async function getSession(env: Env, req: Request) {
  const token = cookieValue(req);
  if (!token) return null;
  const row = await env.DB.prepare(
    `SELECT s.id_hash, s.passkey_at, s.created_at, u.id, u.username, u.email, u.first_name, u.last_name, u.is_admin, u.disabled_at
     FROM sessions s JOIN users u ON u.id = s.user_id
     WHERE s.id_hash = ?1 AND s.expires_at > ?2 AND u.disabled_at IS NULL`,
  ).bind(await sha256(token), now()).first<Record<string, any>>();
  if (!row) return null;
  const { id_hash, passkey_at, created_at, ...user } = row;
  return { id_hash: id_hash as string, passkey_at: passkey_at as number | null, created_at: created_at as number, user: user as User };
}

export async function markPasskey(env: Env, idHash: string): Promise<void> {
  await env.DB.prepare("UPDATE sessions SET passkey_at = ?1 WHERE id_hash = ?2").bind(now(), idHash).run();
}

export async function destroySession(env: Env, req: Request): Promise<string> {
  const token = cookieValue(req);
  if (token) await env.DB.prepare("DELETE FROM sessions WHERE id_hash = ?1").bind(await sha256(token)).run();
  return `${COOKIE}=; ${attrs}; Max-Age=0`;
}

export const sameOrigin = (req: Request, env: Env): boolean => {
  const o = req.headers.get("origin");
  return o !== null && safeEqual(o, env.ORIGIN);
};

export async function requireAdmin(env: Env, req: Request): Promise<User | Response> {
  const s = await getSession(env, req);
  if (!s || s.passkey_at === null || now() - s.passkey_at > FRESH) {
    const u = new URL(req.url);
    return redirect("/signin?return=" + encodeURIComponent(u.pathname + u.search));
  }
  if (!s.user.is_admin) return html(`<!doctype html><title>Forbidden</title><p>${esc("You do not have access to the admin area.")}</p>`, 403);
  return s.user;
}
