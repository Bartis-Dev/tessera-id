import type { Env } from "./env";
import { errorPage, instance, layout } from "./pages";
import { createSession, destroySession, sameOrigin } from "./session";
import { esc, html, limited, noStore, now, randomToken, redirect, sha256, TOO_MANY } from "./util";

export const MAX_LINK_TTL = 2678400; // 31 days, Pocket ID's limit

export const apiGroups = (env: Env) => new Set(env.API_GROUPS.split(",").map((g) => g.trim()).filter(Boolean));

// What a scoped API key may mint a link for: passkey-less, non-admin users it created itself (users.created_by_scoped_key), solely in API_GROUPS (no group is fine).
// Used when minting and again when the link is used, so the rule cannot drift.
export async function scopedLinkBlock(env: Env, userId: string): Promise<"admin" | "managed" | null> {
  const u = await env.DB.prepare("SELECT is_admin, created_by_scoped_key FROM users WHERE id = ?1").bind(userId).first<{ is_admin: number; created_by_scoped_key: number }>();
  if (!u || u.is_admin) return "admin";
  const { results: gs } = await env.DB.prepare("SELECT g.name FROM group_members gm JOIN groups g ON g.id = gm.group_id WHERE gm.user_id = ?1").bind(userId).all<{ name: string }>();
  const creds = (await env.DB.prepare("SELECT COUNT(*) AS n FROM credentials WHERE user_id = ?1").bind(userId).first<{ n: number }>())!.n;
  const allowed = apiGroups(env);
  return creds > 0 || !u.created_by_scoped_key || !gs.every((g) => allowed.has(g.name)) ? "managed" : null;
}

async function linkAllowed(env: Env, userId: string, apiKeyHash: string | null): Promise<boolean> {
  if (apiKeyHash === null) return true; // admin-UI link
  const key = await env.DB.prepare("SELECT role FROM api_keys WHERE key_hash = ?1").bind(apiKeyHash).first<{ role: string }>();
  return !!key && (key.role !== "scoped" || (await scopedLinkBlock(env, userId)) === null);
}

export async function createLoginLink(env: Env, userId: string, ttlSeconds: number, apiKeyHash: string | null = null): Promise<string> {
  if (!Number.isInteger(ttlSeconds) || ttlSeconds < 1 || ttlSeconds > MAX_LINK_TTL) throw new RangeError("ttl out of range");
  const token = randomToken();
  await env.DB.prepare("INSERT INTO login_links (token_hash, user_id, expires_at, api_key_hash) VALUES (?1, ?2, ?3, ?4)")
    .bind(await sha256(token), userId, now() + ttlSeconds, apiKeyHash).run();
  return token;
}

const invalid = () => errorPage("This link is invalid or has expired.", 400);

// GET only checks; consuming happens on POST so link scanners cannot burn the token.
async function show(env: Env, token: string): Promise<Response> {
  const row = await env.DB.prepare(
    "SELECT l.user_id, l.api_key_hash FROM login_links l JOIN users u ON u.id = l.user_id WHERE l.token_hash = ?1 AND l.expires_at > ?2 AND u.disabled_at IS NULL",
  ).bind(await sha256(token), now()).first<{ user_id: string; api_key_hash: string | null }>();
  if (!row || !(await linkAllowed(env, row.user_id, row.api_key_hash))) return invalid();
  return noStore(html(layout(
    "Sign in",
    `<section class="card flush">
<div class="band"><p>One-time sign-in link for <b>${esc(instance())}</b></p></div>
<div class="card-body">
<h1>Continue to sign in</h1>
<p class="lead">This link signs you in once. You will be asked to add a passkey.</p>
<form method="post" action="/lc/${esc(encodeURIComponent(token))}"><button class="btn btn-primary btn-block btn-lg" type="submit">Continue</button></form>
</div>
</section>`,
  )));
}

async function consume(req: Request, env: Env, token: string): Promise<Response> {
  if (!sameOrigin(req, env)) return errorPage("Forbidden", 403);
  if (await limited(env.AUTH_LIMIT, req, "link")) return errorPage(TOO_MANY, 429);
  const row = await env.DB.prepare("DELETE FROM login_links WHERE token_hash = ?1 AND expires_at > ?2 RETURNING user_id, api_key_hash")
    .bind(await sha256(token), now()).first<{ user_id: string; api_key_hash: string | null }>();
  // The link is burned above, so a failed re-check cannot be retried.
  if (!row || !(await linkAllowed(env, row.user_id, row.api_key_hash))) return invalid();
  const user = await env.DB.prepare("SELECT 1 FROM users WHERE id = ?1 AND disabled_at IS NULL").bind(row.user_id).first();
  if (!user) return invalid();
  const old = await destroySession(env, req);
  const res = redirect("/account?new=1", 303);
  res.headers.append("set-cookie", old);
  // Appended last so the browser keeps the new cookie.
  res.headers.append("set-cookie", await createSession(env, row.user_id, false));
  return noStore(res);
}

const dec = (s: string): string => {
  try {
    return decodeURIComponent(s);
  } catch {
    return "";
  }
};

export const linkRoutes: [string, RegExp, (req: Request, env: Env, ctx: ExecutionContext, m: RegExpMatchArray) => Response | Promise<Response>][] = [
  ["GET", /^\/lc\/([^/]+)$/, (_req, env, _c, m) => show(env, dec(m[1]))],
  ["POST", /^\/lc\/([^/]+)$/, (req, env, _c, m) => consume(req, env, dec(m[1]))],
];
