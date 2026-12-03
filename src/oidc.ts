import type { Env } from "./env";
import { signJwt } from "./keys";
import { errorPage } from "./pages";
import { getSession, type User } from "./session";
import { b64url, json, limited, now, randomToken, readForm, redirect, safeEqual, sha256, TOO_MANY } from "./util";

const SCOPES = ["openid", "profile", "email", "groups"];
const CODE_TTL = 60;
const TOKEN_TTL = 3600;
const MAX_PARAM = 512;
const CHALLENGE_RE = /^[A-Za-z0-9_-]{43}$/;
const VERIFIER_RE = /^[A-Za-z0-9\-._~]{43,128}$/;

// A restricted client without allowed groups admits nobody (fails closed when its last group is deleted).
export async function userAllowedForClient(env: Env, clientId: string, userId: string): Promise<boolean> {
  const row = await env.DB.prepare(
    `SELECT NOT EXISTS (SELECT 1 FROM clients WHERE id = ?1 AND is_group_restricted = 1)
         OR EXISTS (SELECT 1 FROM client_groups cg JOIN group_members gm ON gm.group_id = cg.group_id
                    WHERE cg.client_id = ?1 AND gm.user_id = ?2) AS ok`,
  ).bind(clientId, userId).first<{ ok: number }>();
  return row?.ok === 1;
}

export function buildClaims(user: User, groups: string[], scope: string): Record<string, unknown> {
  const s = scope.split(" ");
  const c: Record<string, unknown> = { sub: user.id };
  if (s.includes("email") && user.email) {
    c.email = user.email;
    c.email_verified = user.email_verified === 1;
  }
  if (s.includes("profile")) {
    const name = user.display_name || `${user.first_name} ${user.last_name ?? ""}`.trim();
    if (name) c.name = name;
    if (user.first_name) c.given_name = user.first_name;
    if (user.last_name) c.family_name = user.last_name;
    c.preferred_username = user.username;
  }
  if (s.includes("groups")) c.groups = [...groups].sort();
  return c;
}

async function groupNames(env: Env, userId: string): Promise<string[]> {
  const { results } = await env.DB.prepare("SELECT g.name FROM groups g JOIN group_members m ON m.group_id = g.id WHERE m.user_id = ?1 ORDER BY g.name")
    .bind(userId).all<{ name: string }>();
  return results.map((r) => r.name);
}

async function activeUser(env: Env, id: string): Promise<User | null> {
  return env.DB.prepare("SELECT id, username, email, first_name, last_name, display_name, email_verified, locale, is_admin, disabled_at FROM users WHERE id = ?1 AND disabled_at IS NULL")
    .bind(id).first<User>();
}

function clientRedirect(redirectUri: string, params: Record<string, string | undefined>, iss: string): Response {
  const u = new URL(redirectUri);
  for (const [k, v] of Object.entries(params)) if (v !== undefined) u.searchParams.set(k, v);
  u.searchParams.set("iss", iss);
  return redirect(u.toString());
}

export async function authorizeRoute(req: Request, env: Env): Promise<Response> {
  const url = new URL(req.url);
  const q = url.searchParams;
  for (const k of new Set(q.keys())) if (q.getAll(k).length > 1) return errorPage("Invalid request: duplicate parameter.", 400);

  const clientId = q.get("client_id") ?? "";
  const row = clientId
    ? await env.DB.prepare("SELECT redirect_uris, is_public, pkce_required FROM clients WHERE id = ?1").bind(clientId).first<{ redirect_uris: string; is_public: number; pkce_required: number }>()
    : null;
  if (!row) return errorPage("Invalid request: unknown application.", 400);
  const uris = JSON.parse(row.redirect_uris) as string[];
  const redirectUri = q.get("redirect_uri") ?? "";
  if (!uris.includes(redirectUri)) return errorPage("Invalid request: redirect address is not registered.", 400);

  // An over-long state is never echoed back.
  const rawState = q.get("state") ?? undefined;
  const stateOk = (rawState?.length ?? 0) <= MAX_PARAM;
  const state = stateOk ? rawState : undefined;
  const fail = (error: string, description: string) =>
    clientRedirect(redirectUri, { error, error_description: description, state }, env.ISSUER);

  if (!stateOk) return fail("invalid_request", "state too long");
  if (q.get("response_type") !== "code") return fail("unsupported_response_type", "response_type must be code");
  const scope = [...new Set((q.get("scope") ?? "").split(" "))].filter((x) => SCOPES.includes(x));
  if (!scope.includes("openid")) return fail("invalid_scope", "scope must include openid");
  // Public clients always need PKCE; otherwise it is optional, but if offered it must be valid S256.
  const rawChallenge = q.get("code_challenge");
  const needPkce = row.is_public === 1 || row.pkce_required === 1;
  if (needPkce || rawChallenge !== null || q.has("code_challenge_method")) {
    if (!rawChallenge || !CHALLENGE_RE.test(rawChallenge)) return fail("invalid_request", "a valid S256 code_challenge is required");
    if (q.get("code_challenge_method") !== "S256") return fail("invalid_request", "code_challenge_method must be S256");
  }
  // '' marks a code issued without PKCE (auth_codes.code_challenge is NOT NULL).
  const challenge = rawChallenge ?? "";
  const nonce = q.get("nonce") ?? undefined;
  if ((nonce?.length ?? 0) > MAX_PARAM) return fail("invalid_request", "nonce too long");

  const session = await getSession(env, req);
  if (!session && q.get("prompt") === "none") return fail("login_required", "no active session");
  if (!session) return redirect("/signin?return=" + encodeURIComponent(url.pathname + url.search));
  if (!(await userAllowedForClient(env, clientId, session.user.id))) {
    return errorPage("You do not have access to this application.", 403);
  }

  const code = randomToken();
  await env.DB.prepare(
    "INSERT INTO auth_codes (code_hash, client_id, user_id, redirect_uri, code_challenge, nonce, scope, auth_time, expires_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
  ).bind(await sha256(code), clientId, session.user.id, redirectUri, challenge, nonce ?? null, scope.join(" "), session.created_at, now() + CODE_TTL).run();
  return clientRedirect(redirectUri, { code, state }, env.ISSUER);
}

const tokenJson = (body: unknown, status = 200, headers: Record<string, string> = {}): Response =>
  json(body, status, { "cache-control": "no-store", pragma: "no-cache", ...headers });

const tokenError = (error: string, description?: string, status = 400, headers: Record<string, string> = {}): Response =>
  tokenJson(description ? { error, error_description: description } : { error }, status, headers);

const invalidClient = () => tokenError("invalid_client", "client authentication failed", 401, { "www-authenticate": 'Basic realm="tessera"' });

// RFC 6749 2.3.1: Basic credentials are form-urlencoded before base64.
const formDecode = (v: string) => decodeURIComponent(v.replaceAll("+", " "));

function parseBasic(header: string): [string, string] | null {
  try {
    const raw = atob(header.slice(6).trim());
    const i = raw.indexOf(":");
    if (i < 0) return null;
    return [formDecode(raw.slice(0, i)), formDecode(raw.slice(i + 1))];
  } catch {
    return null;
  }
}

export async function tokenRoute(req: Request, env: Env): Promise<Response> {
  if (await limited(env.AUTH_LIMIT, req, "token")) return tokenError("invalid_request", TOO_MANY, 429);
  let form: URLSearchParams;
  try {
    form = await readForm(req);
  } catch (e) {
    if (e instanceof Response) return tokenError("invalid_request", "request too large", 413);
    throw e;
  }

  for (const k of new Set(form.keys())) if (form.getAll(k).length > 1) return tokenError("invalid_request", "duplicate parameter");

  const auth = req.headers.get("authorization");
  let clientId: string;
  let secret: string;
  if (auth && /^basic /i.test(auth)) {
    if (form.has("client_secret")) return tokenError("invalid_request", "use one client authentication method");
    const basic = parseBasic(auth);
    if (!basic) return invalidClient();
    [clientId, secret] = basic;
    if (form.has("client_id") && form.get("client_id") !== clientId) return tokenError("invalid_request", "client_id does not match the authenticated client");
  } else {
    clientId = form.get("client_id") ?? "";
    secret = form.get("client_secret") ?? "";
  }
  const client = clientId
    ? await env.DB.prepare("SELECT secret_hash, is_public, pkce_required FROM clients WHERE id = ?1").bind(clientId).first<{ secret_hash: string; is_public: number; pkce_required: number }>()
    : null;
  if (!client) return invalidClient();
  if (client.is_public === 1) {
    if (secret || (auth && /^basic /i.test(auth))) return invalidClient();
  } else if (!client.secret_hash || !secret || !safeEqual(await sha256(secret), client.secret_hash)) return invalidClient();

  if (form.get("grant_type") !== "authorization_code") return tokenError("unsupported_grant_type");
  const code = form.get("code");
  const redirectUri = form.get("redirect_uri");
  if (!code || !redirectUri) return tokenError("invalid_request", "code and redirect_uri are required");

  // Consumed before any other check, so every failed attempt burns the code.
  const row = await env.DB.prepare("DELETE FROM auth_codes WHERE code_hash = ?1 RETURNING *")
    .bind(await sha256(code)).first<{ client_id: string; user_id: string; redirect_uri: string; code_challenge: string; nonce: string | null; scope: string; auth_time: number; expires_at: number }>();
  const grant = () => tokenError("invalid_grant");
  if (!row || row.expires_at <= now() || row.client_id !== clientId || row.redirect_uri !== redirectUri) return grant();
  const verifier = form.get("code_verifier");
  if (row.code_challenge === "") {
    // Downgrade protection: a code issued without a challenge never accepts a verifier.
    if (verifier !== null) return grant();
    // The client may have become public or PKCE-required after the code was issued.
    if (client.is_public === 1 || client.pkce_required === 1) return grant();
  } else {
    if (verifier === null || !VERIFIER_RE.test(verifier)) return grant();
    const expected = b64url(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)));
    if (!safeEqual(expected, row.code_challenge)) return grant();
  }

  const user = await activeUser(env, row.user_id);
  if (!user || !(await userAllowedForClient(env, clientId, user.id))) return grant();

  const claims = buildClaims(user, await groupNames(env, user.id), row.scope);
  const idToken = await signJwt(env, { ...claims, aud: clientId, azp: clientId, auth_time: row.auth_time, ...(row.nonce ? { nonce: row.nonce } : {}) }, TOKEN_TTL);
  const access = randomToken();
  await env.DB.prepare("INSERT INTO access_tokens (token_hash, user_id, client_id, scope, expires_at) VALUES (?1, ?2, ?3, ?4, ?5)")
    .bind(await sha256(access), user.id, clientId, row.scope, now() + TOKEN_TTL).run();
  return tokenJson({ access_token: access, token_type: "Bearer", expires_in: TOKEN_TTL, id_token: idToken, scope: row.scope });
}

export async function userinfoRoute(req: Request, env: Env): Promise<Response> {
  const unauthorized = () =>
    json({ error: "invalid_token" }, 401, { "www-authenticate": 'Bearer error="invalid_token"', "cache-control": "no-store" });
  const m = /^bearer (\S+)$/i.exec(req.headers.get("authorization") ?? "");
  if (!m) return unauthorized();
  const t = await env.DB.prepare("SELECT t.user_id, t.scope, t.client_id FROM access_tokens t JOIN clients c ON c.id = t.client_id WHERE t.token_hash = ?1 AND t.expires_at > ?2")
    .bind(await sha256(m[1]), now()).first<{ user_id: string; scope: string; client_id: string }>();
  const user = t && (await activeUser(env, t.user_id));
  if (!t || !user || !(await userAllowedForClient(env, t.client_id, user.id))) return unauthorized();
  return json(buildClaims(user, await groupNames(env, user.id), t.scope), 200, { "cache-control": "no-store" });
}
