import { compactVerify, decodeProtectedHeader, importJWK } from "jose";
import type { Env } from "./env";
import { jwks } from "./keys";
import { errorPage, layout } from "./pages";
import { destroySession, getSession, sameOrigin } from "./session";
import { esc, html, noStore, readForm, redirect } from "./util";

const PARAMS = ["id_token_hint", "client_id", "post_logout_redirect_uri", "state", "logout_hint"];
const MAX: Record<string, number> = { id_token_hint: 8192, state: 512 };

class Bad extends Error {}

// Signature and issuer only; exp is deliberately ignored (RP-initiated logout allows expired hints).
async function verifyHint(env: Env, token: string): Promise<{ sub: string; aud: string | null }> {
  try {
    const h = decodeProtectedHeader(token);
    if (h.alg !== "RS256") throw new Bad();
    const jwk = (await jwks(env)).keys.find((k) => k.kid === h.kid);
    if (!jwk) throw new Bad();
    const { payload } = await compactVerify(token, await importJWK(jwk, "RS256"), { algorithms: ["RS256"] });
    const c = JSON.parse(new TextDecoder().decode(payload));
    if (c.iss !== env.ISSUER || typeof c.sub !== "string") throw new Bad();
    const aud = typeof c.aud === "string" ? c.aud : Array.isArray(c.aud) && c.aud.length === 1 && typeof c.aud[0] === "string" ? c.aud[0] : null;
    return { sub: c.sub, aud };
  } catch {
    throw new Bad();
  }
}

const signedOut = () =>
  noStore(html(layout("Signed out", `<section class="card flush"><div class="card-body"><h1>You are signed out.</h1><a class="btn btn-primary btn-block" href="/signin">Sign in again</a></div></section>`)));

function confirmPage(p: URLSearchParams): Response {
  const hidden = PARAMS.filter((k) => p.has(k)).map((k) => `<input type="hidden" name="${k}" value="${esc(p.get(k)!)}">`).join("");
  return noStore(html(layout("Sign out", `<section class="card flush"><div class="card-body"><h1>Sign out of Tessera ID?</h1><form method="post" action="/end-session">${hidden}<input type="hidden" name="confirm" value="1"><button class="btn btn-primary btn-block" type="submit">Sign out</button></form><a class="btn btn-block" href="/account">Cancel</a></div></section>`)));
}

async function endSession(req: Request, env: Env): Promise<Response> {
  const post = req.method === "POST";
  try {
    const p = post ? await readForm(req) : new URL(req.url).searchParams;
    for (const k of [...PARAMS, "confirm"]) {
      const all = p.getAll(k);
      if (all.length > 1 || (all[0] ?? "").length > (MAX[k] ?? 2048)) throw new Bad();
    }
    const hint = p.get("id_token_hint");
    const claims = hint ? await verifyHint(env, hint) : null;
    const given = p.get("client_id");
    if (claims?.aud && given && claims.aud !== given) throw new Bad();
    const clientId = claims?.aud ?? given;
    const target = p.get("post_logout_redirect_uri");
    let dest: URL | null = null;
    if (target) {
      const row = clientId ? await env.DB.prepare("SELECT logout_redirect_uris FROM clients WHERE id = ?1").bind(clientId).first<{ logout_redirect_uris: string }>() : null;
      if (!row || !(JSON.parse(row.logout_redirect_uris || "[]") as string[]).includes(target)) throw new Bad();
      dest = new URL(target);
      const state = p.get("state");
      if (state) dest.searchParams.set("state", state);
    }
    const session = await getSession(env, req);
    if (session) {
      const proven = claims !== null && claims.sub === session.user.id;
      if (!proven && !(post && p.get("confirm") === "1" && sameOrigin(req, env))) return confirmPage(p);
    }
    const res = dest ? redirect(dest.toString(), post ? 303 : 302) : signedOut();
    // Without a session there is nothing to sign out; a cross-site POST must not get to clear the cookie.
    if (session) res.headers.set("set-cookie", await destroySession(env, req));
    return noStore(res);
  } catch (e) {
    if (e instanceof Bad) return errorPage("Invalid sign-out request.", 400);
    if (e instanceof Response) return e;
    throw e;
  }
}

export const logoutRoutes: [string, RegExp, (req: Request, env: Env) => Promise<Response>][] = [
  ["GET", /^\/end-session$/, endSession],
  ["POST", /^\/end-session$/, endSession],
];
