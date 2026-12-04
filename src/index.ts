import type { Env } from "./env";
import { discovery, jwksRoute } from "./keys";
import { adminRoutes } from "./admin";
import { apiRoutes } from "./api";
import { logoutRoutes } from "./logout";
import { linkRoutes } from "./links";
import { setupRoutes } from "./setup";
import { now } from "./util";
import { errorPage, pageRoutes, setInstanceHost, setInstanceName } from "./pages";
import { authorizeRoute, tokenRoute, userinfoRoute } from "./oidc";
import { loginOptionsRoute, loginVerifyRoute, registerOptionsRoute, registerVerifyRoute } from "./passkeys";

type Handler = (req: Request, env: Env, ctx: ExecutionContext, m: RegExpMatchArray) => Response | Promise<Response>;

// Later tasks append [method, pattern, handler] rows here.
const routes: [string, RegExp, Handler][] = [
  ["GET", /^\/\.well-known\/openid-configuration$/, discovery],
  ["GET", /^\/\.well-known\/jwks\.json$/, jwksRoute],
  ["GET", /^\/authorize$/, authorizeRoute],
  ["POST", /^\/token$/, tokenRoute],
  ["GET", /^\/userinfo$/, userinfoRoute],
  ["POST", /^\/userinfo$/, userinfoRoute],
  ["POST", /^\/webauthn\/login\/options$/, loginOptionsRoute],
  ["POST", /^\/webauthn\/login\/verify$/, loginVerifyRoute],
  ["POST", /^\/webauthn\/register\/options$/, registerOptionsRoute],
  ["POST", /^\/webauthn\/register\/verify$/, registerVerifyRoute],
  ...linkRoutes,
  ...setupRoutes,
  ...adminRoutes,
  ...apiRoutes,
  ...logoutRoutes,
  ...pageRoutes,
];

// Also mirrored in public/_headers for static assets (test/headers.test.ts keeps them in sync).
export const SECURITY_HEADERS: Record<string, string> = {
  "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
  "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
  "X-Content-Type-Options": "nosniff",
  // Not no-referrer: Chrome then sends "Origin: null" on same-origin form POSTs and the CSRF check rejects every form. same-origin sends no referrer cross-origin.
  "Referrer-Policy": "same-origin",
};

export function withSecurityHeaders(res: Response): Response {
  // Responses from fetch() (assets) have immutable headers, so rebuild.
  const out = new Response(res.body, res);
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) out.headers.set(k, v);
  return out;
}

// Browser public clients (SPAs) call these cross-origin. None use cookies, so * without credentials is safe.
const CORS_GET = new Set(["/.well-known/openid-configuration", "/.well-known/jwks.json"]);
const PREFLIGHT: Record<string, string> = { "/token": "POST", "/userinfo": "GET, POST" };

async function route(req: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
  const { pathname } = new URL(req.url);
  if (req.method === "OPTIONS" && PREFLIGHT[pathname]) {
    return new Response(null, { status: 204, headers: { "access-control-allow-origin": "*", "access-control-allow-methods": PREFLIGHT[pathname], "access-control-allow-headers": "authorization, content-type", "access-control-max-age": "86400" } });
  }
  for (const [method, re, handler] of routes) {
    const m = req.method === method ? pathname.match(re) : null;
    if (m) {
      const res = await handler(req, env, ctx, m);
      if (CORS_GET.has(pathname) || PREFLIGHT[pathname]) res.headers.set("access-control-allow-origin", "*");
      return res;
    }
  }
  return errorPage("Page not found", 404);
}

export default {
  async fetch(req: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    setInstanceHost(env.ISSUER);
    setInstanceName(env.RP_NAME);
    try {
      return withSecurityHeaders(await route(req, env, ctx));
    } catch (e) {
      console.error("unhandled error:", e instanceof Error ? e.message : String(e));
      return withSecurityHeaders(errorPage("Something went wrong. Please try again.", 500));
    }
  },
  async scheduled(_c, env): Promise<void> {
    const n = now();
    await env.DB.batch(
      ["webauthn_challenges", "auth_codes", "sessions", "login_links", "access_tokens"].map((t) =>
        env.DB.prepare(`DELETE FROM ${t} WHERE expires_at <= ?1`).bind(n)),
    );
  },
} satisfies ExportedHandler<Env>;
