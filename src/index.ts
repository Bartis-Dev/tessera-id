import type { Env } from "./env";

type Handler = (req: Request, env: Env, ctx: ExecutionContext, m: RegExpMatchArray) => Response | Promise<Response>;

// Later tasks append [method, pattern, handler] rows here.
const routes: [string, RegExp, Handler][] = [];

export function withSecurityHeaders(res: Response): Response {
  // Responses from fetch() (assets) have immutable headers, so rebuild.
  const out = new Response(res.body, res);
  out.headers.set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
  out.headers.set("Strict-Transport-Security", "max-age=63072000; includeSubDomains");
  out.headers.set("X-Content-Type-Options", "nosniff");
  out.headers.set("Referrer-Policy", "no-referrer");
  return out;
}

async function route(req: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
  const { pathname } = new URL(req.url);
  for (const [method, re, handler] of routes) {
    const m = req.method === method ? pathname.match(re) : null;
    if (m) return handler(req, env, ctx, m);
  }
  return new Response("Not found", { status: 404 });
}

export default {
  async fetch(req: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    return withSecurityHeaders(await route(req, env, ctx));
  },
  async scheduled(): Promise<void> {},
} satisfies ExportedHandler<Env>;
