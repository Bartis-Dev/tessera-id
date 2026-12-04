import type { Env } from "./env";
import { EMAIL, USERNAME } from "./api";
import { errorPage, layout } from "./pages";
import { createSession, sameOrigin } from "./session";
import { html, limited, newId, noStore, now, readForm, redirect, safeEqual, sha256, TOO_MANY } from "./util";

// Anything shorter is guessable and counts as unset.
const MIN_TOKEN = 20;
const tokenOf = (env: Env) => (env.SETUP_TOKEN ?? "").trim();
const notFound = () => errorPage("Page not found", 404);
const hasUser = async (env: Env) => !!(await env.DB.prepare("SELECT 1 FROM users LIMIT 1").first());
const page = (body: string, status = 200) => noStore(html(layout("Setup", `<section class="card flush"><div class="card-body">${body}</div></section>`), status));

async function show(env: Env): Promise<Response> {
  if (await hasUser(env)) return notFound();
  if (tokenOf(env).length < MIN_TOKEN) {
    return page(`<h1>Setup is locked</h1><p class="lead">Set the secret with <code>npx wrangler secret put SETUP_TOKEN</code>, then reload this page. The token must be at least ${MIN_TOKEN} characters; generate one with <code>node -e "console.log(require('crypto').randomBytes(24).toString('base64url'))"</code>.</p>`);
  }
  const f = (label: string, name: string, extra = "", type = "text") =>
    `<label class="field">${label}<input type="${type}" name="${name}" maxlength="254" autocomplete="off"${extra}></label>`;
  return page(`<h1>Create the first admin</h1>
<form class="stack" method="post" action="/setup">
${f("Setup token", "token", " required", "password")}${f("Username", "username", " required")}${f("Email (optional)", "email")}${f("First name (optional)", "first_name")}${f("Last name (optional)", "last_name")}
<button class="btn btn-primary" type="submit">Create admin</button>
</form>`);
}

async function create(req: Request, env: Env): Promise<Response> {
  if (await hasUser(env)) return notFound();
  if (!sameOrigin(req, env)) return errorPage("Forbidden", 403);
  if (await limited(env.AUTH_LIMIT, req, "setup")) return errorPage(TOO_MANY, 429);
  if (tokenOf(env).length < MIN_TOKEN) return errorPage("Setup is locked.", 403);
  let form: URLSearchParams;
  try {
    form = await readForm(req);
  } catch (e) {
    if (e instanceof Response) return e;
    throw e;
  }
  if (!safeEqual(await sha256((form.get("token") ?? "").trim()), await sha256(tokenOf(env)))) return errorPage("Invalid setup token.", 403);
  const g = (k: string) => (form.get(k) ?? "").trim();
  const username = g("username"), email = g("email"), first = g("first_name"), last = g("last_name");
  if (!USERNAME.test(username)) return errorPage("Invalid username. Use 1 to 64 letters, digits or _ . @ -", 400);
  if (first.length > 100 || last.length > 100) return errorPage("Names can have at most 100 characters.", 400);
  if (email && (email.length > 254 || !EMAIL.test(email))) return errorPage("Invalid email address.", 400);
  const id = newId();
  const t = now();
  // One statement that only inserts into an empty table, so two parallel setups cannot both win.
  const r = await env.DB.prepare(
    "INSERT INTO users (id, username, email, first_name, last_name, is_admin, created_at, updated_at) SELECT ?1, ?2, ?3, ?4, ?5, 1, ?6, ?6 WHERE NOT EXISTS (SELECT 1 FROM users)",
  ).bind(id, username, email || null, first, last, t).run();
  if (r.meta.changes !== 1) return notFound();
  const res = redirect("/account?new=1", 303);
  res.headers.append("set-cookie", await createSession(env, id, false));
  return noStore(res);
}

export const setupRoutes: [string, RegExp, (req: Request, env: Env) => Promise<Response>][] = [
  ["GET", /^\/setup$/, (_req, env) => show(env)],
  ["POST", /^\/setup$/, create],
];
