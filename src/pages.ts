import type { Env } from "./env";
import { destroySession, getSession, sameOrigin, type User } from "./session";
import { LOGO_MINI_SVG } from "./logo";
import { esc, html, noStore, readForm, redirect } from "./util";

type Ctx = ExecutionContext;
type Match = RegExpMatchArray;

// Only local absolute paths: no scheme, no protocol-relative "//", no backslash, no control chars.
export function safeReturn(raw: string | null): string {
  if (raw && raw.startsWith("/") && !raw.startsWith("//") && !/[\\\u0000-\u001f\u007f]/.test(raw)) return raw;
  return "/account";
}

const CONTRACT = `<!--
THESIS: a passkey is half of a broken Roman token; the sign-in page shows the token and asks you to show your half. Refuses the generic centered white login card with a blue button.
OWN-WORLD: dark console (ground #0b0d0e, panel #121516, data panel #0f1213, hairlines #232829), Hanken Grotesk text, JetBrains Mono only for data (hosts, ids, scopes, dates, secrets, URLs), one action colour verde #4f9a76 on ink #06110b; the mosaic token (ochre/marble left, verde/pompeii right) is the only place the Roman colours appear.
STORY: a member lands from an app, sees which app asks and what it will receive, presses one button, the token halves join, they are back in the app.
FIRST VIEWPORT: centered 460px column: mini mark + "Tessera ID" left (the only mark on screen), instance host in mono right; card with "<App> asks you to sign in", heading "Show your half.", lead, full-width verde button; request details in the data panel at the bottom of the card; recovery hint under the card.
FORM: mosaic console, owner pick M3 (mix of directions B and C), seed key 532bbdb4 (user-pinned directions override the roll).
FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance
-->`;

// Set once per request by the Worker entry so layout() can show the instance host without every caller passing it.
let instanceHost = "";
export function setInstanceHost(issuer: string): void {
  try {
    instanceHost = new URL(issuer).host;
  } catch {
    instanceHost = "";
  }
}

// The display name (RP_NAME); "Tessera ID" keeps the badge brand, any other name is plain text.
const DEFAULT_NAME = "Tessera ID";
let instanceName = DEFAULT_NAME;
export const resolveName = (name: string | undefined): string => name?.trim() || DEFAULT_NAME;
export function setInstanceName(name: string | undefined): void {
  instanceName = resolveName(name);
}
export const instance = (): string => instanceName;

export function layout(title: string, body: string, user?: User, current?: "account" | "admin"): string {
  const host = instanceHost ? `<span class="host">${esc(instanceHost)}</span>` : "";
  const label = instanceName === DEFAULT_NAME ? `Tessera<span class="brand-id">ID</span>` : esc(instanceName);
  const brand = `<a class="brand" href="/" aria-label="${esc(instanceName)}">${LOGO_MINI_SVG}<span>${label}</span></a>`;
  const top = user
    ? `<header class="top">${brand}<nav class="top-nav" aria-label="Account">${host}<div class="top-links"><span class="who">${esc(user.first_name)}</span><a href="/account"${
        current === "account" ? ' aria-current="page"' : ""
      }>Your passkeys</a>${
        user.is_admin ? `<a href="/admin"${current === "admin" ? ' aria-current="page"' : ""}>Admin</a>` : ""
      }</div><form method="post" action="/signout"><button class="btn btn-quiet" type="submit">Sign out</button></form></nav></header>`
    : `<header class="top">${brand}${host}</header>`;
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)} · ${esc(instanceName)}</title>
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="preload" href="/fonts/hanken-grotesk-latin-400-normal.woff2" as="font" type="font/woff2" crossorigin>
<link rel="stylesheet" href="/app.css">
</head>
<body>
${CONTRACT}
<div class="shell${user ? " wide" : ""}">
${top}
<main>
${body}
</main>
</div>
</body>
</html>`;
}

export function errorPage(message: string, status: number): Response {
  return noStore(html(layout("Error", `<section class="card flush"><div class="card-body"><h1>Something went wrong</h1><p class="alert-text">${esc(message)}</p><a class="btn btn-block" href="/account">Back to your account</a></div></section>`), status));
}

const FLASH: Record<string, string> = { renamed: "Passkey renamed.", deleted: "Passkey deleted.", added: "Passkey added." };

export const fmt = (t: number | null) => (t === null ? "Never" : new Date(t * 1000).toISOString().slice(0, 16).replace("T", " ") + " UTC");

const SCOPE_TAGS: Record<string, string> = { openid: "identity", profile: "name", email: "email", groups: "groups" };

// The authorize request behind the sign-in: which application asks, where it returns to, what it receives.
async function requester(env: Env, ret: string): Promise<{ name: string; host: string; shares: string[] } | null> {
  const u = new URL(ret, "https://x.invalid");
  if (u.pathname !== "/authorize") return null;
  const id = u.searchParams.get("client_id");
  if (!id) return null;
  const row = await env.DB.prepare("SELECT name FROM clients WHERE id = ?1").bind(id).first<{ name: string }>();
  if (!row) return null;
  let host = "";
  try {
    host = new URL(u.searchParams.get("redirect_uri") ?? "").host;
  } catch {}
  const shares = [...new Set((u.searchParams.get("scope") ?? "").split(/\s+/).map((x) => SCOPE_TAGS[x]).filter(Boolean))];
  return { name: row.name, host, shares };
}

async function signin(req: Request, env: Env): Promise<Response> {
  const ret = safeReturn(new URL(req.url).searchParams.get("return"));
  const app = await requester(env, ret);
  const band = app ? `<p><b>${esc(app.name)}</b> asks you to sign in</p>` : `<p>Sign in to <b>${esc(instanceName)}</b></p>`;
  const rows = app
    ? `<dl class="data"><dt>Application</dt><dd>${esc(app.name)}</dd>${app.host ? `<dt>Returns to</dt><dd>${esc(app.host)}</dd>` : ""}${
        app.shares.length ? `<dt>Shares</dt><dd>${app.shares.map((t) => `<span class="tag">${t}</span>`).join("")}</dd>` : ""
      }</dl>`
    : "";
  return noStore(html(
    layout(
      "Sign in",
      `<section class="card flush">
<div class="band">${band}</div>
<div class="card-body">
<h1>Show your half.</h1>
<p class="lead">${app ? "Your passkey completes the token. Nothing is shared until you confirm." : "Your passkey completes the token."}</p>
<div class="alert" role="alert" hidden></div>
<button class="btn btn-primary btn-block btn-lg" id="signin" type="button" data-return="${esc(ret)}">Sign in with passkey</button>
</div>
${rows}
</section>
<p class="under">No passkey here? Ask your admin for a sign-in link.</p>
<script src="/webauthn.umd.js" defer></script>
<script src="/passkey.js" defer></script>`,
    ),
  ));
}

type Cred = { id: string; name: string; created_at: number; last_used_at: number | null };

async function account(req: Request, env: Env): Promise<Response> {
  const s = await getSession(env, req);
  if (!s) return redirect("/signin?return=" + encodeURIComponent("/account"));
  const q = new URL(req.url).searchParams;
  const { results } = await env.DB.prepare("SELECT id, name, created_at, last_used_at FROM credentials WHERE user_id = ?1 ORDER BY created_at, id")
    .bind(s.user.id).all<Cred>();
  const rows = results.map((c) => `<tr>
<td data-label="Name">${esc(c.name)}</td>
<td data-label="Added" class="mono">${fmt(c.created_at)}</td>
<td data-label="Last used" class="mono">${fmt(c.last_used_at)}</td>
<td data-label="Actions" class="actions">
<form class="inline" method="post" action="/account/passkeys/${esc(encodeURIComponent(c.id))}/rename"><input type="text" name="name" value="${esc(c.name)}" maxlength="64" required aria-label="Passkey name"><button class="btn" type="submit">Rename</button></form>
<form class="inline" method="post" action="/account/passkeys/${esc(encodeURIComponent(c.id))}/delete"><label class="check"><input type="checkbox" name="confirm" value="1" required> I understand</label><button class="btn btn-danger" type="submit">Delete</button></form>
</td>
</tr>`).join("\n");
  const flash = FLASH[q.get("ok") ?? ""];
  return noStore(html(
    layout(
      "Your passkeys",
      `<h1>Your passkeys</h1>
${flash ? `<p class="notice" role="status">${flash}</p>` : ""}
<div class="table-wrap"><table>
<thead><tr><th>Name</th><th>Added</th><th>Last used</th><th>Actions</th></tr></thead>
<tbody>
${rows}
</tbody>
</table></div>
<section class="card add">
<h2>Add a passkey</h2>
${q.get("new") === "1" ? '<p class="notice">Add a passkey now so you can sign in next time.</p>' : ""}
<div class="alert" role="alert" hidden></div>
<div class="row"><input type="text" id="passkey-name" maxlength="64" placeholder="Name (optional)" aria-label="Name for the new passkey"><button class="btn btn-primary" id="add-passkey" type="button" data-return="/account?ok=added">Add a passkey</button></div>
</section>
<script src="/webauthn.umd.js" defer></script>
<script src="/passkey.js" defer></script>`,
      s.user,
      "account",
    ),
  ));
}

function nameFrom(form: URLSearchParams): string | null {
  const n = (form.get("name") ?? "").trim();
  return n.length >= 1 && n.length <= 64 ? n : null;
}

async function manage(req: Request, env: Env, m: Match, action: "rename" | "delete"): Promise<Response> {
  if (!sameOrigin(req, env)) return errorPage("Forbidden", 403);
  const s = await getSession(env, req);
  if (!s) return redirect("/signin?return=" + encodeURIComponent("/account"));
  let form: URLSearchParams;
  try {
    form = await readForm(req);
  } catch (e) {
    if (e instanceof Response) return e;
    throw e;
  }
  let id: string;
  try {
    id = decodeURIComponent(m[1]);
  } catch {
    return errorPage("Passkey not found", 404);
  }
  const exists = () => env.DB.prepare("SELECT 1 FROM credentials WHERE id = ?1 AND user_id = ?2").bind(id, s.user.id).first();
  if (action === "rename") {
    const name = nameFrom(form);
    if (!name) return errorPage("The name must be 1 to 64 characters.", 400);
    const r = await env.DB.prepare("UPDATE credentials SET name = ?1 WHERE id = ?2 AND user_id = ?3").bind(name, id, s.user.id).run();
    if (r.meta.changes !== 1) return errorPage("Passkey not found", 404);
    return redirect("/account?ok=renamed", 303);
  }
  if (form.get("confirm") !== "1") return errorPage("Please confirm the deletion.", 400);
  // One statement, so two parallel deletes cannot both remove a user's last two passkeys.
  const r = await env.DB.prepare(
    "DELETE FROM credentials WHERE id = ?1 AND user_id = ?2 AND (SELECT COUNT(*) FROM credentials WHERE user_id = ?2) > 1",
  ).bind(id, s.user.id).run();
  if (r.meta.changes === 1) {
    // A stolen session must not survive the user removing the passkey it may have added.
    await env.DB.prepare("DELETE FROM sessions WHERE user_id = ?1 AND id_hash != ?2").bind(s.user.id, s.id_hash).run();
    return redirect("/account?ok=deleted", 303);
  }
  return await exists() ? errorPage("You cannot delete your last passkey", 400) : errorPage("Passkey not found", 404);
}

async function signout(req: Request, env: Env): Promise<Response> {
  if (!sameOrigin(req, env)) return errorPage("Forbidden", 403);
  const res = redirect("/signin", 303);
  res.headers.set("set-cookie", await destroySession(env, req));
  return res;
}

export const pageRoutes: [string, RegExp, (req: Request, env: Env, ctx: Ctx, m: Match) => Response | Promise<Response>][] = [
  ["GET", /^\/$/, () => redirect("/account")],
  ["GET", /^\/signin$/, (req, env) => signin(req, env)],
  ["GET", /^\/account$/, (req, env) => account(req, env)],
  ["POST", /^\/account\/passkeys\/([^/]+)\/rename$/, (req, env, _c, m) => manage(req, env, m, "rename")],
  ["POST", /^\/account\/passkeys\/([^/]+)\/delete$/, (req, env, _c, m) => manage(req, env, m, "delete")],
  ["POST", /^\/signout$/, (req, env) => signout(req, env)],
];
