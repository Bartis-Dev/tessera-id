import type { Env } from "./env";
import { destroySession, getSession, sameOrigin, type User } from "./session";
import { esc, html, noStore, readForm, redirect } from "./util";

type Ctx = ExecutionContext;
type Match = RegExpMatchArray;

// Only local absolute paths: no scheme, no protocol-relative "//", no backslash, no control chars.
export function safeReturn(raw: string | null): string {
  if (raw && raw.startsWith("/") && !raw.startsWith("//") && !/[\\\u0000-\u001f\u007f]/.test(raw)) return raw;
  return "/account";
}

export function layout(title: string, body: string, user?: User): string {
  const bar = user
    ? `<header class="bar"><a class="brand" href="/account">Tessera</a><nav class="bar-nav">${
        user.is_admin ? '<a href="/admin">Admin</a>' : ""
      }<span class="muted">${esc(user.first_name)}</span><form method="post" action="/signout"><button class="btn btn-quiet" type="submit">Sign out</button></form></nav></header>`
    : "";
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)}</title>
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/app.css">
</head>
<body>
${bar}
<main class="${user ? "page" : "center"}">
${body}
</main>
</body>
</html>`;
}

export function errorPage(message: string, status: number): Response {
  return noStore(html(layout("Error", `<section class="card"><h1>Something went wrong</h1><p class="alert-text">${esc(message)}</p><p><a href="/account">Back to your account</a></p></section>`), status));
}

const FLASH: Record<string, string> = { renamed: "Passkey renamed.", deleted: "Passkey deleted.", added: "Passkey added." };

export const fmt = (t: number | null) => (t === null ? "Never" : new Date(t * 1000).toISOString().slice(0, 16).replace("T", " ") + " UTC");

function signin(req: Request): Response {
  const ret = safeReturn(new URL(req.url).searchParams.get("return"));
  return noStore(html(
    layout(
      "Sign in",
      `<section class="card">
<h1>Sign in</h1>
<p class="muted">Use your passkey to continue.</p>
<div class="alert" role="alert" hidden></div>
<button class="btn btn-primary btn-block" id="signin" type="button" data-return="${esc(ret)}">Sign in with passkey</button>
</section>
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
<td>${esc(c.name)}</td>
<td>${fmt(c.created_at)}</td>
<td>${fmt(c.last_used_at)}</td>
<td class="actions">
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
  ["GET", /^\/signin$/, (req) => signin(req)],
  ["GET", /^\/account$/, (req, env) => account(req, env)],
  ["POST", /^\/account\/passkeys\/([^/]+)\/rename$/, (req, env, _c, m) => manage(req, env, m, "rename")],
  ["POST", /^\/account\/passkeys\/([^/]+)\/delete$/, (req, env, _c, m) => manage(req, env, m, "delete")],
  ["POST", /^\/signout$/, (req, env) => signout(req, env)],
];
