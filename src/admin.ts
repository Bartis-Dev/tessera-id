import type { Env } from "./env";
import { clientDeleteStatements, disabledCleanup, EMAIL, keepLastAdmin, LAST_ADMIN, USERNAME } from "./api";
import { createLoginLink } from "./links";
import { errorPage, fmt, layout } from "./pages";
import { requireAdmin, sameOrigin, type User } from "./session";
import { esc, html, newId, noStore, now, randomToken, readForm, redirect, sha256 } from "./util";

type C = { req: Request; env: Env; admin: User; form: URLSearchParams; q: URLSearchParams; m: string[] };
type Handler = (c: C) => Response | Promise<Response>;
type Route = [string, RegExp, (req: Request, env: Env, ctx: ExecutionContext, m: RegExpMatchArray) => Promise<Response>];

export const GROUP = /^[a-z0-9][a-z0-9_-]{0,62}$/;
const TTLS: [number, string][] = [[3600, "1 hour"], [86400, "24 hours"], [604800, "7 days"]];
const OK: Record<string, string> = {
  created: "Created.", saved: "Saved.", deleted: "Deleted.", enabled: "User enabled.", disabled: "User disabled and signed out everywhere.",
  members: "Membership updated.", renamed: "Renamed.", revoked: "API key revoked.", linksrevoked: "Sign-in links revoked.",
};
const SELF = "You cannot do this to your own account.";
const LAST_ADMIN_MSG = `You ${LAST_ADMIN}.`;

const dec = (s: string) => {
  try {
    return decodeURIComponent(s);
  } catch {
    return "";
  }
};
const enc = encodeURIComponent;
const bad = (msg: string, status = 400) => errorPage(msg, status);
const page = (c: C, title: string, body: string, status = 200) => noStore(html(layout(title, nav(c.req) + body, c.admin, "admin"), status));
const done = (to: string, ok: string) => redirect(`${to}${to.includes("?") ? "&" : "?"}ok=${ok}`, 303);
const flash = (c: C) => (OK[c.q.get("ok") ?? ""] ? `<p class="notice" role="status">${OK[c.q.get("ok")!]}</p>` : "");

function nav(req: Request): string {
  const p = new URL(req.url).pathname;
  const link = (href: string, label: string) =>
    `<a href="${href}"${(href === "/admin" ? p === href : p.startsWith(href)) ? ' aria-current="page"' : ""}>${label}</a>`;
  return `<nav class="subnav" aria-label="Admin">${link("/admin", "Overview")}${link("/admin/users", "Users")}${link("/admin/groups", "Groups")}${link("/admin/clients", "Clients")}${link("/admin/api-keys", "API keys")}</nav>`;
}

// The secret is rendered on the POST response only; it is never stored in clear or shown again.
const secretPage = (c: C, title: string, label: string, value: string, back: string) =>
  page(c, title, `<section class="card"><h1>${esc(title)}</h1>
<p class="notice" role="status">Copy this now. It is shown only once and cannot be recovered.</p>
<label class="field">${esc(label)}<input class="secret" type="text" readonly value="${esc(value)}"></label>
<p class="muted">Select the field and copy it (Ctrl+C or Cmd+C).</p>
<p><a href="${back}">Back</a></p></section>`);

const checks = (name: string, rows: { id: string; label: string; on: boolean }[]) =>
  `<div class="checks">${rows.map((r) => `<label class="check"><input type="checkbox" name="${name}" value="${esc(r.id)}"${r.on ? " checked" : ""}> ${esc(r.label)}</label>`).join("")}</div>`;
const confirmBox = `<label class="check"><input type="checkbox" name="confirm" value="1" required> I understand</label>`;
const btn = (label: string, cls = "") => `<button class="btn ${cls}" type="submit">${label}</button>`;
const field = (label: string, input: string) => `<label class="field">${label}${input}</label>`;
const text = (name: string, v = "", extra = "") => `<input type="text" name="${name}" value="${esc(v)}" ${extra}>`;

function wrap(method: string, re: RegExp, h: Handler): Route {
  return [method, re, async (req, env, _ctx, m) => {
    if (method === "POST" && !sameOrigin(req, env)) return bad("Forbidden", 403);
    const admin = await requireAdmin(env, req);
    if (admin instanceof Response) return noStore(admin);
    let form = new URLSearchParams();
    if (method === "POST") {
      try {
        form = await readForm(req);
      } catch (e) {
        if (e instanceof Response) return noStore(e);
        throw e;
      }
    }
    return noStore(await h({ req, env, admin, form, q: new URL(req.url).searchParams, m: m.slice(1).map(dec) }));
  }];
}

type Fields = { email: string | null; first: string; last: string; display: string };
function userFields(f: URLSearchParams): Fields | string {
  const g = (k: string) => (f.get(k) ?? "").trim();
  const email = g("email"), first = g("first_name"), last = g("last_name"), display = g("display_name");
  if (first.length > 100 || last.length > 100 || display.length > 100) return "Names can have at most 100 characters.";
  if (email && (email.length > 254 || !EMAIL.test(email))) return "Invalid email address.";
  return { email: email || null, first, last, display };
}

// Returns the cleaned list, or an error message.
export function validateUris(list: string[], min = 1): string[] | string {
  const uris = [...new Set(list.map((s) => s.trim()).filter(Boolean))];
  if (uris.length < min) return "Add at least one redirect URI.";
  if (uris.length > 10) return "At most 10 redirect URIs are allowed.";
  for (const u of uris) {
    let url: URL;
    try {
      url = new URL(u);
    } catch {
      return `Invalid redirect URI: ${u}`;
    }
    const local = url.protocol === "http:" && (url.hostname === "localhost" || url.hostname === "127.0.0.1");
    if (u.includes("#") || url.username || url.password || (url.protocol !== "https:" && !local)) {
      return `Redirect URI must be https, or http on localhost or 127.0.0.1, without fragment or credentials: ${u}`;
    }
  }
  return uris;
}

const splitLines = (raw: string) => raw.split(/\r?\n/);
export const parseRedirectUris = (raw: string): string[] | string => validateUris(splitLines(raw));

const count = async (env: Env, table: string) => (await env.DB.prepare(`SELECT COUNT(*) AS n FROM ${table}`).first<{ n: number }>())!.n;

async function overview(c: C) {
  const cards = await Promise.all(
    [["Users", "users", "/admin/users"], ["Groups", "groups", "/admin/groups"], ["Clients", "clients", "/admin/clients"], ["API keys", "api_keys", "/admin/api-keys"]]
      .map(async ([label, table, href]) => `<a class="card" href="${href}"><p class="stat">${await count(c.env, table)}</p><span class="muted">${label}</span></a>`),
  );
  return page(c, "Admin", `<h1>Admin</h1><div class="stats">${cards.join("")}</div>`);
}

// ---- users ----

const userForm = (u?: User) => `${field("Username", text("username", u?.username ?? "", `required maxlength="64" ${u ? "readonly" : ""}`))}
${field("Email", text("email", u?.email ?? "", 'maxlength="254" autocomplete="off"'))}
${field("First name", text("first_name", u?.first_name ?? "", 'maxlength="100"'))}
${field("Last name", text("last_name", u?.last_name ?? "", 'maxlength="100"'))}
${field("Display name (optional, replaces first and last name in apps)", text("display_name", u?.display_name ?? "", 'maxlength="100"'))}
<label class="check"><input type="checkbox" name="is_admin" value="1"${u?.is_admin ? " checked" : ""}> Administrator</label>`;

async function usersList(c: C) {
  const { results } = await c.env.DB.prepare("SELECT id, username, email, first_name, last_name, is_admin, disabled_at FROM users ORDER BY username, id").all<User>();
  const rows = results.map((u) => `<tr><td data-label="Username"><a href="/admin/users/${enc(u.id)}">${esc(u.username)}</a></td><td data-label="Name">${esc(`${u.first_name} ${u.last_name ?? ""}`.trim())}</td><td data-label="Email">${esc(u.email ?? "")}</td><td data-label="Role">${u.is_admin ? "Admin" : "User"}</td><td data-label="Status">${u.disabled_at === null ? "Active" : "Disabled"}</td></tr>`).join("");
  return page(c, "Users", `<h1>Users</h1>${flash(c)}
<div class="table-wrap"><table><thead><tr><th>Username</th><th>Name</th><th>Email</th><th>Role</th><th>Status</th></tr></thead><tbody>${rows}</tbody></table></div>
<section class="card"><h2>Create user</h2><form class="stack" method="post" action="/admin/users">${userForm()}${btn("Create user", "btn-primary")}</form></section>`);
}

async function userCreate(c: C) {
  const username = (c.form.get("username") ?? "").trim();
  if (!USERNAME.test(username)) return bad("Invalid username. Use 1 to 64 letters, digits or _ . @ -");
  const f = userFields(c.form);
  if (typeof f === "string") return bad(f);
  const id = newId();
  const t = now();
  // One statement so the case-insensitive uniqueness check cannot race another insert.
  const r = await c.env.DB.prepare(
    `INSERT INTO users (id, username, email, first_name, last_name, display_name, is_admin, created_at, updated_at)
     SELECT ?1, ?2, ?3, ?4, ?5, ?8, ?6, ?7, ?7 WHERE NOT EXISTS (SELECT 1 FROM users WHERE lower(username) = lower(?2))`,
  ).bind(id, username, f.email, f.first, f.last, c.form.get("is_admin") ? 1 : 0, t, f.display).run();
  if (r.meta.changes !== 1) return bad("Username already exists.", 409);
  return done(`/admin/users/${enc(id)}`, "created");
}

async function userPage(c: C) {
  const [id] = c.m;
  const u = await c.env.DB.prepare("SELECT id, username, email, first_name, last_name, display_name, is_admin, disabled_at FROM users WHERE id = ?1").bind(id).first<User>();
  if (!u) return bad("User not found", 404);
  const groups = (await c.env.DB.prepare("SELECT g.id, g.name AS label, gm.user_id IS NOT NULL AS on_ FROM groups g LEFT JOIN group_members gm ON gm.group_id = g.id AND gm.user_id = ?1 ORDER BY g.name").bind(id)
    .all<{ id: string; label: string; on_: number }>()).results.map((g) => ({ ...g, on: !!g.on_ }));
  const creds = (await c.env.DB.prepare("SELECT id, name, created_at, last_used_at FROM credentials WHERE user_id = ?1 ORDER BY created_at, id").bind(id)
    .all<{ id: string; name: string; created_at: number; last_used_at: number | null }>()).results;
  const base = `/admin/users/${enc(id)}`;
  const credRows = creds.map((k) => `<tr><td data-label="Name">${esc(k.name)}</td><td data-label="Added" class="mono">${fmt(k.created_at)}</td><td data-label="Last used" class="mono">${fmt(k.last_used_at)}</td><td data-label="Actions"><form class="inline" method="post" action="${base}/passkeys/${enc(k.id)}/delete">${confirmBox}${btn("Delete", "btn-danger")}</form></td></tr>`).join("");
  const ttl = TTLS.map(([s, l]) => `<option value="${s}">${l}</option>`).join("");
  const disabled = u.disabled_at !== null;
  const nLinks = (await c.env.DB.prepare("SELECT COUNT(*) AS n FROM login_links WHERE user_id = ?1 AND expires_at > ?2").bind(id, now()).first<{ n: number }>())!.n;
  return page(c, u.username, `<h1>${esc(u.username)}${disabled ? ' <span class="muted">(disabled)</span>' : ""}</h1>${flash(c)}
<section class="card"><h2>Details</h2><form class="stack" method="post" action="${base}/edit">${userForm(u)}${btn("Save", "btn-primary")}</form></section>
<section class="card"><h2>Groups</h2><form class="stack" method="post" action="${base}/groups">${groups.length ? checks("g", groups) : '<p class="muted">No groups yet.</p>'}${btn("Save groups")}</form></section>
<section class="card"><h2>Login link</h2><p class="muted">One-time link that signs the user in so they can add a passkey.</p>
${disabled ? '<p class="muted">Enable the user first.</p>' : `<form class="stack" method="post" action="${base}/link">${field("Valid for", `<select name="ttl">${ttl}</select>`)}${btn("Create login link")}</form>`}
<p class="muted">${nLinks} unexpired sign-in link${nLinks === 1 ? "" : "s"}.</p>
${nLinks ? `<form class="inline" method="post" action="${base}/revoke-links">${confirmBox}${btn("Revoke sign-in links", "btn-danger")}</form>` : ""}</section>
<section class="card"><h2>Passkeys</h2><div class="table-wrap"><table><thead><tr><th>Name</th><th>Added</th><th>Last used</th><th>Actions</th></tr></thead><tbody>${credRows || '<tr><td colspan="4" class="muted">No passkeys.</td></tr>'}</tbody></table></div></section>
<section class="card danger-zone"><h2>Danger zone</h2>
<form class="inline" method="post" action="${base}/${disabled ? "enable" : "disable"}">${btn(disabled ? "Enable user" : "Disable user", disabled ? "" : "btn-danger")}</form>
<form class="inline" method="post" action="${base}/delete">${confirmBox}${btn("Delete user", "btn-danger")}</form></section>`);
}

async function userExists(c: C) {
  return c.env.DB.prepare("SELECT 1 FROM users WHERE id = ?1").bind(c.m[0]).first();
}

export async function userEdit(c: C) {
  const [id] = c.m;
  const f = userFields(c.form);
  if (typeof f === "string") return bad(f);
  const admin = c.form.get("is_admin") ? 1 : 0;
  if (id === c.admin.id && !admin) return bad(SELF);
  const r = await c.env.DB.prepare(`UPDATE users SET email = ?2, first_name = ?3, last_name = ?4, display_name = ?7, is_admin = ?5, updated_at = ?6 WHERE id = ?1 AND ${keepLastAdmin("?5 = 0")}`)
    .bind(id, f.email, f.first, f.last, admin, now(), f.display).run();
  if (r.meta.changes) return done(`/admin/users/${enc(id)}`, "saved");
  return (await userExists(c)) ? bad(LAST_ADMIN_MSG, 409) : bad("User not found", 404);
}

export async function userDisable(c: C) {
  const [id] = c.m;
  if (id === c.admin.id) return bad(SELF);
  if (!(await userExists(c))) return bad("User not found", 404);
  const [r] = await c.env.DB.batch([
    c.env.DB.prepare(`UPDATE users SET disabled_at = ?2, updated_at = ?2 WHERE id = ?1 AND ${keepLastAdmin("1 = 1")}`).bind(id, now()),
    ...disabledCleanup(c.env, id),
  ]);
  if (r.meta.changes !== 1) return bad(LAST_ADMIN_MSG, 409);
  return done(`/admin/users/${enc(id)}`, "disabled");
}

async function userEnable(c: C) {
  const r = await c.env.DB.prepare("UPDATE users SET disabled_at = NULL, updated_at = ?2 WHERE id = ?1").bind(c.m[0], now()).run();
  return r.meta.changes ? done(`/admin/users/${enc(c.m[0])}`, "enabled") : bad("User not found", 404);
}

export async function userDelete(c: C) {
  if (c.m[0] === c.admin.id) return bad(SELF);
  if (c.form.get("confirm") !== "1") return bad("Please confirm the deletion.");
  const r = await c.env.DB.prepare(`DELETE FROM users WHERE id = ?1 AND ${keepLastAdmin("1 = 1")}`).bind(c.m[0]).run();
  if (r.meta.changes) return done("/admin/users", "deleted");
  return (await userExists(c)) ? bad(LAST_ADMIN_MSG, 409) : bad("User not found", 404);
}

async function userGroups(c: C) {
  const [id] = c.m;
  if (!(await userExists(c))) return bad("User not found", 404);
  // INSERT ... SELECT silently skips ids that are not real groups.
  await c.env.DB.batch([
    c.env.DB.prepare("DELETE FROM group_members WHERE user_id = ?1").bind(id),
    ...[...new Set(c.form.getAll("g"))].map((g) => c.env.DB.prepare("INSERT INTO group_members (group_id, user_id) SELECT id, ?2 FROM groups WHERE id = ?1").bind(g, id)),
  ]);
  return done(`/admin/users/${enc(id)}`, "members");
}

async function userLink(c: C) {
  const [id] = c.m;
  const ttl = Number(c.form.get("ttl"));
  if (!TTLS.some(([s]) => s === ttl)) return bad("Invalid link lifetime.");
  const u = await c.env.DB.prepare("SELECT disabled_at FROM users WHERE id = ?1").bind(id).first<{ disabled_at: number | null }>();
  if (!u) return bad("User not found", 404);
  if (u.disabled_at !== null) return bad("The user is disabled.");
  const token = await createLoginLink(c.env, id, ttl);
  return secretPage(c, "Login link", "Link", `${c.env.ISSUER}/lc/${token}`, `/admin/users/${enc(id)}`);
}

async function userRevokeLinks(c: C) {
  const [id] = c.m;
  if (c.form.get("confirm") !== "1") return bad("Please confirm the revocation.");
  await c.env.DB.prepare("DELETE FROM login_links WHERE user_id = ?1").bind(id).run();
  return done(`/admin/users/${enc(id)}`, "linksrevoked");
}

async function passkeyDelete(c: C) {
  const [id, cid] = c.m;
  if (c.form.get("confirm") !== "1") return bad("Please confirm the deletion.");
  const r = await c.env.DB.prepare("DELETE FROM credentials WHERE id = ?1 AND user_id = ?2").bind(cid, id).run();
  if (!r.meta.changes) return bad("Passkey not found", 404);
  await c.env.DB.prepare("DELETE FROM sessions WHERE user_id = ?1").bind(id).run();
  return done(`/admin/users/${enc(id)}`, "deleted");
}

// ---- groups ----

const conflict = (e: unknown, msg: string) => {
  if (String(e).includes("UNIQUE")) return bad(msg, 409);
  throw e;
};
const GROUP_HINT = "Group names use lowercase letters, digits, _ and -, start with a letter or digit, and have at most 63 characters.";

async function groupsList(c: C) {
  const { results } = await c.env.DB.prepare("SELECT g.id, g.name, (SELECT COUNT(*) FROM group_members WHERE group_id = g.id) AS n FROM groups g ORDER BY g.name")
    .all<{ id: string; name: string; n: number }>();
  const rows = results.map((g) => `<tr><td data-label="Name"><a href="/admin/groups/${enc(g.id)}">${esc(g.name)}</a></td><td data-label="Members">${g.n}</td></tr>`).join("");
  return page(c, "Groups", `<h1>Groups</h1>${flash(c)}
<div class="table-wrap"><table><thead><tr><th>Name</th><th>Members</th></tr></thead><tbody>${rows || '<tr><td colspan="2" class="muted">No groups yet.</td></tr>'}</tbody></table></div>
<section class="card"><h2>Create group</h2><form class="stack" method="post" action="/admin/groups">${field("Name", text("name", "", 'required maxlength="63"'))}${btn("Create group", "btn-primary")}</form></section>`);
}

async function groupCreate(c: C) {
  const name = (c.form.get("name") ?? "").trim();
  if (!GROUP.test(name)) return bad(GROUP_HINT);
  try {
    await c.env.DB.prepare("INSERT INTO groups (id, name, friendly_name, created_at) VALUES (?1, ?2, ?2, ?3)").bind(newId(), name, now()).run();
  } catch (e) {
    return conflict(e, "A group with this name already exists.");
  }
  return done("/admin/groups", "created");
}

async function groupPage(c: C) {
  const [id] = c.m;
  const g = await c.env.DB.prepare("SELECT id, name FROM groups WHERE id = ?1").bind(id).first<{ id: string; name: string }>();
  if (!g) return bad("Group not found", 404);
  const users = (await c.env.DB.prepare("SELECT u.id, u.username AS label, gm.group_id IS NOT NULL AS on_ FROM users u LEFT JOIN group_members gm ON gm.user_id = u.id AND gm.group_id = ?1 ORDER BY u.username")
    .bind(id).all<{ id: string; label: string; on_: number }>()).results.map((u) => ({ ...u, on: !!u.on_ }));
  const base = `/admin/groups/${enc(id)}`;
  return page(c, g.name, `<h1>${esc(g.name)}</h1>${flash(c)}
<section class="card"><h2>Rename</h2><form class="stack" method="post" action="${base}/rename">${field("Name", text("name", g.name, 'required maxlength="63"'))}${btn("Rename", "btn-primary")}</form></section>
<section class="card"><h2>Members</h2><form class="stack" method="post" action="${base}/members">${users.length ? checks("u", users) : '<p class="muted">No users yet.</p>'}${btn("Save members")}</form></section>
<section class="card danger-zone"><h2>Danger zone</h2><p class="muted">Removes the group from all users. Applications restricted to this group stay restricted and admit only members of their remaining groups.</p><form class="inline" method="post" action="${base}/delete">${confirmBox}${btn("Delete group", "btn-danger")}</form></section>`);
}

async function groupRename(c: C) {
  const name = (c.form.get("name") ?? "").trim();
  if (!GROUP.test(name)) return bad(GROUP_HINT);
  try {
    const r = await c.env.DB.prepare("UPDATE groups SET name = ?2, friendly_name = CASE WHEN friendly_name = name THEN ?2 ELSE friendly_name END WHERE id = ?1").bind(c.m[0], name).run();
    return r.meta.changes ? done(`/admin/groups/${enc(c.m[0])}`, "renamed") : bad("Group not found", 404);
  } catch (e) {
    return conflict(e, "A group with this name already exists.");
  }
}

async function groupMembers(c: C) {
  const [id] = c.m;
  if (!(await c.env.DB.prepare("SELECT 1 FROM groups WHERE id = ?1").bind(id).first())) return bad("Group not found", 404);
  await c.env.DB.batch([
    c.env.DB.prepare("DELETE FROM group_members WHERE group_id = ?1").bind(id),
    ...[...new Set(c.form.getAll("u"))].map((u) => c.env.DB.prepare("INSERT INTO group_members (group_id, user_id) SELECT ?2, id FROM users WHERE id = ?1").bind(u, id)),
  ]);
  return done(`/admin/groups/${enc(id)}`, "members");
}

async function groupDelete(c: C) {
  if (c.form.get("confirm") !== "1") return bad("Please confirm the deletion.");
  const r = await c.env.DB.prepare("DELETE FROM groups WHERE id = ?1").bind(c.m[0]).run();
  return r.meta.changes ? done("/admin/groups", "deleted") : bad("Group not found", 404);
}

// ---- clients ----

type ClientOpts = { logout: string; pkce: boolean; isPublic: boolean; restricted: boolean };
const clientForm = (name: string, uris: string, gs: { id: string; label: string; on: boolean }[], create = false, o: ClientOpts = { logout: "", pkce: true, isPublic: false, restricted: false }) =>
  `${field("Name", text("name", name, 'required maxlength="64"'))}
${field("Redirect URIs (one per line, https or http://localhost)", `<textarea name="redirect_uris" rows="4" required>${esc(uris)}</textarea>`)}
${field("Logout redirect URIs (optional)", `<textarea name="logout_redirect_uris" rows="3">${esc(o.logout)}</textarea>`)}
<label class="check"><input type="checkbox" name="pkce_required" value="1"${o.pkce ? " checked" : ""}> Require PKCE</label>
<label class="check"><input type="checkbox" name="is_public" value="1"${o.isPublic ? " checked" : ""}> Public client (no secret)</label>
<div class="field">Allowed groups${gs.length ? checks("g", gs) : '<span class="muted">No groups yet.</span>'}
<label class="check"><input type="checkbox" name="is_group_restricted" value="1"${o.restricted ? " checked" : ""}> Only members of the selected groups can sign in</label>
<span>Unchecked: every user can sign in. Checked with no group selected: nobody can sign in.</span>${!create && !o.restricted && gs.some((g) => g.on) ? "<span>Selected groups have no effect while this is unticked.</span>" : ""}</div>`;

const clientGroupRows = async (env: Env, clientId: string) =>
  (await env.DB.prepare("SELECT g.id, g.name AS label, cg.client_id IS NOT NULL AS on_ FROM groups g LEFT JOIN client_groups cg ON cg.group_id = g.id AND cg.client_id = ?1 ORDER BY g.name")
    .bind(clientId).all<{ id: string; label: string; on_: number }>()).results.map((g) => ({ ...g, on: !!g.on_ }));

async function clientsList(c: C) {
  const { results } = await c.env.DB.prepare(
    `SELECT c.id, c.name, c.redirect_uris, c.is_group_restricted AS restricted, c.is_public AS is_public, (SELECT group_concat(g.name, ', ') FROM client_groups cg JOIN groups g ON g.id = cg.group_id WHERE cg.client_id = c.id) AS groups
     FROM clients c ORDER BY c.name, c.id`,
  ).all<{ id: string; name: string; redirect_uris: string; restricted: number; is_public: number; groups: string | null }>();
  const gs = (await c.env.DB.prepare("SELECT id, name AS label FROM groups ORDER BY name").all<{ id: string; label: string }>()).results.map((g) => ({ ...g, on: false }));
  const rows = results.map((k) => {
    let uris: string[] = [];
    try {
      uris = JSON.parse(k.redirect_uris);
    } catch {}
    const base = `/admin/clients/${enc(k.id)}`;
    return `<tr><td data-label="Client">${esc(k.name)}<br><span class="muted mono">${esc(k.id)}</span></td><td data-label="Redirect URIs" class="mono">${uris.map(esc).join("<br>")}</td><td data-label="Allowed groups">${esc(k.restricted ? (k.groups ?? "Nobody") : "All users")}</td>
<td data-label="Actions" class="actions"><a class="btn" href="${base}/edit">Edit</a>${k.is_public ? "" : `<form class="inline" method="post" action="${base}/rotate">${confirmBox}${btn("Rotate secret")}</form>`}<form class="inline" method="post" action="${base}/delete">${confirmBox}${btn("Delete", "btn-danger")}</form></td></tr>`;
  }).join("");
  return page(c, "Clients", `<h1>Clients</h1>${flash(c)}
<div class="table-wrap"><table><thead><tr><th>Client</th><th>Redirect URIs</th><th>Allowed groups</th><th>Actions</th></tr></thead><tbody>${rows || '<tr><td colspan="4" class="muted">No clients yet.</td></tr>'}</tbody></table></div>
<section class="card"><h2>Create client</h2><form class="stack" method="post" action="/admin/clients">${clientForm("", "", gs, true)}${btn("Create client", "btn-primary")}</form></section>`);
}

async function clientEditPage(c: C) {
  const k = await c.env.DB.prepare("SELECT name, redirect_uris, logout_redirect_uris, pkce_required, is_public, is_group_restricted FROM clients WHERE id = ?1").bind(c.m[0])
    .first<{ name: string; redirect_uris: string; logout_redirect_uris: string; pkce_required: number; is_public: number; is_group_restricted: number }>();
  if (!k) return bad("Client not found", 404);
  let uris: string[] = [];
  let logout: string[] = [];
  try {
    uris = JSON.parse(k.redirect_uris);
    logout = JSON.parse(k.logout_redirect_uris);
  } catch {}
  return page(c, "Edit client", `<h1>Edit ${esc(k.name)}</h1><p class="muted">Client id: <span class="mono">${esc(c.m[0])}</span></p>
<section class="card"><form class="stack" method="post" action="/admin/clients/${enc(c.m[0])}/edit">${clientForm(k.name, uris.join("\n"), await clientGroupRows(c.env, c.m[0]), false, { logout: logout.join("\n"), pkce: k.pkce_required === 1, isPublic: k.is_public === 1, restricted: k.is_group_restricted === 1 })}${btn("Save", "btn-primary")}</form></section>`);
}

// Shared by create and edit: name, redirect URIs, logout URIs and flags.
function clientFields(c: C, create = false) {
  const name = (c.form.get("name") ?? "").trim();
  if (name.length < 1 || name.length > 64) return "The name must be 1 to 64 characters.";
  const uris = parseRedirectUris(c.form.get("redirect_uris") ?? "");
  if (typeof uris === "string") return uris;
  const logout = validateUris(splitLines(c.form.get("logout_redirect_uris") ?? ""), 0);
  if (typeof logout === "string") return logout;
  const isPublic = c.form.get("is_public") ? 1 : 0;
  const restricted = c.form.get("is_group_restricted") ? 1 : 0;
  // Create fails closed; edit stays permissive because Terraform-managed clients may legitimately have this combination.
  if (create && !restricted && c.form.getAll("g").length) return "Tick 'Only members of the selected groups can sign in' or select no groups.";
  return { name, uris, logout, isPublic, pkce: c.form.get("pkce_required") ? 1 : 0, restricted };
}

// The restriction flag is saved as ticked; it is never derived from the group list (restricted without groups admits nobody).
const clientGroupStatements = (env: Env, id: string, groups: string[]) => [
  env.DB.prepare("DELETE FROM client_groups WHERE client_id = ?1").bind(id),
  ...[...new Set(groups)].map((g) => env.DB.prepare("INSERT INTO client_groups (client_id, group_id) SELECT ?1, id FROM groups WHERE id = ?2").bind(id, g)),
];

async function clientEdit(c: C) {
  const [id] = c.m;
  const f = clientFields(c);
  if (typeof f === "string") return bad(f);
  if (!(await c.env.DB.prepare("SELECT 1 FROM clients WHERE id = ?1").bind(id).first())) return bad("Client not found", 404);
  await c.env.DB.batch([
    // A client switched to public must not keep a secret.
    c.env.DB.prepare("UPDATE clients SET name = ?2, redirect_uris = ?3, logout_redirect_uris = ?4, is_public = ?5, pkce_required = ?6, is_group_restricted = ?7, secret_hash = CASE WHEN ?5 = 1 THEN '' ELSE secret_hash END WHERE id = ?1")
      .bind(id, f.name, JSON.stringify(f.uris), JSON.stringify(f.logout), f.isPublic, f.pkce, f.restricted),
    ...clientGroupStatements(c.env, id, c.form.getAll("g")),
  ]);
  return done("/admin/clients", "saved");
}

async function clientCreate(c: C) {
  const f = clientFields(c, true);
  if (typeof f === "string") return bad(f);
  const id = newId();
  const secret = f.isPublic ? "" : randomToken();
  await c.env.DB.batch([
    c.env.DB.prepare("INSERT INTO clients (id, name, secret_hash, redirect_uris, logout_redirect_uris, is_public, pkce_required, is_group_restricted, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?9, ?8)")
      .bind(id, f.name, secret ? await sha256(secret) : "", JSON.stringify(f.uris), JSON.stringify(f.logout), f.isPublic, f.pkce, now(), f.restricted),
    ...clientGroupStatements(c.env, id, c.form.getAll("g")).slice(1),
  ]);
  if (f.isPublic) {
    return page(c, "Client created", `<section class="card"><h1>Client created</h1><p>Public client, no secret. Client id: <span class="mono">${esc(id)}</span></p><p><a href="/admin/clients">Back</a></p></section>`);
  }
  return secretPage(c, "Client created", `Client secret (client id: ${id})`, secret, "/admin/clients");
}

async function clientRotate(c: C) {
  if (c.form.get("confirm") !== "1") return bad("Please confirm the rotation.");
  const k = await c.env.DB.prepare("SELECT is_public FROM clients WHERE id = ?1").bind(c.m[0]).first<{ is_public: number }>();
  if (k?.is_public) return bad("This is a public client and has no secret. Untick \"Public client\" in the edit form first.");
  const secret = randomToken();
  const r = await c.env.DB.prepare("UPDATE clients SET secret_hash = ?2 WHERE id = ?1").bind(c.m[0], await sha256(secret)).run();
  return r.meta.changes ? secretPage(c, "Secret rotated", "New client secret", secret, "/admin/clients") : bad("Client not found", 404);
}

async function clientDelete(c: C) {
  if (c.form.get("confirm") !== "1") return bad("Please confirm the deletion.");
  const r = (await c.env.DB.batch(clientDeleteStatements(c.env, c.m[0])))[2];
  return r.meta.changes ? done("/admin/clients", "deleted") : bad("Client not found", 404);
}

// ---- API keys ----

async function keysList(c: C) {
  const { results } = await c.env.DB.prepare("SELECT key_hash, name, role, created_at FROM api_keys ORDER BY created_at, key_hash").all<{ key_hash: string; name: string; role: string; created_at: number }>();
  const rows = results.map((k) => `<tr><td data-label="Name">${esc(k.name)}</td><td data-label="Role">${k.role === "admin" ? "Admin" : "Scoped"}</td><td data-label="Created" class="mono">${fmt(k.created_at)}</td><td data-label="Actions"><form class="inline" method="post" action="/admin/api-keys/${enc(k.key_hash)}/delete">${confirmBox}${btn("Revoke", "btn-danger")}</form></td></tr>`).join("");
  return page(c, "API keys", `<h1>API keys</h1>${flash(c)}
<div class="table-wrap"><table><thead><tr><th>Name</th><th>Role</th><th>Created</th><th>Actions</th></tr></thead><tbody>${rows || '<tr><td colspan="4" class="muted">No API keys.</td></tr>'}</tbody></table></div>
<section class="card"><h2>Create API key</h2><form class="stack" method="post" action="/admin/api-keys">${field("Name", text("name", "", 'required maxlength="64"'))}
<fieldset class="field"><legend>Role</legend>
<label class="check"><input type="radio" name="role" value="scoped" checked> Scoped (only API_GROUPS)</label>
<label class="check"><input type="radio" name="role" value="admin"> Admin (full API)</label></fieldset>${btn("Create API key", "btn-primary")}</form></section>`);
}

async function keyCreate(c: C) {
  const name = (c.form.get("name") ?? "").trim();
  if (name.length < 1 || name.length > 64) return bad("The name must be 1 to 64 characters.");
  const role = c.form.get("role") ?? "scoped";
  if (role !== "scoped" && role !== "admin") return bad("Invalid role.");
  const key = randomToken();
  await c.env.DB.prepare("INSERT INTO api_keys (key_hash, name, role, created_at) VALUES (?1, ?2, ?3, ?4)").bind(await sha256(key), name, role, now()).run();
  return secretPage(c, "API key created", "API key", key, "/admin/api-keys");
}

async function keyRevoke(c: C) {
  if (c.form.get("confirm") !== "1") return bad("Please confirm the revocation.");
  const r = await c.env.DB.prepare("DELETE FROM api_keys WHERE key_hash = ?1").bind(c.m[0]).run();
  return r.meta.changes ? done("/admin/api-keys", "revoked") : bad("API key not found", 404);
}

const S = "([^/]+)";
export const adminRoutes: Route[] = [
  wrap("GET", /^\/admin$/, overview),
  wrap("GET", /^\/admin\/users$/, usersList),
  wrap("POST", /^\/admin\/users$/, userCreate),
  wrap("GET", new RegExp(`^/admin/users/${S}$`), userPage),
  wrap("POST", new RegExp(`^/admin/users/${S}/edit$`), userEdit),
  wrap("POST", new RegExp(`^/admin/users/${S}/disable$`), userDisable),
  wrap("POST", new RegExp(`^/admin/users/${S}/enable$`), userEnable),
  wrap("POST", new RegExp(`^/admin/users/${S}/delete$`), userDelete),
  wrap("POST", new RegExp(`^/admin/users/${S}/groups$`), userGroups),
  wrap("POST", new RegExp(`^/admin/users/${S}/link$`), userLink),
  wrap("POST", new RegExp(`^/admin/users/${S}/revoke-links$`), userRevokeLinks),
  wrap("POST", new RegExp(`^/admin/users/${S}/passkeys/${S}/delete$`), passkeyDelete),
  wrap("GET", /^\/admin\/groups$/, groupsList),
  wrap("POST", /^\/admin\/groups$/, groupCreate),
  wrap("GET", new RegExp(`^/admin/groups/${S}$`), groupPage),
  wrap("POST", new RegExp(`^/admin/groups/${S}/rename$`), groupRename),
  wrap("POST", new RegExp(`^/admin/groups/${S}/members$`), groupMembers),
  wrap("POST", new RegExp(`^/admin/groups/${S}/delete$`), groupDelete),
  wrap("GET", /^\/admin\/clients$/, clientsList),
  wrap("POST", /^\/admin\/clients$/, clientCreate),
  wrap("GET", new RegExp(`^/admin/clients/${S}/edit$`), clientEditPage),
  wrap("POST", new RegExp(`^/admin/clients/${S}/edit$`), clientEdit),
  wrap("POST", new RegExp(`^/admin/clients/${S}/rotate$`), clientRotate),
  wrap("POST", new RegExp(`^/admin/clients/${S}/delete$`), clientDelete),
  wrap("GET", /^\/admin\/api-keys$/, keysList),
  wrap("POST", /^\/admin\/api-keys$/, keyCreate),
  wrap("POST", new RegExp(`^/admin/api-keys/${S}/delete$`), keyRevoke),
];
