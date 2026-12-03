import { env as rawEnv, SELF } from "cloudflare:test";
import { beforeEach, expect, it } from "vitest";
import type { Env } from "../src/env";
import { userDisable, userDelete, userEdit } from "../src/admin";
import { createLoginLink } from "../src/links";
import { userAllowedForClient } from "../src/oidc";
import { createSession } from "../src/session";
import { now, sha256 } from "../src/util";
import type { User } from "../src/session";
import { addMember, seedGroup, seedUser, signedInCookie } from "./fixtures";

const env = rawEnv as unknown as Env;
const O = "https://id.test";

let admin: string;
let adminCookie: string;

const get = (path: string, cookie = adminCookie) => SELF.fetch(O + path, { redirect: "manual", headers: { cookie } });
const post = (path: string, form: Record<string, string | string[]>, o: { cookie?: string; origin?: string | null } = {}) => {
  const body = new URLSearchParams();
  for (const [k, v] of Object.entries(form)) for (const x of [v].flat()) body.append(k, x);
  return SELF.fetch(O + path, {
    method: "POST",
    redirect: "manual",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      ...(o.origin === null ? {} : { origin: o.origin ?? O }),
      cookie: o.cookie ?? adminCookie,
    },
    body: body.toString(),
  });
};
const count = async (sql: string, ...b: unknown[]) => (await env.DB.prepare(sql).bind(...b).first<{ n: number }>())!.n;
const SECRET = /class="secret" type="text" readonly value="([^"]+)"/;

beforeEach(async () => {
  await env.DB.batch(["sessions", "access_tokens", "auth_codes", "login_links", "client_groups", "clients", "group_members", "groups", "api_keys", "credentials", "users"]
    .map((t) => env.DB.prepare(`DELETE FROM ${t}`)));
  admin = await seedUser({ username: "root", is_admin: true });
  adminCookie = await signedInCookie(admin);
});

it("non-admin gets 403, stale passkey redirects", async () => {
  const u = await seedUser({ username: "bob" });
  expect((await get("/admin", await signedInCookie(u))).status).toBe(403);
  const c = (await createSession(env, admin, true)).split(";")[0];
  await env.DB.prepare("UPDATE sessions SET passkey_at = ?1 WHERE id_hash = ?2").bind(now() - 901, await sha256(c.split("=")[1])).run();
  const r = await get("/admin/users", c);
  expect(r.status).toBe(302);
  expect(r.headers.get("location")).toBe("/signin?return=" + encodeURIComponent("/admin/users"));
});

it("every POST without Origin is 403, wrong origin too", async () => {
  const u = await seedUser({ username: "bob" });
  const paths = ["/admin/users", `/admin/users/${u}/edit`, `/admin/users/${u}/disable`, `/admin/users/${u}/enable`, `/admin/users/${u}/delete`,
    `/admin/users/${u}/groups`, `/admin/users/${u}/link`, `/admin/users/${u}/passkeys/x/delete`, "/admin/groups", "/admin/groups/x/rename",
    "/admin/groups/x/members", "/admin/groups/x/delete", "/admin/clients", "/admin/clients/x/edit", "/admin/clients/x/rotate", "/admin/clients/x/delete", "/admin/api-keys", "/admin/api-keys/x/delete"];
  for (const p of paths) {
    expect((await post(p, { name: "x" }, { origin: null })).status, p).toBe(403);
    expect((await post(p, { name: "x" }, { origin: "https://evil.test" })).status, p).toBe(403);
  }
  expect(await count("SELECT COUNT(*) AS n FROM users")).toBe(2);
});

it("admin responses are no-store and the overview shows counts", async () => {
  await seedGroup("g1");
  const r = await get("/admin");
  expect(r.headers.get("cache-control")).toBe("no-store");
  const t = await r.text();
  expect(t).toContain("/admin/users");
  expect(t).toContain('<p class="stat">1</p>');
});

it("client creation stores only the hash and shows the secret once", async () => {
  const g = await seedGroup("team");
  const r = await post("/admin/clients", { name: "App", redirect_uris: "https://app.test/cb\nhttp://localhost:8080/cb\nhttps://app.test/cb", g, is_group_restricted: "1" });
  expect(r.status).toBe(200);
  expect(r.headers.get("cache-control")).toBe("no-store");
  const t = await r.text();
  const secret = SECRET.exec(t)![1];
  const row = await env.DB.prepare("SELECT id, secret_hash, redirect_uris FROM clients").first<{ id: string; secret_hash: string; redirect_uris: string }>();
  expect(row!.secret_hash).toBe(await sha256(secret));
  expect(row!.secret_hash).not.toBe(secret);
  expect(JSON.parse(row!.redirect_uris)).toEqual(["https://app.test/cb", "http://localhost:8080/cb"]);
  expect(t).toContain(row!.id);
  expect(await count("SELECT COUNT(*) AS n FROM client_groups WHERE client_id = ?1 AND group_id = ?2", row!.id, g)).toBe(1);
  expect(await (await get("/admin/clients")).text()).not.toContain(secret);

  expect((await post(`/admin/clients/${row!.id}/rotate`, {})).status).toBe(400);
  const secret2 = SECRET.exec(await (await post(`/admin/clients/${row!.id}/rotate`, { confirm: "1" })).text())![1];
  expect(secret2).not.toBe(secret);
  expect((await env.DB.prepare("SELECT secret_hash FROM clients").first<{ secret_hash: string }>())!.secret_hash).toBe(await sha256(secret2));
  await post(`/admin/clients/${row!.id}/delete`, { confirm: "1" });
  expect(await count("SELECT COUNT(*) AS n FROM clients")).toBe(0);
});

it("redirect URI rules", async () => {
  const status = async (uris: string) => (await post("/admin/clients", { name: "A", redirect_uris: uris })).status;
  expect(await status("https://a.test/cb")).toBe(200);
  expect(await status("http://localhost:8080/cb")).toBe(200);
  expect(await status("http://127.0.0.1:3000/cb")).toBe(200);
  for (const bad of ["javascript:alert(1)", "http://evil.com", "http://example.com/cb", "https://a.test/cb#frag", "http://localhost.evil.com/cb", "https://u:p@a.test/cb", "not a url", ""]) {
    expect(await status(bad), bad).toBe(400);
  }
  expect(await status(Array.from({ length: 11 }, (_, i) => `https://a.test/${i}`).join("\n"))).toBe(400);
  expect(await status(Array.from({ length: 10 }, (_, i) => `https://a.test/${i}`).join("\n"))).toBe(200);
  expect(await status("https://a.test/cb\njavascript:alert(1)")).toBe(400);
});

it("disabling a user deletes sessions, tokens and codes; enabling clears it", async () => {
  const u = await seedUser({ username: "bob" });
  await createSession(env, u, true);
  await env.DB.batch([
    env.DB.prepare("INSERT INTO access_tokens (token_hash, user_id, client_id, scope, expires_at) VALUES ('t', ?1, 'c', 'openid', 9999999999)").bind(u),
    env.DB.prepare("INSERT INTO auth_codes (code_hash, client_id, user_id, redirect_uri, code_challenge, scope, auth_time, expires_at) VALUES ('c', 'c', ?1, 'r', 'x', 'openid', 0, 9999999999)").bind(u),
    env.DB.prepare("INSERT INTO login_links (token_hash, user_id, expires_at) VALUES ('l', ?1, 9999999999)").bind(u),
  ]);
  expect((await post(`/admin/users/${u}/disable`, {})).status).toBe(303);
  for (const t of ["sessions", "access_tokens", "auth_codes", "login_links"]) expect(await count(`SELECT COUNT(*) AS n FROM ${t} WHERE user_id = ?1`, u), t).toBe(0);
  expect((await env.DB.prepare("SELECT disabled_at FROM users WHERE id = ?1").bind(u).first<{ disabled_at: number }>())!.disabled_at).toBeGreaterThan(0);
  expect((await post(`/admin/users/${u}/link`, { ttl: "3600" })).status).toBe(400);
  await post(`/admin/users/${u}/enable`, {});
  expect((await env.DB.prepare("SELECT disabled_at FROM users WHERE id = ?1").bind(u).first<{ disabled_at: number | null }>())!.disabled_at).toBeNull();
});

it("an admin cannot disable, demote or delete themselves", async () => {
  for (const [p, f] of [["disable", {}], ["delete", { confirm: "1" }], ["edit", { first_name: "x" }]] as const) {
    const r = await post(`/admin/users/${admin}/${p}`, f);
    expect(r.status, p).toBe(400);
    expect(await r.text()).toContain("You cannot do this to your own account.");
  }
  expect(await env.DB.prepare("SELECT is_admin, disabled_at FROM users WHERE id = ?1").bind(admin).first()).toEqual({ is_admin: 1, disabled_at: null });
  expect((await post(`/admin/users/${admin}/edit`, { first_name: "x", is_admin: "1" })).status).toBe(303);
});

it("delete user needs the checkbox and cascades", async () => {
  const u = await seedUser({ username: "bob" });
  const g = await seedGroup("g");
  await addMember(g, u);
  expect((await post(`/admin/users/${u}/delete`, {})).status).toBe(400);
  expect((await post(`/admin/users/${u}/delete`, { confirm: "1" })).status).toBe(303);
  expect(await count("SELECT COUNT(*) AS n FROM group_members")).toBe(0);
  expect(await count("SELECT COUNT(*) AS n FROM users WHERE id = ?1", u)).toBe(0);
});

it("creates and edits users with validation", async () => {
  expect((await post("/admin/users", { username: "bad name" })).status).toBe(400);
  expect((await post("/admin/users", { username: "ok", email: "nope" })).status).toBe(400);
  const r = await post("/admin/users", { username: "Ann", email: "a@b.co", first_name: "A", last_name: "B" });
  expect(r.status).toBe(303);
  expect((await post("/admin/users", { username: "ann" })).status).toBe(409);
  const id = r.headers.get("location")!.split("/")[3].split("?")[0];
  expect((await post(`/admin/users/${id}/edit`, { email: "", first_name: "Z", is_admin: "1" })).status).toBe(303);
  expect(await env.DB.prepare("SELECT email, first_name, is_admin FROM users WHERE id = ?1").bind(id).first()).toEqual({ email: null, first_name: "Z", is_admin: 1 });
});

it("group names are validated and unique", async () => {
  for (const bad of ["", "Upper", "-x", "a b", "x".repeat(64), "a/b"]) expect((await post("/admin/groups", { name: bad })).status, bad).toBe(400);
  expect((await post("/admin/groups", { name: "ok-1_x" })).status).toBe(303);
  expect((await post("/admin/groups", { name: "x".repeat(63) })).status).toBe(303);
  expect((await post("/admin/groups", { name: "ok-1_x" })).status).toBe(409);
  const id = (await env.DB.prepare("SELECT id FROM groups WHERE name = 'ok-1_x'").first<{ id: string }>())!.id;
  expect((await post(`/admin/groups/${id}/rename`, { name: "x".repeat(63) })).status).toBe(409);
  expect((await post(`/admin/groups/${id}/rename`, { name: "renamed" })).status).toBe(303);
});

it("membership replace from the user page and the group page; group delete cascades", async () => {
  const u1 = await seedUser({ username: "u1" });
  const u2 = await seedUser({ username: "u2" });
  const g1 = await seedGroup("g1");
  const g2 = await seedGroup("g2");
  await addMember(g1, u1);
  await post(`/admin/users/${u1}/groups`, { g: [g2, "bogus"] });
  expect((await env.DB.prepare("SELECT group_id FROM group_members WHERE user_id = ?1").bind(u1).all()).results).toEqual([{ group_id: g2 }]);
  await post(`/admin/groups/${g2}/members`, { u: [u2, u2, "bogus"] });
  expect((await env.DB.prepare("SELECT user_id FROM group_members WHERE group_id = ?1").bind(g2).all()).results).toEqual([{ user_id: u2 }]);
  expect(await (await get(`/admin/groups/${g2}`)).text()).toContain(`value="${u2}" checked`);
  await post(`/admin/groups/${g2}/members`, {});
  expect(await count("SELECT COUNT(*) AS n FROM group_members")).toBe(0);
  await env.DB.batch([
    env.DB.prepare("INSERT INTO clients (id, name, secret_hash, redirect_uris, created_at, is_group_restricted) VALUES ('cc', 'c', 'h', '[]', 0, 1)"),
    env.DB.prepare("INSERT INTO client_groups (client_id, group_id) VALUES ('cc', ?1)").bind(g1),
  ]);
  await addMember(g1, u1);
  expect(await userAllowedForClient(env, "cc", u1)).toBe(true);
  expect((await post(`/admin/groups/${g1}/delete`, {})).status).toBe(400);
  expect((await post(`/admin/groups/${g1}/delete`, { confirm: "1" })).status).toBe(303);
  expect(await count("SELECT COUNT(*) AS n FROM groups WHERE id = ?1", g1)).toBe(0);
  // The client stays restricted: a former member is denied.
  expect(await count("SELECT COUNT(*) AS n FROM clients WHERE id = 'cc' AND is_group_restricted = 1")).toBe(1);
  expect(await userAllowedForClient(env, "cc", u1)).toBe(false);
  expect(await (await get("/admin/clients")).text()).toContain("Nobody");
});

it("group friendly_name: set on create, follows rename only while equal to the name", async () => {
  await post("/admin/groups", { name: "alpha" });
  const id = (await env.DB.prepare("SELECT id FROM groups WHERE name = 'alpha'").first<{ id: string }>())!.id;
  const fn = async () => (await env.DB.prepare("SELECT friendly_name AS f FROM groups WHERE id = ?1").bind(id).first<{ f: string }>())!.f;
  expect(await fn()).toBe("alpha");
  await post(`/admin/groups/${id}/rename`, { name: "beta" });
  expect(await fn()).toBe("beta");
  await env.DB.prepare("UPDATE groups SET friendly_name = 'Custom' WHERE id = ?1").bind(id).run();
  await post(`/admin/groups/${id}/rename`, { name: "gamma" });
  expect(await fn()).toBe("Custom");
});

it("login link: shown once on the POST, valid TTLs only, works", async () => {
  const u = await seedUser({ username: "bob" });
  expect((await post(`/admin/users/${u}/link`, { ttl: "5" })).status).toBe(400);
  const r = await post(`/admin/users/${u}/link`, { ttl: "86400" });
  expect(r.status).toBe(200);
  const url = /value="(https:\/\/id\.test\/lc\/[^"]+)"/.exec(await r.text())![1];
  const row = await env.DB.prepare("SELECT token_hash, expires_at FROM login_links").first<{ token_hash: string; expires_at: number }>();
  expect(row!.token_hash).toBe(await sha256(url.split("/lc/")[1]));
  expect(row!.expires_at - now()).toBeGreaterThan(86390);
  expect(await (await get(`/admin/users/${u}`)).text()).not.toContain(url);
  expect((await SELF.fetch(url)).status).toBe(200);
  expect((await post(`/admin/users/${admin}/link`, { ttl: "3600" })).status).toBe(200);
});

it("api keys: shown once, only hash stored, revoke deletes", async () => {
  expect((await post("/admin/api-keys", { name: "" })).status).toBe(400);
  expect((await post("/admin/api-keys", { name: "x".repeat(65) })).status).toBe(400);
  const key = SECRET.exec(await (await post("/admin/api-keys", { name: "filer2" })).text())![1];
  const row = await env.DB.prepare("SELECT key_hash FROM api_keys").first<{ key_hash: string }>();
  expect(row!.key_hash).toBe(await sha256(key));
  const list = await (await get("/admin/api-keys")).text();
  expect(list).toContain("filer2");
  expect(list).not.toContain(key);
  expect((await post(`/admin/api-keys/${row!.key_hash}/delete`, {})).status).toBe(400);
  await post(`/admin/api-keys/${row!.key_hash}/delete`, { confirm: "1" });
  expect(await count("SELECT COUNT(*) AS n FROM api_keys")).toBe(0);
});

it("user page counts unexpired sign-in links and revokes them", async () => {
  const u = await seedUser({ username: "bob" });
  const o = await seedUser({ username: "other" });
  await createLoginLink(env, u, 600);
  await createLoginLink(env, u, 600, await sha256("k"));
  await createLoginLink(env, o, 600);
  await env.DB.prepare("INSERT INTO login_links (token_hash, user_id, expires_at) VALUES ('old', ?1, 1)").bind(u).run();
  expect(await (await get(`/admin/users/${u}`)).text()).toContain("2 unexpired sign-in links");
  expect((await post(`/admin/users/${u}/revoke-links`, {})).status).toBe(400);
  expect(await count("SELECT COUNT(*) AS n FROM login_links WHERE user_id = ?1", u)).toBe(3);
  expect((await post(`/admin/users/${u}/revoke-links`, { confirm: "1" })).status).toBe(303);
  expect(await count("SELECT COUNT(*) AS n FROM login_links WHERE user_id = ?1", u)).toBe(0);
  expect(await count("SELECT COUNT(*) AS n FROM login_links WHERE user_id = ?1", o)).toBe(1);
});

it("deletes a user's passkey from the user page", async () => {
  const u = await seedUser({ username: "bob" });
  await env.DB.prepare("INSERT INTO credentials (id, user_id, public_key, name, created_at) VALUES ('k/1', ?1, x'00', 'Laptop', 1)").bind(u).run();
  expect(await (await get(`/admin/users/${u}`)).text()).toContain("Laptop");
  await post(`/admin/users/${u}/passkeys/${encodeURIComponent("k/1")}/delete`, { confirm: "1" });
  expect(await count("SELECT COUNT(*) AS n FROM credentials")).toBe(0);
});

it("escapes user-provided strings", async () => {
  const xss = `<script>alert(1)</script>"'&`;
  const u = await seedUser({ username: "bob", first_name: xss, last_name: xss });
  await env.DB.prepare("UPDATE users SET email = ?1 WHERE id = ?2").bind(`"><img src=x onerror=1>@b.co`, u).run();
  await post("/admin/clients", { name: xss, redirect_uris: "https://a.test/cb" });
  await post("/admin/api-keys", { name: xss });
  await seedGroup("g");
  for (const p of ["/admin/users", `/admin/users/${u}`, "/admin/clients", "/admin/api-keys"]) {
    const t = await (await get(p)).text();
    expect(t, p).not.toContain("<script>alert(1)");
    expect(t, p).not.toContain("<img src=x");
  }
  expect(await (await get("/admin/clients")).text()).toContain("&lt;script&gt;");
});

it("client group labels: All users only when not restricted, Nobody when restricted without groups", async () => {
  const g = await seedGroup("team");
  await post("/admin/clients", { name: "Open", redirect_uris: "https://a.test/cb" });
  await post("/admin/clients", { name: "Closed", redirect_uris: "https://b.test/cb", g, is_group_restricted: "1" });
  await post("/admin/clients", { name: "Locked", redirect_uris: "https://c.test/cb", is_group_restricted: "1" });
  // Groups selected but not restricted: the list must not claim they apply.
  await post("/admin/clients", { name: "Loose", redirect_uris: "https://d.test/cb" });
  await post(`/admin/clients/${(await env.DB.prepare("SELECT id FROM clients WHERE name = 'Loose'").first<{ id: string }>())!.id}/edit`, { name: "Loose", redirect_uris: "https://d.test/cb", pkce_required: "1", g });
  const t = await (await get("/admin/clients")).text();
  const cell = (name: string) => new RegExp(`${name}<br>[\\s\\S]*?<td data-label="Allowed groups">([^<]*)</td>`).exec(t)![1];
  expect([cell("Open"), cell("Closed"), cell("Locked"), cell("Loose")]).toEqual(["All users", "team", "Nobody", "All users"]);
  const id = async (n: string) => (await env.DB.prepare("SELECT id FROM clients WHERE name = ?1").bind(n).first<{ id: string }>())!.id;
  const box = "Only members of the selected groups can sign in";
  expect(t).toContain(box);
  expect(t).toContain("Unchecked: every user can sign in. Checked with no group selected: nobody can sign in.");
  const checked = (h: string) => /name="is_group_restricted" value="1" checked>/.test(h);
  expect(checked(await (await get(`/admin/clients/${await id("Open")}/edit`)).text())).toBe(false);
  expect(checked(await (await get(`/admin/clients/${await id("Locked")}/edit`)).text())).toBe(true);
});

it("client edit updates URIs and groups; invalid input changes nothing; secret untouched", async () => {
  const g1 = await seedGroup("g1");
  const g2 = await seedGroup("g2");
  await post("/admin/clients", { name: "App", redirect_uris: "https://a.test/cb", g: g1, is_group_restricted: "1" });
  const before = (await env.DB.prepare("SELECT id, secret_hash FROM clients").first<{ id: string; secret_hash: string }>())!;
  const editPage = await (await get(`/admin/clients/${before.id}/edit`)).text();
  expect(editPage).toContain("https://a.test/cb");
  expect(editPage).toContain(`value="${g1}" checked`);
  expect(editPage).not.toContain(before.secret_hash);
  const r = await post(`/admin/clients/${before.id}/edit`, { name: "App2", redirect_uris: "https://b.test/cb\nhttp://localhost:1/x", g: g2 });
  expect(r.status).toBe(303);
  const row = (await env.DB.prepare("SELECT name, redirect_uris, secret_hash FROM clients").first<{ name: string; redirect_uris: string; secret_hash: string }>())!;
  expect(row.name).toBe("App2");
  expect(JSON.parse(row.redirect_uris)).toEqual(["https://b.test/cb", "http://localhost:1/x"]);
  expect(row.secret_hash).toBe(before.secret_hash);
  expect((await env.DB.prepare("SELECT group_id FROM client_groups").all()).results).toEqual([{ group_id: g2 }]);
  expect((await post(`/admin/clients/${before.id}/edit`, { name: "Bad", redirect_uris: "http://evil.com", g: g1 })).status).toBe(400);
  const after = (await env.DB.prepare("SELECT name, redirect_uris FROM clients").first<{ name: string; redirect_uris: string }>())!;
  expect(after.name).toBe("App2");
  expect(after.redirect_uris).toBe(row.redirect_uris);
  expect((await env.DB.prepare("SELECT group_id FROM client_groups").all()).results).toEqual([{ group_id: g2 }]);
  expect((await post("/admin/clients/nope/edit", { name: "x", redirect_uris: "https://a.test/" })).status).toBe(404);
});

it("non-admin and stale-passkey POSTs change nothing", async () => {
  const victim = await seedUser({ username: "victim" });
  const n = await seedUser({ username: "plain" });
  const r = await post(`/admin/users/${victim}/delete`, { confirm: "1" }, { cookie: await signedInCookie(n) });
  expect(r.status).toBe(403);
  const c = (await createSession(env, admin, true)).split(";")[0];
  await env.DB.prepare("UPDATE sessions SET passkey_at = ?1 WHERE id_hash = ?2").bind(now() - 901, await sha256(c.split("=")[1])).run();
  const s = await post(`/admin/users/${victim}/delete`, { confirm: "1" }, { cookie: c });
  expect(s.status).toBe(302);
  expect(s.headers.get("location")).toContain("/signin");
  expect(await count("SELECT COUNT(*) AS n FROM users WHERE id = ?1", victim)).toBe(1);
});

it("oversized admin POST is 413 with no-store", async () => {
  const r = await post("/admin/groups", { name: "x".repeat(20000) });
  expect(r.status).toBe(413);
  expect(r.headers.get("cache-control")).toBe("no-store");
});

it("admin deleting a passkey signs the user out everywhere", async () => {
  const u = await seedUser({ username: "bob" });
  await env.DB.prepare("INSERT INTO credentials (id, user_id, public_key, name, created_at) VALUES ('c1', ?1, x'00', 'p', 1)").bind(u).run();
  await createSession(env, u, true);
  await createSession(env, u, true);
  expect((await post(`/admin/users/${u}/passkeys/c1/delete`, { confirm: "1" })).status).toBe(303);
  expect(await count("SELECT COUNT(*) AS n FROM sessions WHERE user_id = ?1", u)).toBe(0);
  expect(await count("SELECT COUNT(*) AS n FROM sessions WHERE user_id = ?1", admin)).toBe(1);
});

it("api key role: default scoped, admin on request, invalid refused, list shows it", async () => {
  await post("/admin/api-keys", { name: "a" });
  await post("/admin/api-keys", { name: "b", role: "admin" });
  expect((await post("/admin/api-keys", { name: "c", role: "root" })).status).toBe(400);
  const rows = (await env.DB.prepare("SELECT name, role FROM api_keys ORDER BY name").all()).results;
  expect(rows).toEqual([{ name: "a", role: "scoped" }, { name: "b", role: "admin" }]);
  const t = await (await get("/admin/api-keys")).text();
  expect(t).toContain('<td data-label="Role">Admin</td>');
  expect(t).toContain('<td data-label="Role">Scoped</td>');
});

it("client form: public client gets no secret, rotate refused, logout URIs and flags saved, public clears secret", async () => {
  const r = await post("/admin/clients", { name: "Spa", redirect_uris: "https://a.test/cb", logout_redirect_uris: "https://a.test/out", is_public: "1", pkce_required: "1" });
  expect(r.status).toBe(200);
  expect(SECRET.exec(await r.text())).toBeNull();
  const row = (await env.DB.prepare("SELECT id, secret_hash, is_public, pkce_required, is_group_restricted, logout_redirect_uris FROM clients").first<any>())!;
  expect(row).toMatchObject({ secret_hash: "", is_public: 1, pkce_required: 1, is_group_restricted: 0 });
  expect(JSON.parse(row.logout_redirect_uris)).toEqual(["https://a.test/out"]);
  const rot = await post(`/admin/clients/${row.id}/rotate`, { confirm: "1" });
  expect(rot.status).toBe(400);
  expect(await rot.text()).toContain("public client");
  // Unchecked boxes mean off; a confidential client switched to public loses its secret.
  const c2 = (await post("/admin/clients", { name: "Conf", redirect_uris: "https://b.test/cb" }));
  expect(SECRET.exec(await c2.text())).not.toBeNull();
  const id2 = (await env.DB.prepare("SELECT id FROM clients WHERE name = 'Conf'").first<{ id: string }>())!.id;
  expect(await count("SELECT COUNT(*) AS n FROM clients WHERE id = ?1 AND pkce_required = 0 AND secret_hash != ''", id2)).toBe(1);
  await post(`/admin/clients/${id2}/edit`, { name: "Conf", redirect_uris: "https://b.test/cb", is_public: "1", pkce_required: "1" });
  expect(await count("SELECT COUNT(*) AS n FROM clients WHERE id = ?1 AND is_public = 1 AND secret_hash = ''", id2)).toBe(1);
  expect((await post("/admin/clients", { name: "Bad", redirect_uris: "https://b.test/cb", logout_redirect_uris: "http://evil.com" })).status).toBe(400);
});

it("is_group_restricted is saved exactly as ticked, never derived from the group selection", async () => {
  const g = await seedGroup("team");
  await post("/admin/clients", { name: "App", redirect_uris: "https://a.test/cb", g, is_group_restricted: "1" });
  const id = (await env.DB.prepare("SELECT id FROM clients").first<{ id: string }>())!.id;
  const restricted = () => count("SELECT is_group_restricted AS n FROM clients WHERE id = ?1", id);
  const save = (f: Record<string, string | string[]>) => post(`/admin/clients/${id}/edit`, { name: "App", redirect_uris: "https://a.test/cb", pkce_required: "1", ...f });
  expect(await restricted()).toBe(1);
  // The group is deleted: restricted without groups = nobody. Saving the form must keep it closed.
  await env.DB.prepare("DELETE FROM groups").run();
  await save({ is_group_restricted: "1", name: "Renamed" });
  expect(await restricted()).toBe(1);
  // Selecting a group without ticking the box does not restrict; ticking nothing opens the client.
  const g2 = await seedGroup("other");
  await save({ g: g2 });
  expect(await restricted()).toBe(0);
  expect(await count("SELECT COUNT(*) AS n FROM client_groups WHERE client_id = ?1", id)).toBe(1);
  await save({ g: g2, is_group_restricted: "1" });
  expect(await restricted()).toBe(1);
});

it("create refuses selected groups without the restriction box; edit stays permissive and shows a note", async () => {
  const g = await seedGroup("team");
  const r = await post("/admin/clients", { name: "App", redirect_uris: "https://a.test/cb", g });
  expect(r.status).toBe(400);
  expect(await r.text()).toContain("Tick &#39;Only members of the selected groups can sign in&#39; or select no groups.");
  expect(await count("SELECT COUNT(*) AS n FROM clients")).toBe(0);
  await post("/admin/clients", { name: "App", redirect_uris: "https://a.test/cb" });
  const id = (await env.DB.prepare("SELECT id FROM clients").first<{ id: string }>())!.id;
  const note = "Selected groups have no effect while this is unticked.";
  expect(await (await get(`/admin/clients/${id}/edit`)).text()).not.toContain(note);
  await post(`/admin/clients/${id}/edit`, { name: "App", redirect_uris: "https://a.test/cb", pkce_required: "1", g });
  expect(await (await get(`/admin/clients/${id}/edit`)).text()).toContain(note);
});

it("deleting a client also deletes its codes and access tokens", async () => {
  const u = await seedUser({ username: "bob" });
  await post("/admin/clients", { name: "App", redirect_uris: "https://a.test/cb" });
  const id = (await env.DB.prepare("SELECT id FROM clients").first<{ id: string }>())!.id;
  await env.DB.batch([
    env.DB.prepare("INSERT INTO access_tokens (token_hash, user_id, client_id, scope, expires_at) VALUES ('t1', ?1, ?2, 'openid', 9999999999), ('t2', ?1, 'other', 'openid', 9999999999)").bind(u, id),
    env.DB.prepare("INSERT INTO auth_codes (code_hash, client_id, user_id, redirect_uri, code_challenge, scope, auth_time, expires_at) VALUES ('c1', ?2, ?1, 'r', '', 'openid', 0, 9999999999), ('c2', 'other', ?1, 'r', '', 'openid', 0, 9999999999)").bind(u, id),
  ]);
  expect((await post(`/admin/clients/${id}/delete`, { confirm: "1" })).status).toBe(303);
  expect(await count("SELECT COUNT(*) AS n FROM access_tokens WHERE client_id = ?1", id)).toBe(0);
  expect(await count("SELECT COUNT(*) AS n FROM auth_codes WHERE client_id = ?1", id)).toBe(0);
  expect(await count("SELECT COUNT(*) AS n FROM access_tokens")).toBe(1);
  expect(await count("SELECT COUNT(*) AS n FROM auth_codes")).toBe(1);
});

// A stale admin (demoted or disabled between requireAdmin and the statement) is simulated by calling the handlers directly.
it("UI demote, disable and delete keep the last active admin", async () => {
  const stale = { id: "stale-admin" } as User;
  const call = (h: typeof userEdit, id: string, form: Record<string, string>) =>
    h({ req: new Request(O), env, admin: stale, form: new URLSearchParams(form), q: new URLSearchParams(), m: [id] });
  const msg = "You cannot remove the last active admin.";
  for (const [name, h, form] of [["demote", userEdit, { first_name: "x" }], ["disable", userDisable, {}], ["delete", userDelete, { confirm: "1" }]] as const) {
    const r = await call(h, admin, form);
    expect(r.status, name).toBe(409);
    expect(await r.text(), name).toContain(msg);
  }
  expect(await env.DB.prepare("SELECT is_admin, disabled_at FROM users WHERE id = ?1").bind(admin).first()).toEqual({ is_admin: 1, disabled_at: null });
  // With a second active admin the same actions succeed.
  const b = await seedUser({ username: "b", is_admin: true });
  expect((await call(userEdit, admin, { first_name: "x" })).status).toBe(303);
  expect((await call(userDisable, admin, {})).status).toBe(303);
  expect((await call(userDelete, b, { confirm: "1" })).status).toBe(409);
});

it("users get a display name (0..100 chars) from the UI form", async () => {
  expect((await post("/admin/users", { username: "dn", display_name: "x".repeat(101) })).status).toBe(400);
  const r = await post("/admin/users", { username: "dn", display_name: "  Dee  " });
  expect(r.status).toBe(303);
  const id = r.headers.get("location")!.split("/")[3].split("?")[0];
  const dn = async () => (await env.DB.prepare("SELECT display_name AS d FROM users WHERE id = ?1").bind(id).first<{ d: string }>())!.d;
  expect(await dn()).toBe("Dee");
  expect(await (await get(`/admin/users/${id}`)).text()).toContain('name="display_name" value="Dee"');
  await post(`/admin/users/${id}/edit`, { display_name: "Dee D" });
  expect(await dn()).toBe("Dee D");
  await post(`/admin/users/${id}/edit`, { display_name: "" });
  expect(await dn()).toBe("");
});
