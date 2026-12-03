import { env as rawEnv, SELF } from "cloudflare:test";
import { beforeEach, expect, it } from "vitest";
import type { Env } from "../src/env";
import { sha256 } from "../src/util";
import { addMember, seedApiKey, seedGroup, seedUser, signedInCookie } from "./fixtures";

const env = rawEnv as unknown as Env;
const O = "https://id.test";
let admin: string;
let scoped: string;

beforeEach(async () => {
  await env.DB.batch(["group_members", "groups", "login_links", "sessions", "api_keys", "users"].map((t) => env.DB.prepare(`DELETE FROM ${t}`)));
  admin = await seedApiKey("adm", "admin");
  scoped = await seedApiKey("sc", "scoped");
});

const call = (method: string, path: string, body?: unknown, k = admin) =>
  SELF.fetch(O + "/api" + path, {
    method,
    headers: { "x-api-key": k, ...(body === undefined ? {} : { "content-type": "application/json" }) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
const nu = (o: Record<string, unknown> = {}) => ({ username: "u1", email: "u1@x.de", firstName: "F", lastName: "L", displayName: "F L", emailVerified: true, isAdmin: false, locale: null, disabled: false, ...o });
const mk = async (o: Record<string, unknown> = {}) => (await (await call("POST", "/users", nu(o))).json()) as any;

it("scoped keys get 403 on every new route", async () => {
  const u = await seedUser({ username: "x" });
  const g = await seedGroup("grp");
  const routes: [string, string, unknown?][] = [
    ["GET", `/users/${u}`], ["PUT", `/users/${u}`, nu()], ["DELETE", `/users/${u}`],
    ["PUT", `/users/${u}/user-groups`, { userGroupIds: [] }],
    ["POST", "/user-groups", { name: "n", friendlyName: "N" }], ["PUT", `/user-groups/${g}`, { name: "n", friendlyName: "N" }], ["DELETE", `/user-groups/${g}`],
  ];
  for (const [m, p, b] of routes) {
    const res = await call(m, p, b, scoped);
    expect(res.status, `${m} ${p}`).toBe(403);
    expect(await res.json()).toEqual({ error: "requires an admin API key" });
  }
  expect((await call("GET", "/nothing", undefined, scoped)).status).toBe(404);
  expect((await env.DB.prepare("SELECT COUNT(*) AS n FROM users").first<any>()).n).toBe(1);
});

it("scoped restrictions stay: no admin create, API_GROUPS only", async () => {
  expect((await call("POST", "/users", nu({ isAdmin: true }), scoped)).status).toBe(400);
  const g = await seedGroup("labextend-admins");
  expect((await call("PUT", `/user-groups/${g}/users`, { userIds: [] }, scoped)).status).toBe(403);
  const a = await seedUser({ username: "a", is_admin: true });
  expect((await call("POST", `/users/${a}/one-time-access-token`, { ttl: 60 }, scoped)).status).toBe(403);
});

it("admin key creates, reads, updates and deletes users", async () => {
  const c = await call("POST", "/users", nu({ isAdmin: true, locale: "de-DE", emailVerified: false, displayName: "Dee" }));
  expect(c.status).toBe(201);
  const u = (await c.json()) as any;
  expect(u).toEqual({ id: expect.any(String), username: "u1", email: "u1@x.de", firstName: "F", lastName: "L", displayName: "Dee", emailVerified: false, isAdmin: true, disabled: false, locale: "de-DE", userGroups: [], customClaims: [], ldapId: null });
  await mk({ username: "second", isAdmin: true });
  expect(await (await call("GET", `/users/${u.id}`)).json()).toEqual(u);
  const upd = await call("PUT", `/users/${u.id}`, nu({ username: "renamed", email: "", lastName: "", locale: null, isAdmin: false }));
  expect(upd.status).toBe(200);
  expect(await upd.json()).toMatchObject({ username: "renamed", email: null, lastName: null, locale: null, isAdmin: false });
  expect((await call("DELETE", `/users/${u.id}`)).status).toBe(204);
  expect((await call("GET", `/users/${u.id}`)).status).toBe(404);
  expect((await call("DELETE", `/users/${u.id}`)).status).toBe(404);
  expect((await call("PUT", `/users/${u.id}`, nu())).status).toBe(404);
});

it("admin user input: terraform-style minimal body, validation, duplicates", async () => {
  expect((await call("POST", "/users", { username: "tf", email: "", emailVerified: true, isAdmin: false, disabled: false })).status).toBe(201);
  for (const bad of [{ locale: "x" }, { locale: Array(5).fill("aaaaaaa").join("-") }, { locale: 5 }, { displayName: "x".repeat(101) }, { emailVerified: "y" }, { disabled: 1 }, { username: "a b" }])
    expect((await call("POST", "/users", nu(bad))).status, JSON.stringify(bad)).toBe(400);
  const a = await mk({ username: "Ann" });
  expect((await call("POST", "/users", nu({ username: "ann" }))).status).toBe(409);
  const b = await mk({ username: "Bob" });
  expect((await call("PUT", `/users/${b.id}`, nu({ username: "ANN" }))).status).toBe(409);
  expect((await call("PUT", `/users/${a.id}`, nu({ username: "ann" }))).status).toBe(200);
});

it("last-admin guard on PUT demote, PUT disable and DELETE", async () => {
  const a = await mk({ username: "root", isAdmin: true });
  const bad = { error: "cannot remove the last active admin" };
  for (const [m, body] of [["PUT", nu({ username: "root", isAdmin: false })], ["PUT", nu({ username: "root", isAdmin: true, disabled: true })], ["DELETE", undefined]] as const) {
    const res = await call(m, `/users/${a.id}`, body);
    expect(res.status, m).toBe(409);
    expect(await res.json()).toEqual(bad);
  }
  expect(await env.DB.prepare("SELECT is_admin, disabled_at FROM users WHERE id = ?1").bind(a.id).first()).toEqual({ is_admin: 1, disabled_at: null });
  // a disabled second admin does not count as a spare
  const b = await mk({ username: "b", isAdmin: true, disabled: true });
  expect((await call("DELETE", `/users/${a.id}`)).status).toBe(409);
  expect((await call("PUT", `/users/${b.id}`, nu({ username: "b", isAdmin: true, disabled: false }))).status).toBe(200);
  expect((await call("DELETE", `/users/${a.id}`)).status).toBe(204);
  expect((await call("DELETE", `/users/${b.id}`)).status).toBe(409);
  // a non-admin or already-disabled admin can always go
  const c = await mk({ username: "plain" });
  await signedInCookie(c.id);
  expect((await call("DELETE", `/users/${c.id}`)).status).toBe(204);
});

it("disabling via PUT deletes sessions", async () => {
  const u = await mk({ username: "s" });
  await signedInCookie(u.id);
  expect((await env.DB.prepare("SELECT COUNT(*) AS n FROM sessions WHERE user_id = ?1").bind(u.id).first<any>()).n).toBe(1);
  const res = await call("PUT", `/users/${u.id}`, nu({ username: "s", disabled: true }));
  expect(((await res.json()) as any).disabled).toBe(true);
  expect((await env.DB.prepare("SELECT COUNT(*) AS n FROM sessions WHERE user_id = ?1").bind(u.id).first<any>()).n).toBe(0);
  expect(((await (await call("PUT", `/users/${u.id}`, nu({ username: "s", disabled: false }))).json()) as any).disabled).toBe(false);
});

it("one-time token accepts seconds and durations, admin key skips scoped limits", async () => {
  const u = await seedUser({ username: "inv" });
  for (const ttl of [900, "15m", "1h", "1h30m10s", "90s"]) expect((await call("POST", `/users/${u}/one-time-access-token`, { ttl })).status, String(ttl)).toBe(201);
  for (const ttl of ["15x", "", "m", "0s", 0, "15", "-5m", "999999h", "15m "]) expect((await call("POST", `/users/${u}/one-time-access-token`, { ttl })).status, String(ttl)).toBe(400);
  // admin key may mint for a user with a passkey or in other groups, never for a disabled user
  const g = await seedGroup("other");
  await addMember(g, u);
  await env.DB.prepare("INSERT INTO credentials (id, user_id, public_key, name, created_at) VALUES ('c1', ?1, x'00', 'p', 1)").bind(u).run();
  expect((await call("POST", `/users/${u}/one-time-access-token`, { ttl: "15m" })).status).toBe(201);
  expect((await call("POST", `/users/${u}/one-time-access-token`, { ttl: 60 }, scoped)).status).toBe(403);
  await env.DB.prepare("UPDATE users SET disabled_at = 1 WHERE id = ?1").bind(u).run();
  expect((await call("POST", `/users/${u}/one-time-access-token`, { ttl: 60 })).status).toBe(400);
  expect((await call("POST", "/users/ghost/one-time-access-token", { ttl: 60 })).status).toBe(404);
});

it("links minted by an admin key record that key and die with it", async () => {
  const u = await seedUser({ username: "own", is_admin: true });
  const { token } = (await (await call("POST", `/users/${u}/one-time-access-token`, { ttl: 600 })).json()) as any;
  const row = await env.DB.prepare("SELECT api_key_hash FROM login_links").first<any>();
  expect(row.api_key_hash).toBe(await sha256(admin));
  await env.DB.prepare("DELETE FROM api_keys").run();
  expect((await SELF.fetch(`${O}/lc/${token}`)).status).toBe(400);
});

it("user-groups replace memberships", async () => {
  const u = await mk({ username: "m" });
  const [g1, g2] = [await seedGroup("g1"), await seedGroup("g2")];
  const r = await call("PUT", `/users/${u.id}/user-groups`, { userGroupIds: [g1, g2, g2] });
  expect(r.status).toBe(200);
  const body = (await r.json()) as any;
  expect(body.userGroups.map((g: any) => g.name)).toEqual(["g1", "g2"]);
  expect(body.userGroups[0]).toMatchObject({ id: g1, friendlyName: "g1", customClaims: [], ldapId: null });
  expect(((await (await call("PUT", `/users/${u.id}/user-groups`, { userGroupIds: [g2] })).json()) as any).userGroups).toHaveLength(1);
  expect((await call("PUT", `/users/${u.id}/user-groups`, { userGroupIds: [g1, "ghost"] })).status).toBe(400);
  expect(((await (await call("GET", `/users/${u.id}`)).json()) as any).userGroups.map((g: any) => g.id)).toEqual([g2]);
  expect((await call("PUT", `/users/${u.id}/user-groups`, { userGroupIds: null })).status).toBe(400);
  expect((await call("PUT", "/users/ghost/user-groups", { userGroupIds: [] })).status).toBe(404);
});

it("group CRUD with friendlyName, createdAt and userCount", async () => {
  const c = await call("POST", "/user-groups", { name: "devs", friendlyName: "Developers" });
  expect(c.status).toBe(201);
  const g = (await c.json()) as any;
  expect(g).toMatchObject({ name: "devs", friendlyName: "Developers", userCount: 0, customClaims: [], ldapId: null });
  expect(new Date(g.createdAt).toISOString()).toBe(g.createdAt);
  expect((await call("POST", "/user-groups", { name: "devs", friendlyName: "X" })).status).toBe(409);
  for (const bad of [{ name: "Bad Name", friendlyName: "x" }, { name: "ok", friendlyName: "" }, { name: "ok", friendlyName: "x".repeat(101) }, { name: "ok" }])
    expect((await call("POST", "/user-groups", bad)).status, JSON.stringify(bad)).toBe(400);
  const u = await mk({ username: "member" });
  await addMember(g.id, u.id);
  const got = (await (await call("GET", `/user-groups/${g.id}`)).json()) as any;
  expect(got.userCount).toBe(1);
  expect(got.users[0]).toMatchObject({ id: u.id, username: "member" });
  expect(got.users[0]).not.toHaveProperty("userGroups");
  const list = (await (await call("GET", "/user-groups")).json()) as any;
  expect(list.data[0]).toMatchObject({ id: g.id, userCount: 1, friendlyName: "Developers" });
  const other = ((await (await call("POST", "/user-groups", { name: "ops", friendlyName: "Ops" })).json()) as any).id;
  expect((await call("PUT", `/user-groups/${other}`, { name: "devs", friendlyName: "Ops" })).status).toBe(409);
  const p = await call("PUT", `/user-groups/${g.id}`, { name: "devs2", friendlyName: "Devs 2" });
  expect(p.status).toBe(200);
  expect(await p.json()).toMatchObject({ name: "devs2", friendlyName: "Devs 2", userCount: 1 });
  expect((await call("PUT", "/user-groups/ghost", { name: "a", friendlyName: "a" })).status).toBe(404);
  expect((await call("DELETE", `/user-groups/${g.id}`)).status).toBe(204);
  expect((await call("DELETE", `/user-groups/${g.id}`)).status).toBe(404);
  expect((await call("GET", `/user-groups/${g.id}`)).status).toBe(404);
  expect((await env.DB.prepare("SELECT COUNT(*) AS n FROM group_members").first<any>()).n).toBe(0);
});

it("admin key sets members of any group and gets 200 with the group DTO; scoped keeps 204", async () => {
  const g = await seedGroup("labextend-admins");
  const u = await seedUser({ username: "A" });
  const r = await call("PUT", `/user-groups/${g}/users`, { userIds: [u] });
  expect(r.status).toBe(200);
  expect(await r.json()).toMatchObject({ id: g, name: "labextend-admins", userCount: 1, users: [{ id: u }] });
  const f = await seedGroup("filer2");
  expect((await call("PUT", `/user-groups/${f}/users`, { userIds: [] }, scoped)).status).toBe(204);
});

it("disabling via PUT also deletes login links", async () => {
  const u = await mk({ username: "ll" });
  await env.DB.prepare("INSERT INTO login_links (token_hash, user_id, expires_at) VALUES ('l', ?1, 9999999999)").bind(u.id).run();
  await call("PUT", `/users/${u.id}`, nu({ username: "ll", disabled: true }));
  expect((await env.DB.prepare("SELECT COUNT(*) AS n FROM login_links").first<any>()).n).toBe(0);
});

it("users created by a scoped key are not email-verified; admin keys default to verified", async () => {
  const ev = async (name: string) => (await env.DB.prepare("SELECT email_verified AS v FROM users WHERE username = ?1").bind(name).first<{ v: number }>())!.v;
  expect((await call("POST", "/users", { username: "sc", firstName: "S", email: "s@x.de", emailVerified: true }, scoped)).status).toBe(201);
  expect(await ev("sc")).toBe(0);
  await call("POST", "/users", { username: "ad", email: "a@x.de" });
  expect(await ev("ad")).toBe(1);
  await call("POST", "/users", { username: "ad2", email: "a2@x.de", emailVerified: false });
  expect(await ev("ad2")).toBe(0);
});
