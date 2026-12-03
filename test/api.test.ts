import { env as rawEnv, SELF } from "cloudflare:test";
import { beforeEach, expect, it } from "vitest";
import type { Env } from "../src/env";
import { sha256 } from "../src/util";
import { addMember, seedApiKey, seedGroup, seedUser } from "./fixtures";

const env = rawEnv as unknown as Env;
const O = "https://id.test";
let key: string;

beforeEach(async () => {
  await env.DB.batch(["group_members", "groups", "login_links", "api_keys", "users"].map((t) => env.DB.prepare(`DELETE FROM ${t}`)));
  key = await seedApiKey();
});

const call = (method: string, path: string, body?: unknown, k: string | null = key) =>
  SELF.fetch(O + "/api" + path, {
    method,
    headers: { ...(k ? { "x-api-key": k } : {}), ...(body === undefined ? {} : { "content-type": "application/json" }) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
const newUser = (o: Record<string, unknown> = {}) => ({ username: "u1", email: null, firstName: "F", lastName: null, isAdmin: false, ...o });

it("rejects missing and wrong keys with 401", async () => {
  for (const k of [null, "wrong", ""]) {
    const res = await call("GET", "/users", undefined, k);
    expect(res.status).toBe(401);
    expect(await res.json()).toEqual({ error: "unauthorized" });
  }
  expect((await call("GET", "/nothing")).status).toBe(404);
  expect(await (await call("GET", "/nothing")).json()).toEqual({ error: "Not found" });
  expect((await call("GET", "/nothing", undefined, null)).status).toBe(401);
});

it("paginates users in username order, also with the Go client's query string", async () => {
  for (let i = 0; i < 25; i++) await seedUser({ username: "user" + String(i).padStart(2, "0") });
  const seen: string[] = [];
  for (let p = 1; p <= 3; p++) {
    const body = (await (await call("GET", `/users?pagination[page]=${p}&pagination[limit]=10`)).json()) as any;
    expect(body.pagination).toEqual({ totalPages: 3, currentPage: p, itemsPerPage: 10, totalItems: 25 });
    seen.push(...body.data.map((u: any) => u.id));
  }
  expect(new Set(seen).size).toBe(25);
  const go = (await (await call("GET", "/users?pagination%5Bpage%5D=1&pagination%5Blimit%5D=100")).json()) as any;
  expect(go.data).toHaveLength(25);
  expect(go.data[0].username).toBe("user00");
  expect(go.pagination).toEqual({ totalPages: 1, currentPage: 1, itemsPerPage: 100, totalItems: 25 });
  const none = (await (await call("GET", "/users?pagination[page]=9")).json()) as any;
  expect(none.data).toEqual([]);
  expect(none.pagination.totalItems).toBe(25);
  const dflt = (await (await call("GET", "/users")).json()) as any;
  expect(dflt.pagination.itemsPerPage).toBe(20);
  for (const bad of ["pagination[page]=1000001", "pagination[limit]=0", "pagination[limit]=101", "pagination[page]=0", "pagination[page]=x"]) expect((await call("GET", "/users?" + bad)).status).toBe(400);
});

it("creates users and round-trips null email and lastName", async () => {
  const res = await call("POST", "/users", newUser());
  expect(res.status).toBe(201);
  const u = (await res.json()) as any;
  expect(u).toEqual({ id: expect.any(String), username: "u1", email: null, firstName: "F", lastName: null });
  const list = (await (await call("GET", "/users")).json()) as any;
  expect(list.data).toEqual([u]);
  const full = (await (await call("POST", "/users", newUser({ username: "u2", email: "a@b.de", lastName: "L" }))).json()) as any;
  expect(full).toMatchObject({ email: "a@b.de", lastName: "L" });
  const row = await env.DB.prepare("SELECT is_admin, last_name FROM users WHERE id = ?1").bind(u.id).first<any>();
  expect(row).toEqual({ is_admin: 0, last_name: "" });
});

it("validates user input", async () => {
  expect((await call("POST", "/users", newUser({ isAdmin: true }))).status).toBe(400);
  for (const bad of [
    { username: "" }, { username: "a b" }, { username: "x".repeat(65) }, { username: 5 },
    { firstName: "x".repeat(101) }, { firstName: null },
    { email: "nope" }, { email: "a@b" }, { email: "" }, { email: 5 }, { lastName: 5 }, { isAdmin: "no" },
  ]) expect((await call("POST", "/users", newUser(bad))).status, JSON.stringify(bad)).toBe(400);
  expect((await call("POST", "/users", [1])).status).toBe(400);
  const raw = await SELF.fetch(O + "/api/users", { method: "POST", headers: { "x-api-key": key }, body: "{" });
  expect(raw.status).toBe(400);
  expect((await env.DB.prepare("SELECT COUNT(*) AS n FROM users").first<any>()).n).toBe(0);
});

it("duplicate usernames, case-insensitive, give 409", async () => {
  expect((await call("POST", "/users", newUser({ username: "Ann" }))).status).toBe(201);
  const dup = await call("POST", "/users", newUser({ username: "ann" }));
  expect(dup.status).toBe(409);
  expect(await dup.json()).toEqual({ error: "Username already exists" });
});

it("lists groups and shows members", async () => {
  const b = await seedGroup("beta");
  const a = await seedGroup("alpha");
  const u = await seedUser({ username: "zed" });
  await addMember(a, u);
  const list = (await (await call("GET", "/user-groups?pagination[page]=1&pagination[limit]=100")).json()) as any;
  expect(list.data).toEqual([{ id: a, name: "alpha", friendlyName: "alpha" }, { id: b, name: "beta", friendlyName: "beta" }]);
  expect(list.pagination.totalPages).toBe(1);
  expect(await (await call("GET", `/user-groups/${a}`)).json()).toEqual({ id: a, name: "alpha", users: [{ id: u, username: "zed" }] });
  expect(await (await call("GET", `/user-groups/${b}`)).json()).toEqual({ id: b, name: "beta", users: [] });
  expect((await call("GET", "/user-groups/missing")).status).toBe(404);
});

const members = async (g: string) => ((await (await call("GET", `/user-groups/${g}`)).json()) as any).users.map((u: any) => u.username);

it("PUT members replaces the list", async () => {
  const g = await seedGroup("filer2");
  const [A, B, C] = [await seedUser({ username: "A" }), await seedUser({ username: "B" }), await seedUser({ username: "C" })];
  expect((await call("PUT", `/user-groups/${g}/users`, { userIds: [A, B] })).status).toBe(204);
  expect(await members(g)).toEqual(["A", "B"]);
  expect((await call("PUT", `/user-groups/${g}/users`, { userIds: [B, C, C] })).status).toBe(204);
  expect(await members(g)).toEqual(["B", "C"]);
  expect((await call("PUT", `/user-groups/${g}/users`, { userIds: [] })).status).toBe(204);
  expect(await members(g)).toEqual([]);
});

it("PUT with an unknown id changes nothing; bad input and missing group fail", async () => {
  const g = await seedGroup("filer2");
  const A = await seedUser({ username: "A" });
  await addMember(g, A);
  const res = await call("PUT", `/user-groups/${g}/users`, { userIds: [A, "ghost"] });
  expect(res.status).toBe(400);
  expect(await members(g)).toEqual(["A"]);
  expect((await call("PUT", `/user-groups/${g}/users`, { userIds: null })).status).toBe(400);
  expect((await call("PUT", `/user-groups/${g}/users`, { userIds: [1] })).status).toBe(400);
  expect((await call("PUT", "/user-groups/missing/users", { userIds: [] })).status).toBe(404);
});

it("PUT handles more than 100 members", async () => {
  const g = await seedGroup("filer2");
  const ids: string[] = [];
  for (let i = 0; i < 120; i++) ids.push(await seedUser({ username: "m" + i }));
  expect((await call("PUT", `/user-groups/${g}/users`, { userIds: ids })).status).toBe(204);
  expect(await members(g)).toHaveLength(120);
});

it("creates one-time access tokens that work at /lc", async () => {
  const uid = await seedUser({ username: "inv", scoped: true });
  const res = await call("POST", `/users/${uid}/one-time-access-token`, { ttl: 3600 });
  expect(res.status).toBe(201);
  const { token } = (await res.json()) as { token: string };
  expect(await env.DB.prepare("SELECT user_id FROM login_links WHERE token_hash = ?1").bind(await sha256(token)).first()).toEqual({ user_id: uid });
  expect((await SELF.fetch(`${O}/lc/${token}`)).status).toBe(200);
  // Minted by a scoped key: tied to that key.
  expect((await env.DB.prepare("SELECT api_key_hash AS h FROM login_links WHERE token_hash = ?1").bind(await sha256(token)).first<any>()).h).toBe(await sha256(key));
});

it("validates ttl and user id", async () => {
  const uid = await seedUser({ username: "inv", scoped: true });
  for (const ttl of [0, 2678401, -5, 1.5, "60", null, undefined]) {
    expect((await call("POST", `/users/${uid}/one-time-access-token`, { ttl })).status, String(ttl)).toBe(400);
  }
  expect((await call("POST", `/users/${uid}/one-time-access-token`, { ttl: 2678400 })).status).toBe(201);
  expect((await call("POST", `/users/${uid}/one-time-access-token`, { ttl: 1 })).status).toBe(201);
  expect((await call("POST", "/users/ghost/one-time-access-token", { ttl: 60 })).status).toBe(404);
});

it("accepts an empty firstName and round-trips it", async () => {
  const res = await call("POST", "/users", newUser({ firstName: "" }));
  expect(res.status).toBe(201);
  expect(((await res.json()) as any).firstName).toBe("");
  const list = (await (await call("GET", "/users")).json()) as any;
  expect(list.data[0].firstName).toBe("");
  expect((await call("GET", "/users?pagination[page]=1000000")).status).toBe(200);
});

it("refuses login links for admins and disabled users", async () => {
  const admin = await seedUser({ username: "root", is_admin: true });
  const off = await seedUser({ username: "off" });
  await env.DB.prepare("UPDATE users SET disabled_at = 1 WHERE id = ?1").bind(off).run();
  const a = await call("POST", `/users/${admin}/one-time-access-token`, { ttl: 60 });
  expect(a.status).toBe(403);
  expect(await a.json()).toEqual({ error: "cannot create links for admin users" });
  const d = await call("POST", `/users/${off}/one-time-access-token`, { ttl: 60 });
  expect(d.status).toBe(400);
  expect(await d.json()).toEqual({ error: "user is disabled" });
  expect((await env.DB.prepare("SELECT COUNT(*) AS n FROM login_links").first<any>()).n).toBe(0);
});

it("PUT refuses groups outside API_GROUPS and leaves membership alone", async () => {
  const g = await seedGroup("labextend-admins");
  const A = await seedUser({ username: "A" });
  await addMember(g, A);
  const res = await call("PUT", `/user-groups/${g}/users`, { userIds: [] });
  expect(res.status).toBe(403);
  expect(await res.json()).toEqual({ error: "group not managed by API keys" });
  expect(await members(g)).toEqual(["A"]);
});

it("links are refused for users with a passkey or in other groups", async () => {
  const f = await seedGroup("filer2");
  const other = await seedGroup("labextend-admins");
  const withKey = await seedUser({ username: "k", scoped: true });
  await env.DB.prepare("INSERT INTO credentials (id, user_id, public_key, name, created_at) VALUES ('c1', ?1, x'00', 'p', 1)").bind(withKey).run();
  const multi = await seedUser({ username: "m", scoped: true });
  await addMember(f, multi);
  await addMember(other, multi);
  for (const u of [withKey, multi]) {
    const res = await call("POST", `/users/${u}/one-time-access-token`, { ttl: 60 });
    expect(res.status).toBe(403);
    expect(await res.json()).toEqual({ error: "links only for new users of API-managed groups" });
  }
  expect((await env.DB.prepare("SELECT COUNT(*) AS n FROM login_links").first<any>()).n).toBe(0);
});

it("filer2 invite flow works: create user, add to filer2, create link", async () => {
  const g = await seedGroup("filer2");
  const u = (await (await call("POST", "/users", newUser({ username: "invitee" }))).json()) as any;
  expect((await call("PUT", `/user-groups/${g}/users`, { userIds: [u.id] })).status).toBe(204);
  expect((await call("POST", `/users/${u.id}/one-time-access-token`, { ttl: 3600 })).status).toBe(201);
});

it("scoped key cannot mint links for users it did not create", async () => {
  const f = await seedGroup("filer2");
  // Created in the admin UI (or imported): no passkey yet, but not created through a scoped key.
  const adminMade = await seedUser({ username: "alice" });
  await addMember(f, adminMade);
  // Passkeys deleted for recovery: still not the key's user.
  const recovered = await seedUser({ username: "bob" });
  for (const u of [adminMade, recovered]) {
    const res = await call("POST", `/users/${u}/one-time-access-token`, { ttl: 60 });
    expect(res.status).toBe(403);
    expect(await res.json()).toEqual({ error: "links only for new users of API-managed groups" });
  }
  expect((await env.DB.prepare("SELECT COUNT(*) AS n FROM login_links").first<any>()).n).toBe(0);
});

it("users created through a scoped key are flagged, admin-key users are not", async () => {
  const adminKey = await seedApiKey("adm", "admin");
  const a = (await (await call("POST", "/users", newUser({ username: "viaScoped" }))).json()) as any;
  const b = (await (await call("POST", "/users", newUser({ username: "viaAdmin" }), adminKey)).json()) as any;
  const flag = async (id: string) => (await env.DB.prepare("SELECT created_by_scoped_key AS f FROM users WHERE id = ?1").bind(id).first<any>()).f;
  expect(await flag(a.id)).toBe(1);
  expect(await flag(b.id)).toBe(0);
});
