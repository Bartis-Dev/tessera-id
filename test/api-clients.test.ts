import { env as rawEnv, SELF } from "cloudflare:test";
import { beforeEach, expect, it } from "vitest";
import type { Env } from "../src/env";
import { b64url, sha256 } from "../src/util";
import { addMember, seedApiKey, seedClient, seedGroup, seedUser, signedInCookie } from "./fixtures";

const env = rawEnv as unknown as Env;
const O = "https://id.test";
const CB = "https://app.test/cb";
let admin: string;
let scoped: string;

beforeEach(async () => {
  await env.DB.batch(["auth_codes", "access_tokens", "client_groups", "clients", "group_members", "groups", "sessions", "api_keys", "users"].map((t) => env.DB.prepare(`DELETE FROM ${t}`)));
  admin = await seedApiKey("adm", "admin");
  scoped = await seedApiKey("sc", "scoped");
});

const call = (method: string, path: string, body?: unknown, k = admin) =>
  SELF.fetch(O + "/api" + path, {
    method,
    headers: { "x-api-key": k, ...(body === undefined ? {} : { "content-type": "application/json" }) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
const nc = (o: Record<string, unknown> = {}) => ({
  name: "App", callbackURLs: [CB], logoutCallbackURLs: [], isPublic: false, pkceEnabled: true, requiresReauthentication: false,
  requiresPushedAuthorizationRequests: false, launchURL: "", isGroupRestricted: false, credentials: {}, ...o,
});
const mk = async (o: Record<string, unknown> = {}) => (await (await call("POST", "/oidc/clients", nc(o))).json()) as any;

it("scoped keys get 403 on every client route", async () => {
  const c = await seedClient({ redirectUris: [CB] });
  const routes: [string, string, unknown?][] = [
    ["GET", "/oidc/clients"], ["POST", "/oidc/clients", nc()], ["GET", `/oidc/clients/${c.id}`], ["PUT", `/oidc/clients/${c.id}`, nc()],
    ["DELETE", `/oidc/clients/${c.id}`], ["POST", `/oidc/clients/${c.id}/secret`, {}], ["PUT", `/oidc/clients/${c.id}/allowed-user-groups`, { userGroupIds: [] }],
  ];
  for (const [m, p, b] of routes) {
    const res = await call(m, p, b, scoped);
    expect(res.status, `${m} ${p}`).toBe(403);
    expect(await res.json()).toEqual({ error: "requires an admin API key" });
  }
  expect((await env.DB.prepare("SELECT COUNT(*) AS n FROM clients").first<any>()).n).toBe(1);
});

it("create without id: DTO reflects what was stored, no secret yet", async () => {
  const res = await call("POST", "/oidc/clients", nc({ name: "My App", logoutCallbackURLs: ["https://app.test/bye"], launchURL: "https://app.test/", pkceEnabled: false, isGroupRestricted: true }));
  expect(res.status).toBe(201);
  const c = (await res.json()) as any;
  expect(c).toEqual({
    id: expect.any(String), name: "My App", description: "", hasLogo: false, hasDarkLogo: false, callbackURLs: [CB], logoutCallbackURLs: ["https://app.test/bye"],
    isPublic: false, pkceEnabled: false, requiresReauthentication: false, requiresPushedAuthorizationRequests: false, launchURL: "https://app.test/",
    isGroupRestricted: true, credentials: { federatedIdentities: [] }, skipConsent: true, accessTokenDurationMinutes: 60, allowedUserGroups: [], allowedUserGroupsCount: 0,
  });
  expect(await (await call("GET", `/oidc/clients/${c.id}`)).json()).toEqual(c);
  const row = await env.DB.prepare("SELECT secret_hash FROM clients WHERE id = ?1").bind(c.id).first<any>();
  expect(row.secret_hash).toBe("");
});

it("create with custom id, 409 on duplicate, 400 on bad id", async () => {
  const c = await mk({ id: "my-app_1.x~" });
  expect(c.id).toBe("my-app_1.x~");
  const dup = await call("POST", "/oidc/clients", nc({ id: "my-app_1.x~" }));
  expect(dup.status).toBe(409);
  for (const id of ["bad id", "a/b", "", "x".repeat(129), 5, ".", "..", "..."]) expect((await call("POST", "/oidc/clients", nc({ id }))).status, String(id)).toBe(400);
});

it("validation: callbacks, logout, launch url, name, booleans, unsupported flags", async () => {
  const bad: Record<string, unknown>[] = [
    { callbackURLs: [] }, { callbackURLs: ["http://evil.test/cb"] }, { callbackURLs: ["https://a.test/cb#frag"] }, { callbackURLs: "https://a.test" },
    { callbackURLs: Array.from({ length: 11 }, (_, i) => `https://a.test/${i}`) }, { callbackURLs: [CB, CB] }, { callbackURLs: [" " + CB] },
    { logoutCallbackURLs: ["javascript:alert(1)"] }, { launchURL: "javascript:alert(1)" }, { launchURL: "http://evil.test/" }, { launchURL: "https://a.test/" + "x".repeat(2048) },
    { name: "" }, { name: "x".repeat(65) }, { name: 5 }, { isPublic: "yes" }, { pkceEnabled: 1 }, { isGroupRestricted: "no" },
    { requiresReauthentication: true }, { requiresPushedAuthorizationRequests: true },
    { credentials: { federatedIdentities: [{ issuer: "https://x.test" }] } },
  ];
  for (const o of bad) {
    const res = await call("POST", "/oidc/clients", nc(o));
    expect(res.status, JSON.stringify(o).slice(0, 80)).toBe(400);
    expect(((await res.json()) as any).error).toEqual(expect.any(String));
  }
  expect((await env.DB.prepare("SELECT COUNT(*) AS n FROM clients").first<any>()).n).toBe(0);
  const ok = await call("POST", "/oidc/clients", nc({ launchURL: "http://localhost:3000/", callbackURLs: ["http://127.0.0.1:8080/cb"], logoutCallbackURLs: undefined, credentials: undefined }));
  expect(ok.status).toBe(201);
  expect(((await ok.json()) as any).launchURL).toBe("http://localhost:3000/");
});

it("list is paginated, GET unknown is 404, bad pagination 400", async () => {
  for (const n of ["b", "a", "c"]) await mk({ name: n });
  const r = (await (await call("GET", "/oidc/clients?pagination[limit]=2&pagination[page]=2")).json()) as any;
  expect(r.data.map((c: any) => c.name)).toEqual(["c"]);
  expect(r.pagination).toEqual({ totalPages: 2, currentPage: 2, itemsPerPage: 2, totalItems: 3 });
  expect(r.data[0]).toMatchObject({ allowedUserGroups: [], allowedUserGroupsCount: 0 });
  expect((await call("GET", "/oidc/clients/nope")).status).toBe(404);
  expect((await call("GET", "/oidc/clients?pagination[limit]=0")).status).toBe(400);
});

it("allowed groups: replace, unknown 400, DTO has group DTOs, restriction untouched, list shows them", async () => {
  const c = await mk({ isGroupRestricted: false });
  const g1 = await seedGroup("g1");
  const g2 = await seedGroup("g2");
  const res = await call("PUT", `/oidc/clients/${c.id}/allowed-user-groups`, { userGroupIds: [g1, g2, g1] });
  expect(res.status).toBe(200);
  const d = (await res.json()) as any;
  expect(d.allowedUserGroupsCount).toBe(2);
  expect(d.allowedUserGroups.map((g: any) => g.name)).toEqual(["g1", "g2"]);
  expect(d.allowedUserGroups[0]).toMatchObject({ id: g1, friendlyName: "g1", customClaims: [] });
  expect(d.isGroupRestricted).toBe(false);
  const listed = (await (await call("GET", "/oidc/clients")).json()) as any;
  expect(listed.data[0].allowedUserGroupsCount).toBe(2);
  expect((await call("PUT", `/oidc/clients/${c.id}/allowed-user-groups`, { userGroupIds: [g1, "nope"] })).status).toBe(400);
  expect((await call("PUT", `/oidc/clients/${c.id}/allowed-user-groups`, { userGroupIds: "x" })).status).toBe(400);
  expect((await call("PUT", "/oidc/clients/nope/allowed-user-groups", { userGroupIds: [] })).status).toBe(404);
  expect(((await (await call("GET", `/oidc/clients/${c.id}`)).json()) as any).allowedUserGroupsCount).toBe(2);
  const cleared = (await (await call("PUT", `/oidc/clients/${c.id}/allowed-user-groups`, { userGroupIds: [] })).json()) as any;
  expect(cleared.allowedUserGroups).toEqual([]);
});

it("allowed groups beyond 100 ids are chunked", async () => {
  const c = await mk();
  const ids: string[] = [];
  const stmts = [];
  for (let i = 0; i < 120; i++) {
    const id = `gid-${i}`;
    ids.push(id);
    stmts.push(env.DB.prepare("INSERT INTO groups (id, name, friendly_name, created_at) VALUES (?1, ?2, ?2, 1)").bind(id, `grp${i}`));
  }
  await env.DB.batch(stmts);
  const res = await call("PUT", `/oidc/clients/${c.id}/allowed-user-groups`, { userGroupIds: ids });
  expect(res.status).toBe(200);
  expect(((await res.json()) as any).allowedUserGroupsCount).toBe(120);
});

it("PUT replaces all fields, keeps id and secret", async () => {
  const c = await mk({ id: "keep", logoutCallbackURLs: ["https://app.test/bye"], launchURL: "https://app.test/" });
  const s = (await (await call("POST", "/oidc/clients/keep/secret", {})).json()) as any;
  const hash = await sha256(s.secret);
  const res = await call("PUT", "/oidc/clients/keep", nc({ id: "other", name: "Renamed", callbackURLs: ["https://b.test/cb"], pkceEnabled: false, isGroupRestricted: true }));
  expect(res.status).toBe(200);
  expect(await res.json()).toMatchObject({ id: "keep", name: "Renamed", callbackURLs: ["https://b.test/cb"], logoutCallbackURLs: [], launchURL: "", pkceEnabled: false, isGroupRestricted: true });
  expect((await env.DB.prepare("SELECT secret_hash FROM clients WHERE id = 'keep'").first<any>()).secret_hash).toBe(hash);
  expect((await call("PUT", "/oidc/clients/keep", nc({ callbackURLs: [] }))).status).toBe(400);
  expect((await call("PUT", "/oidc/clients/nope", nc())).status).toBe(404);
  expect(c.id).toBe("keep");
});

it("PUT to public clears the secret; secret endpoint then 400", async () => {
  const c = await mk();
  await call("POST", `/oidc/clients/${c.id}/secret`, {});
  expect((await env.DB.prepare("SELECT secret_hash FROM clients WHERE id = ?1").bind(c.id).first<any>()).secret_hash).not.toBe("");
  const res = await call("PUT", `/oidc/clients/${c.id}`, nc({ isPublic: true }));
  expect(((await res.json()) as any).isPublic).toBe(true);
  expect((await env.DB.prepare("SELECT secret_hash FROM clients WHERE id = ?1").bind(c.id).first<any>()).secret_hash).toBe("");
  const s = await call("POST", `/oidc/clients/${c.id}/secret`, {});
  expect(s.status).toBe(400);
  expect((await call("POST", `/oidc/clients/${(await mk({ isPublic: true })).id}/secret`, { secret: "x".repeat(30) })).status).toBe(400);
});

it("secret endpoint: generated, custom, validation, stored only as sha256, 404", async () => {
  const c = await mk();
  const gen = await call("POST", `/oidc/clients/${c.id}/secret`);
  expect(gen.status).toBe(200);
  const g = (await gen.json()) as any;
  expect(g).toEqual({ id: "", secret: expect.any(String) });
  expect(g.secret.length).toBeGreaterThanOrEqual(24);
  const custom = "a-Custom_Secret-0123456789ABCDEF!";
  const r = await call("POST", `/oidc/clients/${c.id}/secret`, { secret: custom });
  expect(await r.json()).toEqual({ id: "", secret: custom });
  const row = await env.DB.prepare("SELECT secret_hash FROM clients WHERE id = ?1").bind(c.id).first<any>();
  expect(row.secret_hash).toBe(await sha256(custom));
  expect(JSON.stringify(await (await call("GET", `/oidc/clients/${c.id}`)).json())).not.toContain(custom);
  for (const secret of ["short", "has space in it 0123456789abc", "x".repeat(257), "ünicode-secret-0123456789abcdef", "tab\tin-it-0123456789abcdefgh", 12345]) {
    expect((await call("POST", `/oidc/clients/${c.id}/secret`, { secret })).status, String(secret)).toBe(400);
  }
  expect((await env.DB.prepare("SELECT secret_hash FROM clients WHERE id = ?1").bind(c.id).first<any>()).secret_hash).toBe(await sha256(custom));
  expect((await call("POST", "/oidc/clients/nope/secret", {})).status).toBe(404);
});

it("delete removes client and its group links", async () => {
  const c = await mk();
  const g = await seedGroup("g");
  await call("PUT", `/oidc/clients/${c.id}/allowed-user-groups`, { userGroupIds: [g] });
  expect((await call("DELETE", `/oidc/clients/${c.id}`)).status).toBe(204);
  expect((await call("DELETE", `/oidc/clients/${c.id}`)).status).toBe(404);
  expect((await call("GET", `/oidc/clients/${c.id}`)).status).toBe(404);
  expect((await env.DB.prepare("SELECT COUNT(*) AS n FROM client_groups").first<any>()).n).toBe(0);
});

it("delete also removes the client's codes and access tokens", async () => {
  const c = await mk();
  const u = await seedUser({ username: "dl" });
  await env.DB.batch([
    env.DB.prepare("INSERT INTO access_tokens (token_hash, user_id, client_id, scope, expires_at) VALUES ('t1', ?1, ?2, 'openid', 9999999999), ('t2', ?1, 'other', 'openid', 9999999999)").bind(u, c.id),
    env.DB.prepare("INSERT INTO auth_codes (code_hash, client_id, user_id, redirect_uri, code_challenge, scope, auth_time, expires_at) VALUES ('c1', ?2, ?1, 'r', '', 'openid', 0, 9999999999), ('c2', 'other', ?1, 'r', '', 'openid', 0, 9999999999)").bind(u, c.id),
  ]);
  expect((await call("DELETE", `/oidc/clients/${c.id}`)).status).toBe(204);
  expect((await env.DB.prepare("SELECT COUNT(*) AS n FROM access_tokens WHERE client_id = ?1").bind(c.id).first<any>()).n).toBe(0);
  expect((await env.DB.prepare("SELECT COUNT(*) AS n FROM auth_codes WHERE client_id = ?1").bind(c.id).first<any>()).n).toBe(0);
  expect((await env.DB.prepare("SELECT COUNT(*) AS n FROM access_tokens").first<any>()).n).toBe(1);
  expect((await env.DB.prepare("SELECT COUNT(*) AS n FROM auth_codes").first<any>()).n).toBe(1);
});

it("end to end: no secret cannot authenticate, a set secret works at /token", async () => {
  const userId = await seedUser({ username: "ann", email: "ann@x.test", first_name: "Ann", last_name: "Lee" });
  const cookie = await signedInCookie(userId);
  const c = await mk();
  const verifier = "v".repeat(43);
  const chal = b64url(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)));
  const code = async () => {
    const q = new URLSearchParams({ response_type: "code", client_id: c.id, redirect_uri: CB, scope: "openid", code_challenge: chal, code_challenge_method: "S256", state: "s", nonce: "n" });
    const res = await SELF.fetch(`${O}/authorize?${q}`, { redirect: "manual", headers: { cookie } });
    return new URL(res.headers.get("location")!).searchParams.get("code")!;
  };
  const tok = (code: string, secret: string) =>
    SELF.fetch(`${O}/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", authorization: "Basic " + btoa(`${encodeURIComponent(c.id)}:${encodeURIComponent(secret)}`) },
      body: new URLSearchParams({ grant_type: "authorization_code", code, redirect_uri: CB, code_verifier: verifier }),
    });
  expect((await tok(await code(), "")).status).toBe(401);
  expect((await tok(await code(), "anything-at-all-0123456789")).status).toBe(401);
  const { secret } = (await (await call("POST", `/oidc/clients/${c.id}/secret`, { secret: "my-own-secret-0123456789abc" })).json()) as any;
  expect((await tok(await code(), "wrong-secret-0123456789abcdef")).status).toBe(401);
  expect((await tok(await code(), secret)).status).toBe(200);
});

it("allowed groups plus restriction gate /authorize", async () => {
  const userId = await seedUser({ username: "ann" });
  const g = await seedGroup("team");
  const c = await mk({ isGroupRestricted: true });
  await call("PUT", `/oidc/clients/${c.id}/allowed-user-groups`, { userGroupIds: [g] });
  const cookie = await signedInCookie(userId);
  const q = new URLSearchParams({ response_type: "code", client_id: c.id, redirect_uri: CB, scope: "openid", code_challenge: "x".repeat(43), code_challenge_method: "S256" });
  expect((await SELF.fetch(`${O}/authorize?${q}`, { redirect: "manual", headers: { cookie } })).status).toBe(403);
  await addMember(g, userId);
  expect((await SELF.fetch(`${O}/authorize?${q}`, { redirect: "manual", headers: { cookie } })).status).toBe(302);
});
