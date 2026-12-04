import { env as rawEnv } from "cloudflare:test";
import { beforeEach, expect, it } from "vitest";
import worker from "../src/index";
import type { Env } from "../src/env";
import { createLoginLink } from "../src/links";
import { seedUser } from "./fixtures";

const env = rawEnv as unknown as Env;
const O = "https://id.test";
const TOKEN = "test-setup-token-0123456789";
const ctx = { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext;
const withToken = { ...env, SETUP_TOKEN: TOKEN } as Env;

beforeEach(async () => {
  await env.DB.batch(["login_links", "sessions", "group_members", "groups", "credentials", "api_keys", "users"].map((t) => env.DB.prepare(`DELETE FROM ${t}`)));
});

const get = (e: Env = withToken) => worker.fetch(new Request(O + "/setup", { redirect: "manual" }), e, ctx);
const post = (fields: Record<string, string>, o: { origin?: string | null; env?: Env } = {}) =>
  worker.fetch(
    new Request(O + "/setup", {
      method: "POST",
      redirect: "manual",
      headers: { "content-type": "application/x-www-form-urlencoded", ...(o.origin === null ? {} : { origin: o.origin ?? O }) },
      body: new URLSearchParams(fields),
    }),
    o.env ?? withToken,
    ctx,
  );
const count = async () => (await env.DB.prepare("SELECT COUNT(*) AS n FROM users").first<{ n: number }>())!.n;
const good = { token: TOKEN, username: "root", email: "root@example.com", first_name: "Ro", last_name: "Ot" };

it("is 404 for GET and POST once a user exists, even with the right token", async () => {
  await seedUser({ username: "ann" });
  expect((await get()).status).toBe(404);
  expect((await post(good)).status).toBe(404);
  expect(await count()).toBe(1);
});

it("shows the locked page without a token and refuses POST", async () => {
  for (const e of [env, { ...env, SETUP_TOKEN: "" } as Env]) {
    const res = await get(e);
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store");
    const text = await res.text();
    expect(text).toContain("Setup is locked");
    expect(text).toContain("npx wrangler secret put SETUP_TOKEN");
    expect((await post(good, { env: e })).status).toBe(403);
  }
  expect(await count()).toBe(0);
});

it("treats a token shorter than 20 characters as unset", async () => {
  const short = { ...env, SETUP_TOKEN: "  short-token  " } as Env;
  const res = await get(short);
  const text = await res.text();
  expect(text).toContain("Setup is locked");
  expect(text).toContain("at least 20 characters");
  expect((await post({ ...good, token: "short-token" }, { env: short })).status).toBe(403);
  expect(await count()).toBe(0);
});

it("shows the form when the token is set", async () => {
  const res = await get();
  expect(res.status).toBe(200);
  expect(res.headers.get("cache-control")).toBe("no-store");
  const text = await res.text();
  expect(text).toContain('type="password" name="token"');
  for (const n of ["token", "username", "email", "first_name", "last_name"]) expect(text).toContain(`name="${n}"`);
});

it("rejects a wrong token and a cross-origin POST without creating a user", async () => {
  const bad = await post({ ...good, token: "nope" });
  expect(bad.status).toBe(403);
  expect(await bad.text()).toContain("Invalid setup token.");
  expect((await post(good, { origin: "https://evil.test" })).status).toBe(403);
  expect((await post(good, { origin: null })).status).toBe(403);
  expect(await count()).toBe(0);
});

it("answers 429 when the rate limit denies", async () => {
  const deny = { limit: async () => ({ success: false }) } as unknown as RateLimit;
  const res = await post(good, { env: { ...withToken, AUTH_LIMIT: deny } as Env });
  expect(res.status).toBe(429);
  expect(await count()).toBe(0);
});

it("validates fields", async () => {
  expect((await post({ ...good, username: "bad name!" })).status).toBe(400);
  expect((await post({ ...good, email: "nope" })).status).toBe(400);
  expect((await post({ ...good, first_name: "x".repeat(101) })).status).toBe(400);
  expect(await count()).toBe(0);
});

it("creates exactly one admin with a session and closes itself", async () => {
  const res = await post({ token: TOKEN, username: "root" });
  expect(res.status).toBe(303);
  expect(res.headers.get("location")).toBe("/account?new=1");
  expect(res.headers.get("set-cookie")).toMatch(/^__Host-tessera_session=.+/);
  const u = await env.DB.prepare("SELECT username, is_admin, email FROM users").all<{ username: string; is_admin: number; email: string | null }>();
  expect(u.results).toEqual([{ username: "root", is_admin: 1, email: null }]);
  expect((await env.DB.prepare("SELECT COUNT(*) AS n FROM sessions").first<{ n: number }>())!.n).toBe(1);
  expect((await post({ ...good, username: "second" })).status).toBe(404);
  expect(await count()).toBe(1);
});

it("trims the submitted token", async () => {
  expect((await post({ token: ` ${TOKEN} `, username: "root" })).status).toBe(303);
});

it("lets exactly one of two concurrent setups win", async () => {
  const rs = await Promise.all([post({ token: TOKEN, username: "a" }), post({ token: TOKEN, username: "b" })]);
  expect(rs.map((r) => r.status).sort()).toEqual([303, 404]);
  expect(await count()).toBe(1);
  expect((await env.DB.prepare("SELECT COUNT(*) AS n FROM sessions").first<{ n: number }>())!.n).toBe(1);
});

it("does not leak a login link or session on the race loser", async () => {
  await seedUser({ username: "ann" });
  await createLoginLink(env, (await env.DB.prepare("SELECT id FROM users").first<{ id: string }>())!.id, 60);
  expect((await post(good)).status).toBe(404);
  expect((await env.DB.prepare("SELECT COUNT(*) AS n FROM sessions").first<{ n: number }>())!.n).toBe(0);
});
