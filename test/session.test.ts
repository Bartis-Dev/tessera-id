import { env as rawEnv } from "cloudflare:test";
import { beforeEach, expect, it } from "vitest";
import type { Env } from "../src/env";
import { createSession, destroySession, getSession, markPasskey, requireAdmin, sameOrigin } from "../src/session";
import { now } from "../src/util";

const env = rawEnv as unknown as Env;

const seed = (id: string, admin = 0, disabled: number | null = null) =>
  env.DB.prepare("INSERT INTO users (id, username, first_name, is_admin, disabled_at, created_at, updated_at) VALUES (?1, ?1, 'F', ?2, ?3, 0, 0)")
    .bind(id, admin, disabled).run();

const reqWith = (cookie: string, url = "https://id.test/admin?x=1", init: RequestInit = {}) =>
  new Request(url, { ...init, headers: { cookie: cookie.split(";")[0], ...(init.headers as object) } });

beforeEach(async () => {
  await env.DB.batch([env.DB.prepare("DELETE FROM sessions"), env.DB.prepare("DELETE FROM users")]);
});

it("sets a hardened cookie and stores only the hash", async () => {
  await seed("u1");
  const c = await createSession(env, "u1", true);
  expect(c).toContain("__Host-idp_session=");
  for (const a of ["HttpOnly", "Secure", "SameSite=Lax", "Path=/", "Max-Age=604800"]) expect(c).toContain(a);
  const raw = c.split(";")[0].split("=")[1];
  const rows = await env.DB.prepare("SELECT * FROM sessions").all();
  expect(rows.results).toHaveLength(1);
  expect(JSON.stringify(rows.results)).not.toContain(raw);
  const s = await getSession(env, reqWith(c));
  expect(s?.user.id).toBe("u1");
  expect(s?.passkey_at).not.toBeNull();
});

it("returns null for missing, malformed, expired and disabled", async () => {
  await seed("u1");
  expect(await getSession(env, new Request("https://id.test/"))).toBeNull();
  expect(await getSession(env, new Request("https://id.test/", { headers: { cookie: "junk; a=; __Host-idp_session=nope" } }))).toBeNull();
  const c = await createSession(env, "u1", false);
  await env.DB.prepare("UPDATE sessions SET expires_at = ?1").bind(now() - 1).run();
  expect(await getSession(env, reqWith(c))).toBeNull();
  await seed("u2", 0, 5);
  const c2 = await createSession(env, "u2", false);
  expect(await getSession(env, reqWith(c2))).toBeNull();
});

it("markPasskey sets passkey_at and destroySession deletes", async () => {
  await seed("u1");
  const c = await createSession(env, "u1", false);
  const s = (await getSession(env, reqWith(c)))!;
  expect(s.passkey_at).toBeNull();
  await markPasskey(env, s.id_hash);
  expect((await getSession(env, reqWith(c)))!.passkey_at).not.toBeNull();
  const clear = await destroySession(env, reqWith(c));
  expect(clear).toContain("__Host-idp_session=;");
  expect(clear).toContain("Max-Age=0");
  expect(await getSession(env, reqWith(c))).toBeNull();
});

it("sameOrigin requires Origin equal to ORIGIN", () => {
  const r = (o?: string) => new Request("https://id.test/", { method: "POST", headers: o === undefined ? {} : { origin: o } });
  expect(sameOrigin(r(), env)).toBe(false);
  expect(sameOrigin(r("https://evil.test"), env)).toBe(false);
  expect(sameOrigin(r("null"), env)).toBe(false);
  expect(sameOrigin(r("https://id.test"), env)).toBe(true);
});

it("requireAdmin redirects on no session, stale or missing passkey, 403 for non-admin, user for fresh admin", async () => {
  await seed("a", 1);
  await seed("n", 0);
  const loc = "/signin?return=" + encodeURIComponent("/admin?x=1");
  const none = (await requireAdmin(env, new Request("https://id.test/admin?x=1"))) as Response;
  expect(none.status).toBe(302);
  expect(none.headers.get("location")).toBe(loc);

  const link = await createSession(env, "a", false);
  const r1 = (await requireAdmin(env, reqWith(link))) as Response;
  expect(r1.headers.get("location")).toBe(loc);

  const c = await createSession(env, "a", true);
  await env.DB.prepare("UPDATE sessions SET passkey_at = ?1").bind(now() - 901).run();
  const r2 = (await requireAdmin(env, reqWith(c))) as Response;
  expect(r2.headers.get("location")).toBe(loc);
  await env.DB.prepare("UPDATE sessions SET passkey_at = ?1").bind(now() - 800).run();
  const u = await requireAdmin(env, reqWith(c));
  expect((u as { id: string }).id).toBe("a");

  const cn = await createSession(env, "n", true);
  const r3 = (await requireAdmin(env, reqWith(cn))) as Response;
  expect(r3.status).toBe(403);
  expect(await r3.text()).toContain("You do not have access to the admin area.");
});
