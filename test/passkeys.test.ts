import { env as rawEnv, SELF } from "cloudflare:test";
import { beforeEach, expect, it } from "vitest";
import type { Env } from "../src/env";
import { createSession, getSession } from "../src/session";
import { b64url, now } from "../src/util";
import { SoftAuthenticator } from "./authenticator";

const env = rawEnv as unknown as Env;
const O = "https://id.test";
const U1 = "11111111-1111-4111-8111-111111111111";
const U2 = "22222222-2222-4222-8222-222222222222";

const seed = (id: string, disabled: number | null = null) =>
  env.DB.prepare("INSERT INTO users (id, username, first_name, disabled_at, created_at, updated_at) VALUES (?1, ?1, 'F', ?2, 0, 0)").bind(id, disabled).run();

const post = (path: string, body: unknown, o: { cookie?: string; origin?: string | null; raw?: string } = {}) =>
  SELF.fetch(O + path, {
    method: "POST",
    headers: { "content-type": "application/json", ...(o.origin === null ? {} : { origin: o.origin ?? O }), ...(o.cookie ? { cookie: o.cookie.split(";")[0] } : {}) },
    body: o.raw ?? JSON.stringify(body),
  });

async function register(userId: string, auth = new SoftAuthenticator("id.test", O), name?: string) {
  const cookie = await createSession(env, userId, false);
  const opts = (await (await post("/webauthn/register/options", {}, { cookie })).json()) as any;
  const response = await auth.register(opts.options);
  const res = await post("/webauthn/register/verify", { challengeId: opts.challengeId, response, name }, { cookie });
  return { auth, res, cookie, opts };
}

async function login(auth: SoftAuthenticator, cookie?: string) {
  const opts = (await (await post("/webauthn/login/options", {})).json()) as any;
  const response = await auth.login(opts.options);
  return { opts, response, res: await post("/webauthn/login/verify", { challengeId: opts.challengeId, response }, { cookie }) };
}

it("register options fall back to Tessera ID when RP_NAME is empty", async () => {
  const { default: worker } = await import("../src/index");
  const cookie = await createSession(env, U1, false);
  const res = await worker.fetch(
    new Request(O + "/webauthn/register/options", { method: "POST", headers: { "content-type": "application/json", origin: O, cookie: cookie.split(";")[0] }, body: "{}" }),
    { ...env, RP_NAME: "  " } as Env,
    { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext,
  );
  expect(((await res.json()) as any).options.rp.name).toBe("Tessera ID");
});

beforeEach(async () => {
  await env.DB.batch(["sessions", "webauthn_challenges", "credentials", "users"].map((t) => env.DB.prepare(`DELETE FROM ${t}`)));
  await seed(U1);
});

it("registers then signs in, setting a passkey session cookie and updating the counter", async () => {
  const { auth, res } = await register(U1, undefined, "  My key  ");
  expect(res.status).toBe(200);
  const cred = await env.DB.prepare("SELECT * FROM credentials").first<any>();
  expect(cred.id).toBe(auth.id);
  expect(cred.user_id).toBe(U1);
  expect(cred.name).toBe("My key");
  expect(JSON.parse(cred.transports)).toEqual(["internal"]);
  const { opts, res: lr } = await login(auth);
  expect(opts.options.allowCredentials ?? []).toEqual([]);
  expect(lr.status).toBe(200);
  expect(await lr.json()).toEqual({ ok: true });
  const sc = lr.headers.get("set-cookie")!;
  expect(sc).toContain("__Host-tessera_session=");
  const s = await env.DB.prepare("SELECT passkey_at FROM sessions WHERE user_id = ?1 AND passkey_at IS NOT NULL").bind(U1).first();
  expect(s).not.toBeNull();
  const after = await env.DB.prepare("SELECT sign_count, last_used_at FROM credentials").first<any>();
  expect(after.sign_count).toBe(1);
  expect(after.last_used_at).not.toBeNull();
});

it("register options exclude existing credentials and use the user id bytes", async () => {
  const { auth, opts } = await register(U1);
  expect(b64url(new TextEncoder().encode(U1))).toBe(opts.options.user.id);
  const cookie = await createSession(env, U1, false);
  const again = (await (await post("/webauthn/register/options", {}, { cookie })).json()) as any;
  expect(again.options.excludeCredentials.map((c: any) => c.id)).toEqual([auth.id]);
  expect(again.options.user.name).toBe(U1);
});

it("default name is Passkey and long names are cut to 64", async () => {
  await register(U1);
  expect((await env.DB.prepare("SELECT name FROM credentials").first<any>()).name).toBe("Passkey");
  await register(U1, new SoftAuthenticator("id.test", O), "x".repeat(100));
  expect((await env.DB.prepare("SELECT name FROM credentials WHERE name != 'Passkey'").first<any>()).name).toHaveLength(64);
});

it("passkey login rotates a pre-existing session", async () => {
  const { auth } = await register(U1);
  const old = await createSession(env, U1, false);
  const { res } = await login(auth, old);
  expect(res.status).toBe(200);
  const fresh = res.headers.get("set-cookie")!;
  expect(fresh.split(";")[0]).not.toBe(old.split(";")[0]);
  const check = (c: string) => getSession(env, new Request(O, { headers: { cookie: c.split(";")[0] } }));
  expect(await check(old)).toBeNull();
  expect((await check(fresh))?.passkey_at).not.toBeNull();
});

it("stores only known transports, deduplicated", async () => {
  const cookie = await createSession(env, U1, false);
  const opts = (await (await post("/webauthn/register/options", {}, { cookie })).json()) as any;
  const response = await new SoftAuthenticator("id.test", O).register(opts.options);
  response.response.transports = ["usb", "usb", "evil", 5, "hybrid", { a: 1 }] as any;
  expect((await post("/webauthn/register/verify", { challengeId: opts.challengeId, response }, { cookie })).status).toBe(200);
  expect(JSON.parse((await env.DB.prepare("SELECT transports FROM credentials").first<any>()).transports)).toEqual(["usb", "hybrid"]);
});

// The race itself cannot be interleaved inside one request in a test. RAISE(IGNORE) makes the guarded
// UPDATE change 0 rows, which is what a lost race looks like; the sign-in must then fail.
it("fails the sign-in when the sign_count update changes no row", async () => {
  const { auth } = await register(U1);
  await env.DB.exec("CREATE TRIGGER lost_race BEFORE UPDATE ON credentials BEGIN SELECT RAISE(IGNORE); END");
  try {
    await failed((await login(auth)).res);
  } finally {
    await env.DB.exec("DROP TRIGGER lost_race");
  }
  expect((await login(auth)).res.status).toBe(200);
});

const failed = async (r: Response) => {
  expect(r.status).toBe(400);
  expect(await r.json()).toEqual({ error: "Sign-in failed" });
};

it("rejects a reused challenge (counter stays 0, so only challenge consumption can reject)", async () => {
  const { auth } = await register(U1);
  auth.step = 0;
  const { opts, response, res } = await login(auth);
  expect(res.status).toBe(200);
  await failed(await post("/webauthn/login/verify", { challengeId: opts.challengeId, response }));
});

it("rejects a register-purpose challenge used for login", async () => {
  const { auth, cookie } = await register(U1);
  auth.step = 0;
  // Fresh, unverified register challenge.
  const reg = (await (await post("/webauthn/register/options", {}, { cookie })).json()) as any;
  const response = await auth.login({ challenge: reg.options.challenge, rpId: "id.test" } as any);
  await failed(await post("/webauthn/login/verify", { challengeId: reg.challengeId, response }));
});

it("rejects an expired challenge", async () => {
  const { auth } = await register(U1);
  const opts = (await (await post("/webauthn/login/options", {})).json()) as any;
  await env.DB.prepare("UPDATE webauthn_challenges SET expires_at = ?1").bind(now() - 1).run();
  const response = await auth.login(opts.options);
  await failed(await post("/webauthn/login/verify", { challengeId: opts.challengeId, response }));
});

it("rejects a wrong origin and a wrong RP ID", async () => {
  const { auth } = await register(U1);
  await failed((await login(auth.withOrigin("https://evil.test"))).res);
  await failed((await login(auth.withRpId("evil.test"))).res);
});

it("rejects a credential of a disabled user", async () => {
  const { auth } = await register(U1);
  await env.DB.prepare("UPDATE users SET disabled_at = 1").run();
  await failed((await login(auth)).res);
});

it("rejects a user handle that differs from the owner id, or a missing one", async () => {
  const { auth } = await register(U1);
  await seed(U2);
  auth.userHandle = b64url(new TextEncoder().encode(U2));
  await failed((await login(auth)).res);
  auth.userHandle = "";
  await failed((await login(auth)).res);
});

it("rejects a counter that goes backwards from non-zero", async () => {
  const { auth } = await register(U1);
  auth.step = 0;
  auth.counter = 5;
  expect((await login(auth)).res.status).toBe(200);
  auth.counter = 3;
  await failed((await login(auth)).res);
  auth.counter = 5;
  await failed((await login(auth)).res);
});

it("accepts counter 0 repeatedly", async () => {
  const { auth } = await register(U1);
  auth.step = 0;
  for (let i = 0; i < 3; i++) expect((await login(auth)).res.status).toBe(200);
});

it("accepts assertions with BE/BS flags set", async () => {
  const { auth } = await register(U1);
  auth.be = true;
  auth.bs = true;
  expect((await login(auth)).res.status).toBe(200);
});

it("register fails without a session, with a foreign challenge or a duplicate credential", async () => {
  expect((await post("/webauthn/register/options", {})).status).toBe(401);
  expect((await post("/webauthn/register/verify", { challengeId: "x", response: {} })).status).toBe(401);
  const { auth } = await register(U1);
  // Same credential id again, even with a valid challenge.
  await seed(U2);
  const cookie = await createSession(env, U2, false);
  const opts = (await (await post("/webauthn/register/options", {}, { cookie })).json()) as any;
  const response = await auth.register(opts.options);
  const dup = await post("/webauthn/register/verify", { challengeId: opts.challengeId, response }, { cookie });
  expect(dup.status).toBe(400);
  expect(await dup.json()).toEqual({ error: "Could not add passkey" });
  // Challenge issued to U2 cannot be used by U1.
  const c1 = await createSession(env, U1, false);
  const o2 = (await (await post("/webauthn/register/options", {}, { cookie })).json()) as any;
  const r2 = await new SoftAuthenticator("id.test", O).register(o2.options);
  expect((await post("/webauthn/register/verify", { challengeId: o2.challengeId, response: r2 }, { cookie: c1 })).status).toBe(400);
});

it("requires a same-origin Origin header on all four routes", async () => {
  for (const p of ["/webauthn/login/options", "/webauthn/login/verify", "/webauthn/register/options", "/webauthn/register/verify"]) {
    expect((await post(p, {}, { origin: null })).status).toBe(403);
    expect((await post(p, {}, { origin: "https://evil.test" })).status).toBe(403);
  }
});

it("rejects oversized and malformed JSON bodies", async () => {
  expect((await post("/webauthn/login/verify", null, { raw: "{" })).status).toBe(400);
  expect((await post("/webauthn/login/verify", null, { raw: JSON.stringify({ a: "x".repeat(70000) }) })).status).toBe(413);
  await failed(await post("/webauthn/login/verify", [1]));
});

it("refuses register options when the user already has 20 passkeys", async () => {
  for (let i = 0; i < 20; i++) await env.DB.prepare("INSERT INTO credentials (id, user_id, public_key, name, created_at) VALUES (?1, ?2, x'00', 'k', 1)").bind("k" + i, U1).run();
  const cookie = await createSession(env, U1, false);
  const res = await post("/webauthn/register/options", {}, { cookie });
  expect(res.status).toBe(400);
  expect(await res.json()).toEqual({ error: "You can have at most 20 passkeys." });
});

it("registering a passkey ends the scoped-key invitee status", async () => {
  await env.DB.prepare("UPDATE users SET created_by_scoped_key = 1 WHERE id = ?1").bind(U1).run();
  const { res } = await register(U1);
  expect(res.status).toBe(200);
  const u = await env.DB.prepare("SELECT created_by_scoped_key AS f FROM users WHERE id = ?1").bind(U1).first<{ f: number }>();
  expect(u!.f).toBe(0);
});
