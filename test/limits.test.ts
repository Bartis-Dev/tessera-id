import { env as rawEnv } from "cloudflare:test";
import { expect, it } from "vitest";
import worker from "../src/index";
import type { Env } from "../src/env";
import { newId, now } from "../src/util";
import { seedApiKey, seedUser } from "./fixtures";

const env = rawEnv as unknown as Env;
const O = "https://id.test";
const deny = { limit: async () => ({ success: false }) } as unknown as RateLimit;
const denied = { ...env, AUTH_LIMIT: deny, API_LIMIT: deny } as Env;
const ctx = { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext;
const TEXT = "Too many attempts, try again in a minute.";

const post = (path: string, headers: Record<string, string> = {}) =>
  worker.fetch(new Request(O + path, { method: "POST", headers: { origin: O, "content-type": "application/json", ...headers }, body: "{}" }), denied, ctx);

it("answers 429 JSON on the passkey routes", async () => {
  for (const p of ["/webauthn/login/options", "/webauthn/login/verify", "/webauthn/register/options", "/webauthn/register/verify"]) {
    const res = await post(p);
    expect(res.status, p).toBe(429);
    expect(await res.json()).toEqual({ error: TEXT });
  }
});

it("answers 429 on /token with no-store", async () => {
  const res = await post("/token", { "content-type": "application/x-www-form-urlencoded" });
  expect(res.status).toBe(429);
  expect(res.headers.get("cache-control")).toBe("no-store");
  expect(await res.json()).toEqual({ error: "invalid_request", error_description: TEXT });
});

it("answers 429 HTML on POST /lc/:token", async () => {
  const res = await post("/lc/abc");
  expect(res.status).toBe(429);
  expect(await res.text()).toContain(TEXT);
});

it("answers 429 on /api when API_LIMIT denies", async () => {
  const key = await seedApiKey();
  const res = await worker.fetch(new Request(O + "/api/users", { headers: { "x-api-key": key } }), denied, ctx);
  expect(res.status).toBe(429);
  expect(await res.json()).toEqual({ error: "rate limited" });
});

it("scheduled deletes only expired rows", async () => {
  const uid = await seedUser({ username: "cron" });
  const n = now();
  const ins: [string, string, unknown[]][] = [
    ["webauthn_challenges", "(id, challenge, purpose, expires_at) VALUES (?1, 'c', 'login', ?2)", []],
    ["auth_codes", "(code_hash, client_id, user_id, redirect_uri, code_challenge, scope, auth_time, expires_at) VALUES (?1, 'c', ?3, 'r', 'x', 's', 0, ?2)", [uid]],
    ["sessions", "(id_hash, user_id, created_at, expires_at) VALUES (?1, ?3, 0, ?2)", [uid]],
    ["login_links", "(token_hash, user_id, expires_at) VALUES (?1, ?3, ?2)", [uid]],
    ["access_tokens", "(token_hash, user_id, client_id, scope, expires_at) VALUES (?1, ?3, 'c', 's', ?2)", [uid]],
  ];
  const stmts = [];
  for (const [t, cols, extra] of ins)
    for (const [id, exp] of [["old-" + newId(), n - 1], ["now-" + newId(), n], ["live-" + newId(), n + 3600]] as const)
      stmts.push(env.DB.prepare(`INSERT INTO ${t} ${cols}`).bind(id, exp, ...extra));
  await env.DB.batch(stmts);

  await worker.scheduled!({} as ScheduledController, env);

  for (const [t] of ins) {
    const { results } = await env.DB.prepare(`SELECT ${t === "webauthn_challenges" ? "id" : t === "sessions" ? "id_hash" : t === "auth_codes" ? "code_hash" : "token_hash"} AS k FROM ${t}`).all<{ k: string }>();
    const keys = results.map((r) => r.k);
    expect(keys.filter((k) => k.startsWith("old-")) .length, t).toBe(0);
    expect(keys.filter((k) => k.startsWith("now-")).length, t).toBe(0);
    expect(keys.filter((k) => k.startsWith("live-")).length, t).toBe(1);
  }
});
