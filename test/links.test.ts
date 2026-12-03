import { env as rawEnv, SELF } from "cloudflare:test";
import { beforeEach, expect, it } from "vitest";
import type { Env } from "../src/env";
import { createLoginLink } from "../src/links";
import { requireAdmin } from "../src/session";
import { now, sha256 } from "../src/util";
import { addMember, seedGroup, seedUser } from "./fixtures";

const env = rawEnv as unknown as Env;
const O = "https://id.test";
const INVALID = "This link is invalid or has expired.";

beforeEach(async () => {
  await env.DB.batch(["login_links", "sessions", "group_members", "groups", "credentials", "api_keys", "users"].map((t) => env.DB.prepare(`DELETE FROM ${t}`)));
});

const get = (path: string, cookie?: string) => SELF.fetch(O + path, { redirect: "manual", headers: cookie ? { cookie } : {} });
const post = (path: string, o: { origin?: string | null; cookie?: string } = {}) =>
  SELF.fetch(O + path, {
    method: "POST",
    redirect: "manual",
    headers: { ...(o.origin === null ? {} : { origin: o.origin ?? O }), ...(o.cookie ? { cookie: o.cookie } : {}) },
  });

it("GET shows the confirm page without consuming; POST consumes once", async () => {
  const uid = await seedUser({ username: "ann" });
  const token = await createLoginLink(env, uid, 600);
  for (let i = 0; i < 2; i++) {
    const res = await get(`/lc/${token}`);
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store");
    const text = await res.text();
    expect(text).toContain("Continue to sign in");
    expect(text).toContain("This link signs you in once. You will be asked to add a passkey.");
    expect(text).toContain(`action="/lc/${token}"`);
  }
  const ok = await post(`/lc/${token}`);
  expect(ok.status).toBe(303);
  expect(ok.headers.get("location")).toBe("/account?new=1");
  const cookie = ok.headers.getSetCookie().at(-1)!.split(";")[0];
  expect(cookie).toMatch(/^__Host-tessera_session=.+/);
  const row = await env.DB.prepare("SELECT passkey_at FROM sessions WHERE user_id = ?1").bind(uid).first<{ passkey_at: number | null }>();
  expect(row!.passkey_at).toBeNull();
  const account = await get("/account?new=1", cookie);
  expect(account.status).toBe(200);
  expect(await account.text()).toContain("Add a passkey now");

  const again = await post(`/lc/${token}`);
  expect(again.status).toBe(400);
  expect(await again.text()).toContain(INVALID);
  const gone = await get(`/lc/${token}`);
  expect(gone.status).toBe(400);
  expect(await gone.text()).toContain(INVALID);
});

it("a link session is not admin-fresh (/admin does not exist yet, so requireAdmin is checked directly)", async () => {
  const uid = await seedUser({ username: "root", is_admin: true });
  const token = await createLoginLink(env, uid, 600);
  const cookie = (await post(`/lc/${token}`)).headers.getSetCookie().at(-1)!.split(";")[0];
  const res = await requireAdmin(env, new Request(O + "/admin", { headers: { cookie } }));
  expect(res).toBeInstanceOf(Response);
  expect((res as Response).status).toBe(302);
  expect((res as Response).headers.get("location")).toMatch(/^\/signin/);
});

it("expired, unknown and disabled-user links give the same error", async () => {
  const uid = await seedUser({ username: "bob" });
  const token = await createLoginLink(env, uid, 600);
  await env.DB.prepare("UPDATE login_links SET expires_at = ?1").bind(now() - 1).run();
  for (const t of [token, "nope"]) {
    for (const res of [await get(`/lc/${t}`), await post(`/lc/${t}`)]) {
      expect(res.status).toBe(400);
      expect(await res.text()).toContain(INVALID);
    }
  }
  const t2 = await createLoginLink(env, uid, 600);
  await env.DB.prepare("UPDATE users SET disabled_at = 1").run();
  const res = await post(`/lc/${t2}`);
  expect(res.status).toBe(400);
  expect(await res.text()).toContain(INVALID);
  expect((await get(`/lc/${t2}`)).status).toBe(400);
});

it("POST needs the same origin and leaves the link usable", async () => {
  const uid = await seedUser({ username: "cy" });
  const token = await createLoginLink(env, uid, 600);
  expect((await post(`/lc/${token}`, { origin: "https://evil.test" })).status).toBe(403);
  expect((await post(`/lc/${token}`, { origin: null })).status).toBe(403);
  expect((await post(`/lc/${token}`)).status).toBe(303);
});

it("POST replaces an existing session of the request", async () => {
  const uid = await seedUser({ username: "di" });
  const first = (await post(`/lc/${await createLoginLink(env, uid, 600)}`)).headers.getSetCookie().at(-1)!.split(";")[0];
  await post(`/lc/${await createLoginLink(env, uid, 600)}`, { cookie: first });
  const old = await env.DB.prepare("SELECT 1 FROM sessions WHERE id_hash = ?1").bind(await sha256(first.split("=")[1])).first();
  expect(old).toBeNull();
});

it("stores only the hash and rejects bad ttls", async () => {
  const uid = await seedUser({ username: "ed" });
  const token = await createLoginLink(env, uid, 60);
  expect(await env.DB.prepare("SELECT 1 FROM login_links WHERE token_hash = ?1").bind(await sha256(token)).first()).not.toBeNull();
  for (const ttl of [0, -1, 2678401, 1.5, NaN]) await expect(createLoginLink(env, uid, ttl)).rejects.toThrow(RangeError);
  await expect(createLoginLink(env, uid, 2678400)).resolves.toBeTypeOf("string");
});

describe_scoped();

function describe_scoped() {
  const setup = async () => {
    const keyHash = await sha256("k-" + Math.random());
    await env.DB.prepare("INSERT INTO api_keys (key_hash, name, created_at, role) VALUES (?1, 'k', 1, 'scoped')").bind(keyHash).run();
    const uid = await seedUser({ username: "inv", scoped: true });
    const token = await createLoginLink(env, uid, 600, keyHash);
    return { keyHash, uid, token };
  };
  const burned = async (token: string) => !(await env.DB.prepare("SELECT 1 FROM login_links WHERE token_hash = ?1").bind(await sha256(token)).first());
  const cases: [string, (c: { keyHash: string; uid: string }) => Promise<unknown>][] = [
    ["key revoked", (c) => env.DB.prepare("DELETE FROM api_keys WHERE key_hash = ?1").bind(c.keyHash).run()],
    ["user registered a passkey", (c) => env.DB.prepare("INSERT INTO credentials (id, user_id, public_key, name, created_at) VALUES ('c1', ?1, x'00', 'p', 1)").bind(c.uid).run()],
    ["user is no longer flagged as created by a scoped key", (c) => env.DB.prepare("UPDATE users SET created_by_scoped_key = 0 WHERE id = ?1").bind(c.uid).run()],
    ["user became admin", (c) => env.DB.prepare("UPDATE users SET is_admin = 1 WHERE id = ?1").bind(c.uid).run()],
    ["user joined a group outside API_GROUPS", async (c) => {
      const g = await seedGroup("labextend");
      await addMember(g, c.uid);
    }],
  ];
  for (const [name, mutate] of cases) {
    it(`scoped-key link is refused and burned when: ${name}`, async () => {
      const c = await setup();
      await mutate(c);
      const g = await get(`/lc/${c.token}`);
      expect(g.status).toBe(400);
      expect(await g.text()).toContain(INVALID);
      const p = await post(`/lc/${c.token}`);
      expect(p.status).toBe(400);
      expect(await p.text()).toContain(INVALID);
      expect(p.headers.getSetCookie().join()).not.toContain("tessera_session=.");
      expect(await env.DB.prepare("SELECT COUNT(*) AS n FROM sessions WHERE user_id = ?1").bind(c.uid).first()).toEqual({ n: 0 });
      expect(await burned(c.token)).toBe(true);
    });
  }

  it("admin-key link is refused and burned once its key is revoked", async () => {
    const keyHash = await sha256("adm-" + Math.random());
    await env.DB.prepare("INSERT INTO api_keys (key_hash, name, created_at, role) VALUES (?1, 'a', 1, 'admin')").bind(keyHash).run();
    const uid = await seedUser({ username: "own", is_admin: true });
    const live = await createLoginLink(env, uid, 600, keyHash);
    expect((await get(`/lc/${live}`)).status).toBe(200);
    await env.DB.prepare("DELETE FROM api_keys WHERE key_hash = ?1").bind(keyHash).run();
    const g = await get(`/lc/${live}`);
    expect(g.status).toBe(400);
    expect(await g.text()).toContain(INVALID);
    expect((await post(`/lc/${live}`)).status).toBe(400);
    expect(await env.DB.prepare("SELECT COUNT(*) AS n FROM sessions WHERE user_id = ?1").bind(uid).first()).toEqual({ n: 0 });
  });

  it("scoped-key link works for a new user in no group or in an API_GROUPS group", async () => {
    const c = await setup();
    await addMember(await seedGroup("filer2"), c.uid);
    expect((await get(`/lc/${c.token}`)).status).toBe(200);
    expect((await post(`/lc/${c.token}`)).status).toBe(303);
  });
}
