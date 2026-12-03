import { env as rawEnv, SELF } from "cloudflare:test";
import { beforeEach, expect, it } from "vitest";
import type { Env } from "../src/env";
import { safeReturn } from "../src/pages";
import { createSession } from "../src/session";

const env = rawEnv as unknown as Env;
const O = "https://id.test";
const U1 = "11111111-1111-4111-8111-111111111111";
const U2 = "22222222-2222-4222-8222-222222222222";

const seedUser = (id: string, admin = 0) =>
  env.DB.prepare("INSERT INTO users (id, username, first_name, is_admin, created_at, updated_at) VALUES (?1, ?1, 'F', ?2, 0, 0)").bind(id, admin).run();
const seedCred = (id: string, user: string, name: string) =>
  env.DB.prepare("INSERT INTO credentials (id, user_id, public_key, name, created_at) VALUES (?1, ?2, x'00', ?3, 1700000000)").bind(id, user, name).run();

const get = (path: string, cookie?: string) =>
  SELF.fetch(O + path, { redirect: "manual", headers: cookie ? { cookie: cookie.split(";")[0] } : {} });
const post = (path: string, form: Record<string, string>, o: { cookie?: string; origin?: string | null } = {}) =>
  SELF.fetch(O + path, {
    method: "POST",
    redirect: "manual",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      ...(o.origin === null ? {} : { origin: o.origin ?? O }),
      ...(o.cookie ? { cookie: o.cookie.split(";")[0] } : {}),
    },
    body: new URLSearchParams(form).toString(),
  });

beforeEach(async () => {
  await env.DB.batch(["sessions", "credentials", "users"].map((t) => env.DB.prepare(`DELETE FROM ${t}`)));
  await seedUser(U1);
  await seedUser(U2);
});

it("safeReturn keeps only local absolute paths", () => {
  expect(safeReturn("/authorize?x=1")).toBe("/authorize?x=1");
  for (const bad of ["//evil.com", "https://evil.com", "/\\evil.com", "/a\r\nX", "/a\x00", "/a\x7f", "evil", "", null]) expect(safeReturn(bad)).toBe("/account");
});

it("GET / redirects to /account", async () => {
  const r = await get("/");
  expect(r.status).toBe(302);
  expect(r.headers.get("location")).toBe("/account");
});

it("sign-in page has the button, return attribute and alert region", async () => {
  const t = await (await get("/signin?return=%2Fauthorize%3Fx%3D1")).text();
  expect(t).toContain("Sign in with passkey");
  expect(t).toContain('data-return="/authorize?x=1"');
  expect(t).toContain('role="alert"');
  expect(t).toContain('src="/passkey.js"');
  const evil = await (await get("/signin?return=//evil.com")).text();
  expect(evil).toContain('data-return="/account"');
});

it("sign-in shows the requesting application and what it receives", async () => {
  await env.DB.prepare("INSERT OR REPLACE INTO clients (id, name, secret_hash, redirect_uris, created_at) VALUES ('c-ui', '<b>Lab</b>', 'x', '[]', 1)").run();
  const ret = "/authorize?client_id=c-ui&scope=openid+profile+email+groups+bogus&redirect_uri=https%3A%2F%2Flab.example.test%2Fcb";
  const t = await (await get("/signin?return=" + encodeURIComponent(ret))).text();
  expect(t).toContain("&lt;b&gt;Lab&lt;/b&gt;");
  expect(t).not.toContain("<b><b>Lab");
  expect(t).toContain("asks you to sign in");
  expect(t).toContain("<dd>lab.example.test</dd>");
  for (const tag of ["identity", "name", "email", "groups"]) expect(t).toContain(`<span class="tag">${tag}</span>`);
  expect(t).not.toContain(">bogus<");
  expect(t).toContain("PKCE S256");
  expect(t).toContain("Show your half.");
  expect(t).toMatch(/<body>\s*<!--\s*THESIS:/);
  expect(t).not.toMatch(/ style=|<script>/);
  for (const plain of ["/signin", "/signin?return=%2Fauthorize%3Fclient_id%3Dnope", "/signin?return=%2Faccount"]) {
    const p = await (await get(plain)).text();
    expect(p, plain).toContain("Sign in to <b>Tessera ID</b>");
    expect(p, plain).not.toContain('class="data"');
  }
  await env.DB.prepare("DELETE FROM clients WHERE id = 'c-ui'").run();
});

it("/account without a session redirects to sign-in", async () => {
  const r = await get("/account");
  expect(r.status).toBe(302);
  expect(r.headers.get("location")).toBe("/signin?return=%2Faccount");
});

it("account lists only own passkeys and escapes names", async () => {
  await seedCred("c1", U1, "<script>alert(1)</script>");
  await seedCred("c2", U2, "Other person key");
  const cookie = await createSession(env, U1, true);
  const r = await get("/account?new=1&ok=renamed", cookie);
  expect(r.status).toBe(200);
  const t = await r.text();
  expect(t).toContain("Your passkeys");
  expect(t).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
  expect(t).not.toContain("<script>alert");
  expect(t).not.toContain("Other person key");
  expect(t).toContain("2023-11-14 22:13 UTC");
  expect(t).toContain("Add a passkey now so you can sign in next time.");
  expect(t).toContain("Passkey renamed.");
  expect(t).not.toContain(">Admin<");
  const admin = await createSession(env, U2, true);
  await env.DB.prepare("UPDATE users SET is_admin = 1 WHERE id = ?1").bind(U2).run();
  expect(await (await get("/account", admin)).text()).toContain('href="/admin"');
});

it("no page has inline script or style attributes", async () => {
  await seedCred("c1", U1, "k");
  const cookie = await createSession(env, U1, true);
  const bodies = [await (await get("/signin")).text(), await (await get("/account", cookie)).text(), await (await get("/nope")).text()];
  bodies.push(await (await post("/account/passkeys/c1/delete", {}, { cookie })).text());
  for (const b of bodies) {
    expect(b).not.toMatch(/<script(?![^>]*\ssrc=)/i);
    expect(b).not.toMatch(/\sstyle=/i);
    expect(b).not.toMatch(/\son[a-z]+=/i);
  }
});

it("rename updates own passkey, validates the name, 404 for others", async () => {
  await seedCred("c1", U1, "old");
  await seedCred("c2", U2, "theirs");
  const cookie = await createSession(env, U1, true);
  const ok = await post("/account/passkeys/c1/rename", { name: "  New  " }, { cookie });
  expect(ok.status).toBe(303);
  expect(ok.headers.get("location")).toBe("/account?ok=renamed");
  expect((await env.DB.prepare("SELECT name FROM credentials WHERE id='c1'").first<any>()).name).toBe("New");
  expect((await post("/account/passkeys/c1/rename", { name: "   " }, { cookie })).status).toBe(400);
  expect((await post("/account/passkeys/c1/rename", { name: "x".repeat(65) }, { cookie })).status).toBe(400);
  expect((await post("/account/passkeys/c2/rename", { name: "mine" }, { cookie })).status).toBe(404);
  expect((await env.DB.prepare("SELECT name FROM credentials WHERE id='c2'").first<any>()).name).toBe("theirs");
});

it("delete needs confirm, 404 for others, refuses the last passkey", async () => {
  await seedCred("c1", U1, "a");
  await seedCred("c2", U1, "b");
  await seedCred("x1", U2, "theirs");
  const cookie = await createSession(env, U1, true);
  expect((await post("/account/passkeys/c1/delete", {}, { cookie })).status).toBe(400);
  expect((await post("/account/passkeys/x1/delete", { confirm: "1" }, { cookie })).status).toBe(404);
  const ok = await post("/account/passkeys/c1/delete", { confirm: "1" }, { cookie });
  expect(ok.status).toBe(303);
  expect(ok.headers.get("location")).toBe("/account?ok=deleted");
  const last = await post("/account/passkeys/c2/delete", { confirm: "1" }, { cookie });
  expect(last.status).toBe(400);
  expect(await last.text()).toContain("You cannot delete your last passkey");
  expect((await env.DB.prepare("SELECT COUNT(*) n FROM credentials WHERE user_id=?1").bind(U1).first<any>()).n).toBe(1);
  expect((await env.DB.prepare("SELECT COUNT(*) n FROM credentials WHERE id='x1'").first<any>()).n).toBe(1);
});

it("POSTs need a same Origin and a session", async () => {
  await seedCred("c1", U1, "a");
  await seedCred("c2", U1, "b");
  const cookie = await createSession(env, U1, true);
  for (const p of ["/account/passkeys/c1/rename", "/account/passkeys/c1/delete", "/signout"]) {
    expect((await post(p, { name: "z", confirm: "1" }, { cookie, origin: null })).status).toBe(403);
    expect((await post(p, { name: "z", confirm: "1" }, { cookie, origin: "https://evil.test" })).status).toBe(403);
  }
  expect((await post("/account/passkeys/c1/rename", { name: "z" })).status).toBe(302);
  expect((await env.DB.prepare("SELECT COUNT(*) n FROM credentials").first<any>()).n).toBe(2);
});

it("oversized form bodies are rejected", async () => {
  await seedCred("c1", U1, "a");
  const cookie = await createSession(env, U1, true);
  expect((await post("/account/passkeys/c1/rename", { name: "x".repeat(20000) }, { cookie })).status).toBe(413);
});

it("sign-out clears the cookie, deletes the row and redirects", async () => {
  const cookie = await createSession(env, U1, true);
  const r = await post("/signout", {}, { cookie });
  expect(r.status).toBe(303);
  expect(r.headers.get("location")).toBe("/signin");
  expect(r.headers.get("set-cookie")).toContain("Max-Age=0");
  expect((await env.DB.prepare("SELECT COUNT(*) n FROM sessions").first<any>()).n).toBe(0);
});

it("pages are no-store and ?ok=added shows its flash", async () => {
  const cookie = await createSession(env, U1, true);
  expect((await get("/signin")).headers.get("cache-control")).toBe("no-store");
  expect((await get("/missing")).headers.get("cache-control")).toBe("no-store");
  const r = await get("/account?ok=added", cookie);
  expect(r.headers.get("cache-control")).toBe("no-store");
  expect(await r.text()).toContain("Passkey added.");
});

it("deleting a passkey signs out the other sessions but not the current one", async () => {
  await seedCred("c1", U1, "a");
  await seedCred("c2", U1, "b");
  const cookie = await createSession(env, U1, true);
  await createSession(env, U1, true);
  await createSession(env, U2, true);
  expect((await post("/account/passkeys/c1/delete", { confirm: "1" }, { cookie })).status).toBe(303);
  expect((await env.DB.prepare("SELECT COUNT(*) n FROM sessions WHERE user_id=?1").bind(U1).first<any>()).n).toBe(1);
  expect((await env.DB.prepare("SELECT COUNT(*) n FROM sessions WHERE user_id=?1").bind(U2).first<any>()).n).toBe(1);
  expect((await get("/account", cookie)).status).toBe(200);
});
