import { env as rawEnv, SELF } from "cloudflare:test";
import { generateKeyPair, importJWK, SignJWT } from "jose";
import { beforeEach, describe, expect, it } from "vitest";
import type { Env } from "../src/env";
import { signJwt } from "../src/keys";
import { now } from "../src/util";
import { seedClient, seedUser, signedInCookie } from "./fixtures";

const env = rawEnv as unknown as Env;
const I = "https://id.test";
const OUT = "https://app.test/bye";

beforeEach(async () => {
  for (const t of ["sessions", "clients", "users"]) await env.DB.prepare(`DELETE FROM ${t}`).run();
});

async function setup() {
  const userId = await seedUser({ username: "ann", first_name: "Ann" });
  const client = await seedClient({ redirectUris: ["https://app.test/cb"] });
  await env.DB.prepare("UPDATE clients SET logout_redirect_uris = ?1 WHERE id = ?2").bind(JSON.stringify([OUT]), client.id).run();
  const cookie = await signedInCookie(userId);
  const jwk = JSON.parse(env.SIGNING_KEY);
  const hint = await new SignJWT({ sub: userId, aud: client.id }).setProtectedHeader({ alg: "RS256", kid: jwk.kid })
    .setIssuer(env.ISSUER).setIssuedAt(now() - 7200).setExpirationTime(now() - 3600).sign(await importJWK(jwk, "RS256")); // expired on purpose
  return { userId, client, cookie, hint };
}

const get = (q: Record<string, string>, cookie?: string) =>
  SELF.fetch(`${I}/end-session?${new URLSearchParams(q)}`, { redirect: "manual", headers: cookie ? { cookie } : {} });
const post = (q: Record<string, string>, cookie?: string, origin: string | null = I) =>
  SELF.fetch(`${I}/end-session`, {
    method: "POST", redirect: "manual", body: new URLSearchParams(q),
    headers: { "content-type": "application/x-www-form-urlencoded", ...(cookie ? { cookie } : {}), ...(origin ? { origin } : {}) },
  });
const sessions = async () => (await env.DB.prepare("SELECT COUNT(*) AS n FROM sessions").first<{ n: number }>())!.n;

describe("end-session", () => {
  it("an oversized POST body gets 413, not 500", async () => {
    const r = await post({ state: "x".repeat(20 * 1024) });
    expect(r.status).toBe(413);
  });

  it("no session and valid redirect redirects with state", async () => {
    const { client } = await setup();
    const r = await get({ client_id: client.id, post_logout_redirect_uri: OUT, state: "s 1" });
    expect(r.status).toBe(302);
    expect(r.headers.get("location")).toBe(`${OUT}?state=s+1`);
  });

  it("no session and no redirect shows the signed-out page", async () => {
    const r = await get({});
    expect(r.status).toBe(200);
    expect(await r.text()).toContain("You are signed out.");
  });

  it("valid (expired) hint matching the session signs out", async () => {
    const { cookie, hint } = await setup();
    const r = await get({ id_token_hint: hint, post_logout_redirect_uri: OUT, state: "x" }, cookie);
    expect(r.status).toBe(302);
    expect(r.headers.get("location")).toBe(`${OUT}?state=x`);
    expect(r.headers.get("set-cookie")).toContain("Max-Age=0");
    expect(await sessions()).toBe(0);
  });

  it("hint for another user shows the confirm page", async () => {
    const { cookie, client } = await setup();
    const other = await seedUser({ username: "bob" });
    const hint = await signJwt(env, { sub: other, aud: client.id }, 60);
    const r = await get({ id_token_hint: hint }, cookie);
    expect(r.status).toBe(200);
    expect(await r.text()).toContain("Sign out of Tessera ID?");
    expect(await sessions()).toBe(1);
  });

  it("same-origin confirm POST signs out", async () => {
    const { cookie, client } = await setup();
    // form-action 'self' blocks cross-origin redirects of form posts, so the answer is a page, not a redirect.
    const r = await post({ client_id: client.id, post_logout_redirect_uri: OUT, state: "a&b", confirm: "1" }, cookie);
    expect(r.status).toBe(200);
    expect(r.headers.get("location")).toBeNull();
    const text = await r.text();
    const url = `${OUT}?state=a%26b`;
    expect(text).toContain("You are signed out.");
    expect(text).toContain(`Continue to ${client.id}`);
    expect(text).toContain(`href="${url.replaceAll("&", "&amp;")}"`);
    expect(text).toContain(`<meta http-equiv="refresh" content="0;url=${url.replaceAll("&", "&amp;")}">`);
    expect(r.headers.get("set-cookie")).toContain("Max-Age=0");
    expect(await sessions()).toBe(0);
  });

  it("same-origin confirm POST without redirect shows the plain signed-out page", async () => {
    const { cookie } = await setup();
    const r = await post({ confirm: "1" }, cookie);
    expect(r.status).toBe(200);
    const text = await r.text();
    expect(text).toContain("You are signed out.");
    expect(text).not.toContain("http-equiv");
  });

  it("cross-origin RP POST with a matching hint still redirects", async () => {
    const { cookie, hint } = await setup();
    const r = await post({ id_token_hint: hint, post_logout_redirect_uri: OUT }, cookie, "https://app.test");
    expect(r.status).toBe(303);
    expect(r.headers.get("location")).toBe(OUT);
    expect(await sessions()).toBe(0);
  });

  it("cross-site RP POST without cookie (SameSite=Lax) is replayed as a GET that signs out", async () => {
    const { cookie, hint } = await setup();
    const r = await post({ id_token_hint: hint, post_logout_redirect_uri: OUT, state: "x", confirm: "1" }, undefined, "https://app.test");
    expect(r.status).toBe(303);
    const loc = r.headers.get("location")!;
    expect(loc).toBe(`/end-session?${new URLSearchParams({ id_token_hint: hint, post_logout_redirect_uri: OUT, state: "x" })}`);
    expect(r.headers.get("set-cookie")).toBeNull();
    const g = await SELF.fetch(`${I}${loc}`, { redirect: "manual", headers: { cookie } });
    expect(g.status).toBe(302);
    expect(g.headers.get("location")).toBe(`${OUT}?state=x`);
    expect(await sessions()).toBe(0);
  });

  it("hint signed by an unknown kid is treated as no hint", async () => {
    const { cookie, client, userId } = await setup();
    const { privateKey } = await generateKeyPair("RS256");
    const hint = await new SignJWT({ sub: userId, aud: client.id }).setProtectedHeader({ alg: "RS256", kid: "rotated-away" }).setIssuer(env.ISSUER).sign(privateKey);
    const r = await get({ id_token_hint: hint }, cookie);
    expect(r.status).toBe(200);
    expect(await r.text()).toContain("Sign out of Tessera ID?");
    expect(await sessions()).toBe(1);
    // Without a session there is nothing to confirm.
    expect((await get({ id_token_hint: hint })).status).toBe(200);
  });

  it("unknown-kid hint still selects the client for the logout redirect, but proves nothing", async () => {
    const { cookie, client, userId } = await setup();
    const { privateKey } = await generateKeyPair("RS256");
    const hint = await new SignJWT({ sub: userId, aud: client.id }).setProtectedHeader({ alg: "RS256", kid: "rotated-away" }).setIssuer(env.ISSUER).sign(privateKey);
    const q = { id_token_hint: hint, post_logout_redirect_uri: OUT };
    const withSession = await get(q, cookie);
    expect(withSession.status).toBe(200);
    expect(await withSession.text()).toContain("Sign out of Tessera ID?");
    expect(await sessions()).toBe(1);
    const without = await get(q);
    expect(without.status).toBe(302);
    expect(without.headers.get("location")).toBe(OUT);
    // The unverified aud only picks whose URIs may match; another URI is still refused.
    expect((await get({ ...q, post_logout_redirect_uri: "https://evil.test/" })).status).toBe(400);
  });

  it("hint with a known kid but wrong iss is 400", async () => {
    const { cookie, client, userId } = await setup();
    const jwk = JSON.parse(env.SIGNING_KEY);
    const hint = await new SignJWT({ sub: userId, aud: client.id }).setProtectedHeader({ alg: "RS256", kid: jwk.kid }).setIssuer("https://evil.test").sign(await importJWK(jwk, "RS256"));
    expect((await get({ id_token_hint: hint }, cookie)).status).toBe(400);
    expect(await sessions()).toBe(1);
  });

  it("cross-origin confirm POST without hint does not sign out", async () => {
    const { cookie } = await setup();
    for (const origin of ["https://evil.test", null]) {
      const r = await post({ confirm: "1" }, cookie, origin);
      expect(r.status).toBe(200);
      expect(await r.text()).toContain("Sign out of Tessera ID?");
    }
    expect(await sessions()).toBe(1);
  });

  it("cross-site POST without a session cookie does not clear the cookie", async () => {
    const { client } = await setup();
    for (const q of [{}, { client_id: client.id, post_logout_redirect_uri: OUT }] as Record<string, string>[]) {
      const r = await post(q, undefined, "https://evil.test");
      expect(r.headers.get("set-cookie")).toBeNull();
    }
    expect(await sessions()).toBe(1);
  });

  it("unregistered redirect is 400 and never redirects", async () => {
    const { client, cookie } = await setup();
    const cases: Record<string, string>[] = [
      { client_id: client.id, post_logout_redirect_uri: "https://evil.test/" },
      { post_logout_redirect_uri: OUT },
      { client_id: "nope", post_logout_redirect_uri: OUT },
    ];
    for (const q of cases) {
      const r = await get(q, cookie);
      expect(r.status).toBe(400);
      expect(r.headers.get("location")).toBeNull();
    }
    expect(await sessions()).toBe(1);
  });

  it("forged hint (other key) is 400", async () => {
    const { client, cookie, userId } = await setup();
    const { privateKey } = await generateKeyPair("RS256");
    const kid = (JSON.parse(env.SIGNING_KEY) as { kid: string }).kid;
    const hint = await new SignJWT({ sub: userId, aud: client.id }).setProtectedHeader({ alg: "RS256", kid }).setIssuer(env.ISSUER).sign(privateKey);
    const r = await get({ id_token_hint: hint }, cookie);
    expect(r.status).toBe(400);
    expect(await sessions()).toBe(1);
  });

  it("client_id and hint aud mismatch is 400", async () => {
    const { hint, cookie } = await setup();
    expect((await get({ id_token_hint: hint, client_id: "other" }, cookie)).status).toBe(400);
  });

  it("duplicate params are 400", async () => {
    const r = await SELF.fetch(`${I}/end-session?state=a&state=b`, { redirect: "manual" });
    expect(r.status).toBe(400);
  });
});
