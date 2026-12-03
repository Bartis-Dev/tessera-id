import { env as rawEnv, SELF } from "cloudflare:test";
import { createLocalJWKSet, jwtVerify } from "jose";
import { beforeEach, describe, expect, it } from "vitest";
import type { Env } from "../src/env";
import { jwks } from "../src/keys";
import { b64url, sha256 } from "../src/util";
import { addMember, seedClient, seedGroup, seedUser, signedInCookie } from "./fixtures";

const env = rawEnv as unknown as Env;
const I = "https://id.test";
const CB = "https://app.test/cb";
const verifier = "v".repeat(43);
const challenge = async (v = verifier) => b64url(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(v)));

async function clean() {
  for (const t of ["auth_codes", "access_tokens", "sessions", "client_groups", "clients", "group_members", "groups", "users"]) await env.DB.prepare(`DELETE FROM ${t}`).run();
}
beforeEach(clean);

async function setup(o: { clientGroups?: boolean; member?: boolean } = {}) {
  const userId = await seedUser({ username: "ann", email: "ann@x.test", first_name: "Ann", last_name: "Lee" });
  const g = await seedGroup("team");
  if (o.member !== false) await addMember(g, userId);
  const client = await seedClient({ redirectUris: [CB], groups: o.clientGroups ? [g] : [] });
  return { userId, g, client, cookie: await signedInCookie(userId) };
}

async function authorize(client: { id: string }, cookie: string | null, extra: Record<string, string | null> = {}) {
  const p: Record<string, string | null> = {
    response_type: "code", client_id: client.id, redirect_uri: CB, scope: "openid profile email groups",
    code_challenge: await challenge(), code_challenge_method: "S256", state: "st", nonce: "nn", ...extra,
  };
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(p)) if (v !== null) q.set(k, v);
  return SELF.fetch(`${I}/authorize?${q}`, { redirect: "manual", headers: cookie ? { cookie } : {} });
}

const codeOf = (res: Response) => new URL(res.headers.get("location")!).searchParams.get("code")!;

const token = (client: { id: string; secret: string }, code: string, extra: Record<string, string> = {}, basic = true) => {
  const body = new URLSearchParams({ grant_type: "authorization_code", code, redirect_uri: CB, code_verifier: verifier, ...extra });
  const headers: Record<string, string> = { "content-type": "application/x-www-form-urlencoded" };
  if (basic) headers.authorization = "Basic " + btoa(`${encodeURIComponent(client.id)}:${encodeURIComponent(client.secret)}`);
  else { body.set("client_id", client.id); body.set("client_secret", client.secret); }
  return SELF.fetch(`${I}/token`, { method: "POST", headers, body });
};

describe("authorize", () => {
  it("happy path: authorize, token, id_token, userinfo", async () => {
    const { client, cookie, userId } = await setup();
    const a = await authorize(client, cookie);
    expect(a.status).toBe(302);
    const loc = new URL(a.headers.get("location")!);
    expect(loc.origin + loc.pathname).toBe(CB);
    expect(loc.searchParams.get("state")).toBe("st");
    expect(loc.searchParams.get("iss")).toBe(I);
    const t = await token(client, loc.searchParams.get("code")!);
    expect(t.status).toBe(200);
    expect(t.headers.get("cache-control")).toBe("no-store");
    expect(t.headers.get("pragma")).toBe("no-cache");
    const body = await t.json<any>();
    expect(body.token_type).toBe("Bearer");
    expect(body.expires_in).toBe(3600);
    expect(body.scope).toBe("openid profile email groups");
    const { payload } = await jwtVerify(body.id_token, createLocalJWKSet(await jwks(env)), { issuer: I, audience: client.id });
    expect(payload).toMatchObject({ sub: userId, azp: client.id, nonce: "nn", email: "ann@x.test", email_verified: true, name: "Ann Lee", given_name: "Ann", family_name: "Lee", preferred_username: "ann", groups: ["team"] });
    expect(typeof payload.auth_time).toBe("number");
    const ui = await SELF.fetch(`${I}/userinfo`, { headers: { authorization: `Bearer ${body.access_token}` } });
    expect(ui.status).toBe(200);
    const { iss, aud, exp, iat, nonce, auth_time, azp, ...rest } = payload as Record<string, unknown>;
    expect(await ui.json()).toEqual(rest);
    const post = await SELF.fetch(`${I}/userinfo`, { method: "POST", headers: { authorization: `Bearer ${body.access_token}` } });
    expect(post.status).toBe(200);
  });

  it("omits groups without the scope, filters unknown scopes and empty names", async () => {
    const userId = await seedUser({ username: "solo", email: "s@x.test" });
    const client = await seedClient({ redirectUris: [CB] });
    const code = codeOf(await authorize(client, await signedInCookie(userId), { scope: "openid profile email bogus" }));
    const body = await (await token(client, code)).json<any>();
    expect(body.scope).toBe("openid profile email");
    const { payload } = await jwtVerify(body.id_token, createLocalJWKSet(await jwks(env)));
    expect(payload.groups).toBeUndefined();
    expect(payload.given_name).toBeUndefined();
    expect(payload.family_name).toBeUndefined();
    expect(payload.name).toBeUndefined();
  });

  it("preserves an existing query on the registered redirect_uri", async () => {
    const userId = await seedUser({ username: "q" });
    const client = await seedClient({ redirectUris: [CB + "?tenant=1"] });
    const res = await authorize(client, await signedInCookie(userId), { redirect_uri: CB + "?tenant=1" });
    const loc = new URL(res.headers.get("location")!);
    expect(loc.searchParams.get("tenant")).toBe("1");
    expect(loc.searchParams.get("code")).toBeTruthy();
  });

  it.each([CB + "/x", CB + "/", CB + "?a=1", "https://APP.test/cb", "https://app.test/CB"])("rejects redirect_uri %s with a page", async (uri) => {
    const { client, cookie } = await setup();
    const res = await authorize(client, cookie, { redirect_uri: uri });
    expect(res.status).toBe(400);
    expect(res.headers.get("location")).toBeNull();
  });

  it("rejects unknown client and duplicate params with a page", async () => {
    const { client, cookie } = await setup();
    expect((await authorize({ id: "nope" }, cookie)).status).toBe(400);
    const q = `response_type=code&client_id=${client.id}&client_id=${client.id}&redirect_uri=${encodeURIComponent(CB)}&scope=openid&code_challenge=${await challenge()}&code_challenge_method=S256`;
    const res = await SELF.fetch(`${I}/authorize?${q}`, { redirect: "manual", headers: { cookie } });
    expect(res.status).toBe(400);
    expect(res.headers.get("location")).toBeNull();
  });

  it("redirects protocol errors with state and iss", async () => {
    const { client, cookie } = await setup();
    const cases: [Record<string, string | null>, string][] = [
      [{ code_challenge: null }, "invalid_request"],
      [{ code_challenge_method: "plain" }, "invalid_request"],
      [{ code_challenge_method: null }, "invalid_request"],
      [{ code_challenge: "short" }, "invalid_request"],
      [{ response_type: "token" }, "unsupported_response_type"],
      [{ scope: "profile" }, "invalid_scope"],
      [{ state: "s".repeat(513) }, "invalid_request"],
      [{ nonce: "n".repeat(513) }, "invalid_request"],
    ];
    for (const [extra, err] of cases) {
      const res = await authorize(client, cookie, extra);
      expect(res.status).toBe(302);
      const sp = new URL(res.headers.get("location")!).searchParams;
      expect(sp.get("error"), JSON.stringify(extra)).toBe(err);
      expect(sp.get("iss")).toBe(I);
    }
    const long = new URL((await authorize(client, cookie, { state: "s".repeat(513) })).headers.get("location")!).searchParams;
    expect(long.get("error")).toBe("invalid_request");
    expect(long.has("state")).toBe(false);
    const sp = new URL((await authorize(client, cookie, { code_challenge: null })).headers.get("location")!).searchParams;
    expect(sp.get("state")).toBe("st");
  });

  it("prompt=none without a session redirects login_required", async () => {
    const { client } = await setup();
    const res = await authorize(client, null, { prompt: "none" });
    const sp = new URL(res.headers.get("location")!).searchParams;
    expect(sp.get("error")).toBe("login_required");
    expect(sp.get("state")).toBe("st");
    expect(sp.get("iss")).toBe(I);
    expect((await authorize(client, null, { prompt: "login" })).headers.get("location")!.startsWith("/signin?")).toBe(true);
  });

  it("sends signed-out users to sign-in with the return path", async () => {
    const { client } = await setup();
    const res = await authorize(client, null);
    expect(res.status).toBe(302);
    const loc = res.headers.get("location")!;
    expect(loc.startsWith("/signin?return=")).toBe(true);
    const ret = new URL(decodeURIComponent(loc.slice("/signin?return=".length)), I);
    expect(ret.pathname).toBe("/authorize");
    expect(ret.searchParams.get("client_id")).toBe(client.id);
  });

  it("403 page when the user is not in the client's groups; no groups means everyone", async () => {
    const a = await setup({ clientGroups: true, member: false });
    const res = await authorize(a.client, a.cookie);
    expect(res.status).toBe(403);
    expect(res.headers.get("location")).toBeNull();
    await clean();
    const b = await setup({ clientGroups: false, member: false });
    expect((await authorize(b.client, b.cookie)).status).toBe(302);
  });
});

describe("access rule, PKCE and public clients", () => {
  it("restricted without groups denies; unrestricted allows", async () => {
    const a = await setup({ member: false });
    await env.DB.prepare("UPDATE clients SET is_group_restricted = 1").run();
    expect((await authorize(a.client, a.cookie)).status).toBe(403);
    await env.DB.prepare("UPDATE clients SET is_group_restricted = 0").run();
    expect((await authorize(a.client, a.cookie)).status).toBe(302);
  });

  it("pkce-optional client works without PKCE and rejects a verifier on a challenge-less code", async () => {
    const { userId } = await setup();
    const cookie = await signedInCookie(userId);
    const client = await seedClient({ redirectUris: [CB], pkceRequired: false });
    const noPkce = { code_challenge: null, code_challenge_method: null };
    const code = codeOf(await authorize(client, cookie, noPkce));
    expect((await token(client, code, { code_verifier: verifier })).status).toBe(400);
    const code2 = codeOf(await authorize(client, cookie, noPkce));
    const ok = await SELF.fetch(`${I}/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", authorization: "Basic " + btoa(`${client.id}:${client.secret}`) },
      body: new URLSearchParams({ grant_type: "authorization_code", code: code2, redirect_uri: CB }),
    });
    expect(ok.status).toBe(200);
    // A challenge, when sent, is still validated and enforced.
    expect(new URL((await authorize(client, cookie, { code_challenge: "short" })).headers.get("location")!).searchParams.get("error")).toBe("invalid_request");
    const code3 = codeOf(await authorize(client, cookie));
    expect((await token(client, code3, { code_verifier: "w".repeat(43) })).status).toBe(400);
  });

  it("an outstanding challenge-less code is rejected once the client became public or pkce_required", async () => {
    const { userId } = await setup();
    const cookie = await signedInCookie(userId);
    const client = await seedClient({ redirectUris: [CB], pkceRequired: false });
    const noPkce = { code_challenge: null, code_challenge_method: null };
    const redeem = (code: string) => SELF.fetch(`${I}/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", authorization: "Basic " + btoa(`${client.id}:${client.secret}`) },
      body: new URLSearchParams({ grant_type: "authorization_code", code, redirect_uri: CB }),
    });
    const code = codeOf(await authorize(client, cookie, noPkce));
    await env.DB.prepare("UPDATE clients SET pkce_required = 1 WHERE id = ?1").bind(client.id).run();
    const r = await redeem(code);
    expect(r.status).toBe(400);
    expect(((await r.json()) as any).error).toBe("invalid_grant");
    await env.DB.prepare("UPDATE clients SET pkce_required = 0 WHERE id = ?1").bind(client.id).run();
    const code2 = codeOf(await authorize(client, cookie, noPkce));
    await env.DB.prepare("UPDATE clients SET is_public = 1, pkce_required = 0, secret_hash = '' WHERE id = ?1").bind(client.id).run();
    const pub = await SELF.fetch(`${I}/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "authorization_code", code: code2, redirect_uri: CB, client_id: client.id }),
    });
    expect(pub.status).toBe(400);
    expect(((await pub.json()) as any).error).toBe("invalid_grant");
  });

  it("pkce_required client rejects a missing challenge", async () => {
    const { client, cookie } = await setup();
    const sp = new URL((await authorize(client, cookie, { code_challenge: null, code_challenge_method: null })).headers.get("location")!).searchParams;
    expect(sp.get("error")).toBe("invalid_request");
  });

  it("public client: token with client_id only; with a secret it is rejected; PKCE stays mandatory", async () => {
    const { userId } = await setup();
    const cookie = await signedInCookie(userId);
    const client = await seedClient({ redirectUris: [CB], isPublic: true, pkceRequired: false });
    const sp = new URL((await authorize(client, cookie, { code_challenge: null, code_challenge_method: null })).headers.get("location")!).searchParams;
    expect(sp.get("error")).toBe("invalid_request");
    const pub = (code: string, extra: Record<string, string> = {}, headers: Record<string, string> = {}) =>
      SELF.fetch(`${I}/token`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded", ...headers },
        body: new URLSearchParams({ grant_type: "authorization_code", code, redirect_uri: CB, code_verifier: verifier, client_id: client.id, ...extra }),
      });
    expect((await pub(codeOf(await authorize(client, cookie)))).status).toBe(200);
    expect((await pub(codeOf(await authorize(client, cookie)), { client_secret: "anything" })).status).toBe(401);
    expect((await pub(codeOf(await authorize(client, cookie)), {}, { authorization: "Basic " + btoa(`${client.id}:x`) })).status).toBe(401);
  });

  it("confidential client with an empty secret_hash is always invalid_client", async () => {
    const { userId } = await setup();
    const client = await seedClient({ redirectUris: [CB], emptySecret: true });
    const code = codeOf(await authorize(client, await signedInCookie(userId)));
    expect((await token(client, code)).status).toBe(401);
    expect((await token({ id: client.id, secret: "" }, code, {}, false)).status).toBe(401);
  });
});

describe("token", () => {
  it("code reuse: second redemption is invalid_grant", async () => {
    const { client, cookie } = await setup();
    const code = codeOf(await authorize(client, cookie));
    expect((await token(client, code)).status).toBe(200);
    const r = await token(client, code);
    expect(r.status).toBe(400);
    expect(await r.json()).toEqual({ error: "invalid_grant" });
    expect(r.headers.get("cache-control")).toBe("no-store");
  });

  it("concurrent redemption yields exactly one 200", async () => {
    const { client, cookie } = await setup();
    const code = codeOf(await authorize(client, cookie));
    const rs = await Promise.all([token(client, code), token(client, code)]);
    expect(rs.map((r) => r.status).sort()).toEqual([200, 400]);
  });

  it("expired code, other client, wrong verifier, malformed verifier, wrong redirect_uri", async () => {
    const { client, cookie } = await setup();
    const other = await seedClient({ redirectUris: [CB] });
    let code = codeOf(await authorize(client, cookie));
    await env.DB.prepare("UPDATE auth_codes SET expires_at = unixepoch() - 1").run();
    expect(await (await token(client, code)).json()).toEqual({ error: "invalid_grant" });
    code = codeOf(await authorize(client, cookie));
    expect((await token(other, code)).status).toBe(400);
    code = codeOf(await authorize(client, cookie));
    expect((await token(client, code, { code_verifier: "w".repeat(43) })).status).toBe(400);
    code = codeOf(await authorize(client, cookie));
    expect((await token(client, code, { code_verifier: "short" })).status).toBe(400);
    code = codeOf(await authorize(client, cookie));
    expect((await token(client, code, { redirect_uri: CB + "/" })).status).toBe(400);
  });

  it("re-checks group membership and disabled state", async () => {
    const a = await setup({ clientGroups: true });
    let code = codeOf(await authorize(a.client, a.cookie));
    await env.DB.prepare("DELETE FROM group_members").run();
    expect(await (await token(a.client, code)).json()).toEqual({ error: "invalid_grant" });
    await addMember(a.g, a.userId);
    code = codeOf(await authorize(a.client, a.cookie));
    await env.DB.prepare("UPDATE users SET disabled_at = 1").run();
    expect((await token(a.client, code)).status).toBe(400);
  });

  it("client auth: wrong secret 401, unknown 401, both methods 400, post works", async () => {
    const { client, cookie } = await setup();
    const code = codeOf(await authorize(client, cookie));
    const bad = await token({ id: client.id, secret: "x" }, code);
    expect(bad.status).toBe(401);
    expect(bad.headers.get("www-authenticate")).toContain("Basic");
    expect(await bad.json()).toMatchObject({ error: "invalid_client" });
    expect((await token({ id: "nope", secret: "x" }, code)).status).toBe(401);
    const both = await SELF.fetch(`${I}/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", authorization: "Basic " + btoa(`${client.id}:${client.secret}`) },
      body: new URLSearchParams({ grant_type: "authorization_code", code, redirect_uri: CB, code_verifier: verifier, client_id: client.id, client_secret: client.secret }),
    });
    expect(both.status).toBe(400);
    expect(await both.json()).toMatchObject({ error: "invalid_request" });
    expect((await token(client, code, {}, false)).status).toBe(200);
  });

  it("Basic auth: form-decodes credentials, rejects mismatched body client_id and repeated keys", async () => {
    const { client, cookie } = await setup();
    await env.DB.prepare("UPDATE clients SET secret_hash = ?1 WHERE id = ?2").bind(await sha256("a b+c"), client.id).run();
    const send = (code: string, basic: string, extra: Record<string, string> = {}, dup = "") =>
      SELF.fetch(`${I}/token`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded", authorization: "Basic " + btoa(basic) },
        body: new URLSearchParams({ grant_type: "authorization_code", code, redirect_uri: CB, code_verifier: verifier, ...extra }).toString() + dup,
      });
    const good = `${client.id}:a+b%2Bc`;
    expect((await send(codeOf(await authorize(client, cookie)), good)).status).toBe(200);
    const mism = await send(codeOf(await authorize(client, cookie)), good, { client_id: "other" });
    expect(await mism.json()).toMatchObject({ error: "invalid_request" });
    const dupe = await send(codeOf(await authorize(client, cookie)), good, {}, "&code=x");
    expect(await dupe.json()).toMatchObject({ error: "invalid_request" });
  });

  it("rejects other grant types", async () => {
    const { client } = await setup();
    const r = await token(client, "x", { grant_type: "password" });
    expect(await r.json()).toMatchObject({ error: "unsupported_grant_type" });
  });
});

describe("userinfo", () => {
  it("expired, unknown, missing and disabled-user tokens give 401", async () => {
    const { client, cookie } = await setup();
    const body = await (await token(client, codeOf(await authorize(client, cookie)))).json<any>();
    const ui = () => SELF.fetch(`${I}/userinfo`, { headers: { authorization: `Bearer ${body.access_token}` } });
    expect((await SELF.fetch(`${I}/userinfo`)).status).toBe(401);
    expect((await SELF.fetch(`${I}/userinfo`, { headers: { authorization: "Bearer nope" } })).status).toBe(401);
    expect((await ui()).status).toBe(200);
    await env.DB.prepare("UPDATE users SET disabled_at = 1").run();
    expect((await ui()).status).toBe(401);
    await env.DB.prepare("UPDATE users SET disabled_at = NULL").run();
    await env.DB.prepare("UPDATE access_tokens SET expires_at = unixepoch() - 1").run();
    const r = await ui();
    expect(r.status).toBe(401);
    expect(r.headers.get("www-authenticate")).toContain("invalid_token");
  });
});

describe("userinfo access re-check", () => {
  it("401 once the user loses access to a restricted client or the client is gone", async () => {
    const { client, cookie, userId, g } = await setup({ clientGroups: true });
    const body = await (await token(client, codeOf(await authorize(client, cookie)))).json<any>();
    const ui = () => SELF.fetch(`${I}/userinfo`, { headers: { authorization: `Bearer ${body.access_token}` } });
    expect((await ui()).status).toBe(200);
    await env.DB.prepare("DELETE FROM group_members WHERE user_id = ?1 AND group_id = ?2").bind(userId, g).run();
    const r = await ui();
    expect(r.status).toBe(401);
    expect(r.headers.get("www-authenticate")).toContain("invalid_token");
    await addMember(g, userId);
    expect((await ui()).status).toBe(200);
    await env.DB.prepare("DELETE FROM clients WHERE id = ?1").bind(client.id).run();
    expect((await ui()).status).toBe(401);
  });
});

describe("claims", () => {
  it("uses display_name and the stored email_verified flag", async () => {
    const userId = await seedUser({ username: "dn", email: "d@x.test", first_name: "Dee", last_name: "N" });
    await env.DB.prepare("UPDATE users SET display_name = 'Dee the Great', email_verified = 0 WHERE id = ?1").bind(userId).run();
    const client = await seedClient({ redirectUris: [CB] });
    const body = await (await token(client, codeOf(await authorize(client, await signedInCookie(userId))))).json<any>();
    const { payload } = await jwtVerify(body.id_token, createLocalJWKSet(await jwks(env)));
    expect(payload).toMatchObject({ name: "Dee the Great", email_verified: false, given_name: "Dee" });
  });
});
