import { env as rawEnv, SELF } from "cloudflare:test";
import { createLocalJWKSet, decodeProtectedHeader, exportJWK, generateKeyPair, jwtVerify } from "jose";
import { expect, it } from "vitest";
import type { Env } from "../src/env";
import { jwks, signJwt } from "../src/keys";

const I = "https://id.test";
// Generated worker types lack secrets (SIGNING_KEY); the real Env has them.
const env = rawEnv as unknown as Env;

it("serves the discovery document", async () => {
  const res = await SELF.fetch(`${I}/.well-known/openid-configuration`);
  expect(res.status).toBe(200);
  expect(await res.json()).toEqual({
    issuer: I,
    authorization_endpoint: `${I}/authorize`,
    token_endpoint: `${I}/token`,
    end_session_endpoint: `${I}/end-session`,
    userinfo_endpoint: `${I}/userinfo`,
    jwks_uri: `${I}/.well-known/jwks.json`,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code"],
    code_challenge_methods_supported: ["S256"],
    id_token_signing_alg_values_supported: ["RS256"],
    token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post", "none"],
    scopes_supported: ["openid", "profile", "email", "groups"],
    subject_types_supported: ["public"],
    authorization_response_iss_parameter_supported: true,
  });
});

it("serves a public-only JWKS with cache header", async () => {
  const res = await SELF.fetch(`${I}/.well-known/jwks.json`);
  expect(res.headers.get("Cache-Control")).toBe("public, max-age=300");
  const { keys } = (await res.json()) as { keys: Record<string, unknown>[] };
  expect(keys).toHaveLength(1);
  expect(keys[0]).toMatchObject({ kid: "test", alg: "RS256", use: "sig", kty: "RSA" });
  for (const f of ["d", "p", "q", "dp", "dq", "qi"]) expect(keys[0]).not.toHaveProperty(f);
});

it("signs a JWT that verifies against the JWKS", async () => {
  const token = await signJwt(env, { sub: "u1", iss: "evil", exp: 1 }, 60);
  expect(decodeProtectedHeader(token)).toMatchObject({ alg: "RS256", kid: "test" });
  const { payload } = await jwtVerify(token, createLocalJWKSet(await jwks(env)));
  expect(payload.iss).toBe(I);
  expect(payload.sub).toBe("u1");
  expect(payload.exp! - payload.iat!).toBe(60);
});

it("rejects non-positive ttl", async () => {
  await expect(signJwt(env, {}, 0)).rejects.toThrow();
  await expect(signJwt(env, {}, -5)).rejects.toThrow();
});

it("publishes SIGNING_KEY_NEXT and requires a kid", async () => {
  const { privateKey } = await generateKeyPair("RS256", { extractable: true });
  const next = { ...(await exportJWK(privateKey)), kid: "next" };
  const both = { ...env, SIGNING_KEY_NEXT: JSON.stringify(next) };
  const { keys } = await jwks(both);
  expect(keys.map((k) => k.kid)).toEqual(["test", "next"]);
  expect(keys[1]).not.toHaveProperty("d");
  const { kid: _kid, ...noKid } = next;
  await expect(jwks({ ...env, SIGNING_KEY_NEXT: JSON.stringify(noKid) })).rejects.toThrow(/kid/);
});

it("answers browser public clients with CORS on discovery, JWKS, token and userinfo", async () => {
  const reqs: [string, string][] = [
    ["GET", "/.well-known/openid-configuration"], ["GET", "/.well-known/jwks.json"],
    ["POST", "/token"], ["GET", "/userinfo"], ["POST", "/userinfo"],
  ];
  for (const [method, path] of reqs) {
    const res = await SELF.fetch(I + path, { method, headers: { origin: "https://spa.test" } });
    expect(res.headers.get("access-control-allow-origin"), `${method} ${path}`).toBe("*");
    expect(res.headers.get("access-control-allow-credentials")).toBeNull();
  }
});

it("answers CORS preflight for token and userinfo", async () => {
  const want: [string, string][] = [["/token", "POST"], ["/userinfo", "GET, POST"]];
  for (const [path, methods] of want) {
    const res = await SELF.fetch(I + path, { method: "OPTIONS", headers: { origin: "https://spa.test", "access-control-request-method": "POST" } });
    expect(res.status, path).toBe(204);
    expect(res.headers.get("access-control-allow-origin")).toBe("*");
    expect(res.headers.get("access-control-allow-methods")).toBe(methods);
    expect(res.headers.get("access-control-allow-headers")).toBe("authorization, content-type");
    expect(res.headers.get("access-control-max-age")).toBe("86400");
    expect(res.headers.get("access-control-allow-credentials")).toBeNull();
  }
  expect((await SELF.fetch(`${I}/authorize`, { method: "OPTIONS" })).status).toBe(404);
});
