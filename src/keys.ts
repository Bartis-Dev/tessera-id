import { importJWK, SignJWT, type CryptoKey, type JWK } from "jose";
import type { Env } from "./env";
import { json, now } from "./util";

interface Loaded { kid: string; pub: JWK; priv: CryptoKey }

// Keyed by the raw secret string, so each distinct key is parsed once per isolate.
const cache = new Map<string, Promise<Loaded>>();

function load(raw: string): Promise<Loaded> {
  let p = cache.get(raw);
  if (!p) {
    p = (async () => {
      const jwk = JSON.parse(raw) as JWK;
      if (!jwk.kid) throw new Error("signing key config error: JWK has no kid");
      const priv = (await importJWK({ ...jwk, alg: "RS256" }, "RS256")) as CryptoKey;
      const pub: JWK = { kty: jwk.kty, n: jwk.n, e: jwk.e, kid: jwk.kid, alg: "RS256", use: "sig" };
      return { kid: jwk.kid, pub, priv };
    })();
    cache.set(raw, p);
    p.catch(() => cache.delete(raw));
  }
  return p;
}

export async function jwks(env: Env): Promise<{ keys: JWK[] }> {
  const loaded = [await load(env.SIGNING_KEY)];
  if (env.SIGNING_KEY_NEXT) loaded.push(await load(env.SIGNING_KEY_NEXT));
  return { keys: loaded.map((k) => k.pub) };
}

// Always signs with SIGNING_KEY; iss/iat/exp are set here and cannot be overridden by claims.
export async function signJwt(env: Env, claims: Record<string, unknown>, ttlSeconds: number): Promise<string> {
  if (!(ttlSeconds > 0)) throw new Error("ttlSeconds must be positive");
  const { kid, priv } = await load(env.SIGNING_KEY);
  const iat = now();
  return new SignJWT({ ...claims })
    .setProtectedHeader({ alg: "RS256", kid })
    .setIssuer(env.ISSUER)
    .setIssuedAt(iat)
    .setExpirationTime(iat + ttlSeconds)
    .sign(priv);
}

export const discovery = (_req: Request, env: Env): Response =>
  json({
    issuer: env.ISSUER,
    authorization_endpoint: `${env.ISSUER}/authorize`,
    token_endpoint: `${env.ISSUER}/token`,
    end_session_endpoint: `${env.ISSUER}/end-session`,
    userinfo_endpoint: `${env.ISSUER}/userinfo`,
    jwks_uri: `${env.ISSUER}/.well-known/jwks.json`,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code"],
    code_challenge_methods_supported: ["S256"],
    id_token_signing_alg_values_supported: ["RS256"],
    token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post", "none"],
    scopes_supported: ["openid", "profile", "email", "groups"],
    subject_types_supported: ["public"],
    authorization_response_iss_parameter_supported: true,
  });

export const jwksRoute = async (_req: Request, env: Env): Promise<Response> =>
  json(await jwks(env), 200, { "cache-control": "public, max-age=300" });
