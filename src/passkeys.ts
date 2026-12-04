import { resolveName } from "./pages";
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type RegistrationResponseJSON,
} from "@simplewebauthn/server";
import type { Env } from "./env";
import { createSession, destroySession, getSession, sameOrigin, type User } from "./session";
import { b64url, json, limited, now, randomToken, readJson, TOO_MANY } from "./util";

const CHALLENGE_TTL = 300;
const MAX_BODY = 64 * 1024;
const enc = new TextEncoder();

async function newChallenge(env: Env, purpose: "login" | "register", challenge: string, userId: string | null): Promise<string> {
  const id = randomToken();
  await env.DB.prepare("INSERT INTO webauthn_challenges (id, challenge, user_id, purpose, expires_at) VALUES (?1, ?2, ?3, ?4, ?5)")
    .bind(id, challenge, userId, purpose, now() + CHALLENGE_TTL).run();
  return id;
}

// Single use: a failed verification still burns the challenge.
const consumeChallenge = (env: Env, id: string, purpose: string) =>
  env.DB.prepare("DELETE FROM webauthn_challenges WHERE id = ?1 AND purpose = ?2 AND expires_at > ?3 RETURNING challenge, user_id")
    .bind(id, purpose, now()).first<{ challenge: string; user_id: string | null }>();

export async function verifyLogin(env: Env, challengeId: string, response: AuthenticationResponseJSON): Promise<User | null> {
  try {
    const ch = typeof challengeId === "string" ? await consumeChallenge(env, challengeId, "login") : null;
    if (!ch) return null;
    const row = await env.DB.prepare(
      `SELECT c.public_key, c.sign_count, c.transports, u.id, u.username, u.email, u.first_name, u.last_name, u.is_admin, u.disabled_at
       FROM credentials c JOIN users u ON u.id = c.user_id WHERE c.id = ?1 AND u.disabled_at IS NULL`,
    ).bind(response.id).first<Record<string, any>>();
    if (!row) return null;
    const { public_key, sign_count, transports, ...user } = row;
    // Pocket ID imported passkeys carry the UUID string bytes as handle, same as new ones.
    if (response.response.userHandle !== b64url(enc.encode(user.id))) return null;
    const v = await verifyAuthenticationResponse({
      response,
      expectedChallenge: ch.challenge,
      expectedOrigin: env.ORIGIN,
      expectedRPID: env.RP_ID,
      requireUserVerification: true,
      credential: {
        id: response.id,
        publicKey: new Uint8Array(public_key as ArrayBuffer) as Uint8Array<ArrayBuffer>,
        counter: sign_count as number,
        transports: transports ? JSON.parse(transports) : undefined,
      },
    });
    if (!v.verified) return null;
    const n = v.authenticationInfo.newCounter;
    if (sign_count > 0 && n <= sign_count) return null;
    // Compare-and-set so two parallel assertions with the same counter cannot both succeed.
    const upd = await env.DB.prepare("UPDATE credentials SET sign_count = ?1, last_used_at = ?2 WHERE id = ?3 AND sign_count = ?4").bind(n, now(), response.id, sign_count).run();
    if (upd.meta.changes !== 1) return null;
    return user as User;
  } catch (e) {
    console.warn("passkey login failed:", e instanceof Error ? e.message : "error");
    return null;
  }
}

const TRANSPORTS = ["usb", "nfc", "ble", "internal", "hybrid", "smart-card", "cable"];
const cleanTransports = (t: unknown): string[] =>
  Array.isArray(t) ? [...new Set(t.filter((x): x is string => typeof x === "string" && TRANSPORTS.includes(x)))].slice(0, 7) : [];

const isObj = (x: unknown): x is Record<string, any> => typeof x === "object" && x !== null;

async function loginOptions(_req: Request, env: Env): Promise<Response> {
  const options = await generateAuthenticationOptions({ rpID: env.RP_ID, userVerification: "required" });
  return json({ challengeId: await newChallenge(env, "login", options.challenge, null), options });
}

async function loginVerify(req: Request, env: Env): Promise<Response> {
  const fail = () => json({ error: "Sign-in failed" }, 400);
  const body = await readJson(req, MAX_BODY);
  if (!isObj(body) || !isObj(body.response) || !isObj(body.response.response)) return fail();
  const user = await verifyLogin(env, body.challengeId, body.response as AuthenticationResponseJSON);
  if (!user) return fail();
  // Always rotate: a pre-existing session (e.g. from a login link) must not survive the sign-in.
  await destroySession(env, req);
  return json({ ok: true }, 200, { "set-cookie": await createSession(env, user.id, true) });
}

const MAX_PASSKEYS = 20;

async function registerOptions(req: Request, env: Env): Promise<Response> {
  const s = await getSession(env, req);
  if (!s) return json({ error: "Not signed in" }, 401);
  const { results } = await env.DB.prepare("SELECT id, transports FROM credentials WHERE user_id = ?1").bind(s.user.id).all<{ id: string; transports: string | null }>();
  if (results.length >= MAX_PASSKEYS) return json({ error: `You can have at most ${MAX_PASSKEYS} passkeys.` }, 400);
  const options = await generateRegistrationOptions({
    rpName: resolveName(env.RP_NAME),
    rpID: env.RP_ID,
    userName: s.user.username,
    userID: enc.encode(s.user.id) as Uint8Array<ArrayBuffer>,
    userDisplayName: `${s.user.first_name} ${s.user.last_name ?? ""}`.trim(),
    attestationType: "none",
    excludeCredentials: results.map((c) => ({ id: c.id, transports: c.transports ? JSON.parse(c.transports) : undefined })),
    authenticatorSelection: { residentKey: "required", userVerification: "required" },
  });
  return json({ challengeId: await newChallenge(env, "register", options.challenge, s.user.id), options });
}

async function registerVerify(req: Request, env: Env): Promise<Response> {
  const fail = () => json({ error: "Could not add passkey" }, 400);
  const s = await getSession(env, req);
  if (!s) return json({ error: "Not signed in" }, 401);
  const body = await readJson(req, MAX_BODY);
  if (!isObj(body) || !isObj(body.response) || typeof body.challengeId !== "string") return fail();
  try {
    const ch = await consumeChallenge(env, body.challengeId, "register");
    if (!ch || ch.user_id !== s.user.id) return fail();
    const r = body.response as RegistrationResponseJSON;
    const v = await verifyRegistrationResponse({
      response: r,
      expectedChallenge: ch.challenge,
      expectedOrigin: env.ORIGIN,
      expectedRPID: env.RP_ID,
      requireUserVerification: true,
    });
    if (!v.verified) return fail();
    const { credential, credentialDeviceType, credentialBackedUp } = v.registrationInfo;
    const name = (typeof body.name === "string" ? body.name.trim() : "").slice(0, 64) || "Passkey";
    // A duplicate credential id violates the primary key and lands in the catch.
    await env.DB.batch([
      env.DB.prepare(
        "INSERT INTO credentials (id, user_id, public_key, sign_count, transports, backup_eligible, backup_state, name, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
      ).bind(
        credential.id, s.user.id, credential.publicKey.slice().buffer, credential.counter,
        JSON.stringify(cleanTransports(r.response.transports)),
        credentialDeviceType === "multiDevice" ? 1 : 0, credentialBackedUp ? 1 : 0, name, now(),
      ),
      // Once onboarded, the user is no longer an invitee: scoped keys must not mint links for them even if their passkeys are deleted later.
      env.DB.prepare("UPDATE users SET created_by_scoped_key = 0 WHERE id = ?1").bind(s.user.id),
    ]);
    return json({ ok: true });
  } catch (e) {
    console.warn("passkey registration failed:", e instanceof Error ? e.message : "error");
    return fail();
  }
}

const post = (name: string, h: (req: Request, env: Env) => Promise<Response>) => async (req: Request, env: Env): Promise<Response> => {
  if (!sameOrigin(req, env)) return json({ error: "Forbidden" }, 403);
  if (await limited(env.AUTH_LIMIT, req, name)) return json({ error: TOO_MANY }, 429);
  try {
    return await h(req, env);
  } catch (e) {
    if (e instanceof Response) return e;
    throw e;
  }
};

export const loginOptionsRoute = post("login-options", loginOptions);
export const loginVerifyRoute = post("login-verify", loginVerify);
export const registerOptionsRoute = post("register-options", registerOptions);
export const registerVerifyRoute = post("register-verify", registerVerify);
