import { env as rawEnv } from "cloudflare:test";
import type { Env } from "../src/env";
import { createSession } from "../src/session";
import { newId, now, randomToken, sha256 } from "../src/util";

const env = rawEnv as unknown as Env;

export async function seedUser(o: { username: string; email?: string; first_name?: string; last_name?: string; is_admin?: boolean; scoped?: boolean }): Promise<string> {
  const id = newId();
  await env.DB.prepare("INSERT INTO users (id, username, email, first_name, last_name, is_admin, created_at, updated_at, created_by_scoped_key) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7, ?8)")
    .bind(id, o.username, o.email ?? null, o.first_name ?? "", o.last_name ?? "", o.is_admin ? 1 : 0, now(), o.scoped ? 1 : 0).run();
  return id;
}

export async function seedGroup(name: string): Promise<string> {
  const id = newId();
  await env.DB.prepare("INSERT INTO groups (id, name, friendly_name, created_at) VALUES (?1, ?2, ?2, ?3)").bind(id, name, now()).run();
  return id;
}

export const addMember = async (groupId: string, userId: string): Promise<void> => {
  await env.DB.prepare("INSERT INTO group_members (group_id, user_id) VALUES (?1, ?2)").bind(groupId, userId).run();
};

export async function seedClient(o: {
  redirectUris: string[]; groups?: string[]; restricted?: boolean; isPublic?: boolean; pkceRequired?: boolean; emptySecret?: boolean;
}): Promise<{ id: string; secret: string }> {
  const id = newId();
  const secret = randomToken();
  const restricted = o.restricted ?? (o.groups?.length ?? 0) > 0;
  await env.DB.batch([
    env.DB.prepare("INSERT INTO clients (id, name, secret_hash, redirect_uris, created_at, is_group_restricted, is_public, pkce_required) VALUES (?1, ?1, ?2, ?3, ?4, ?5, ?6, ?7)")
      .bind(id, o.isPublic || o.emptySecret ? "" : await sha256(secret), JSON.stringify(o.redirectUris), now(), restricted ? 1 : 0, o.isPublic ? 1 : 0, o.pkceRequired === false ? 0 : 1),
    ...(o.groups ?? []).map((g) => env.DB.prepare("INSERT INTO client_groups (client_id, group_id) VALUES (?1, ?2)").bind(id, g)),
  ]);
  return { id, secret };
}

// Cookie header value (name=value only) for a passkey-fresh session.
export const signedInCookie = async (userId: string): Promise<string> => (await createSession(env, userId, true)).split(";")[0];

export async function seedApiKey(name = "test", role: "scoped" | "admin" = "scoped"): Promise<string> {
  const key = randomToken();
  await env.DB.prepare("INSERT INTO api_keys (key_hash, name, created_at, role) VALUES (?1, ?2, ?3, ?4)").bind(await sha256(key), name, now(), role).run();
  return key;
}
