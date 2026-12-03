import { validateUris } from "./admin";
import { allExist, body, clientDeleteStatements, err, type GroupRow, GROUP_COLS, groupDto, idList, type Handler, paging, pagination, type Role } from "./api";
import type { Env } from "./env";
import { json, newId, now, randomToken, sha256 } from "./util";

type ClientRow = {
  id: string; name: string; redirect_uris: string; logout_redirect_uris: string; is_public: number; pkce_required: number; is_group_restricted: number; launch_url: string | null;
};
const CLIENT_COLS = "id, name, redirect_uris, logout_redirect_uris, is_public, pkce_required, is_group_restricted, launch_url";
const CLIENT_ID = /^(?!\.+$)[A-Za-z0-9._~-]{1,128}$/;
const SECRET = /^[\x21-\x7e]{24,256}$/;

const clientDto = (c: ClientRow, groups: GroupRow[]) => ({
  id: c.id, name: c.name, description: "", hasLogo: false, hasDarkLogo: false,
  callbackURLs: JSON.parse(c.redirect_uris) as string[], logoutCallbackURLs: JSON.parse(c.logout_redirect_uris) as string[],
  isPublic: c.is_public === 1, pkceEnabled: c.pkce_required === 1, requiresReauthentication: false, requiresPushedAuthorizationRequests: false,
  launchURL: c.launch_url ?? "", isGroupRestricted: c.is_group_restricted === 1, credentials: { federatedIdentities: [] },
  skipConsent: true, accessTokenDurationMinutes: 60, allowedUserGroups: groups.map(groupDto), allowedUserGroupsCount: groups.length,
});

async function getClient(env: Env, id: string): Promise<Response> {
  const c = await env.DB.prepare(`SELECT ${CLIENT_COLS} FROM clients WHERE id = ?1`).bind(id).first<ClientRow>();
  if (!c) return err("Client not found", 404);
  const { results } = await env.DB.prepare(
    `SELECT ${GROUP_COLS} FROM client_groups cg JOIN groups g ON g.id = cg.group_id WHERE cg.client_id = ?1 ORDER BY g.name, g.id`,
  ).bind(id).all<GroupRow>();
  return json(clientDto(c, results));
}

async function listClients(req: Request, env: Env) {
  const p = paging(req);
  if (p instanceof Response) return p;
  const total = (await env.DB.prepare("SELECT COUNT(*) AS n FROM clients").first<{ n: number }>())!.n;
  const page = "SELECT id FROM clients ORDER BY name, id LIMIT ?1 OFFSET ?2";
  const [clients, links] = await env.DB.batch<ClientRow & GroupRow & { client_id: string }>([
    env.DB.prepare(`SELECT ${CLIENT_COLS} FROM clients WHERE id IN (${page}) ORDER BY name, id`).bind(p.limit, (p.page - 1) * p.limit),
    env.DB.prepare(`SELECT cg.client_id, ${GROUP_COLS} FROM client_groups cg JOIN groups g ON g.id = cg.group_id WHERE cg.client_id IN (${page}) ORDER BY g.name, g.id`)
      .bind(p.limit, (p.page - 1) * p.limit),
  ]);
  const data = clients.results.map((c) => clientDto(c, links.results.filter((l) => l.client_id === c.id)));
  return json({ data, pagination: pagination(total, p.page, p.limit) });
}

type Fields = { name: string; uris: string[]; logout: string[]; isPublic: number; pkce: number; restricted: number; launch: string | null };

// Shared by create and full-replace update.
function parseClient(b: Record<string, unknown>): Fields | Response {
  const { name, callbackURLs, logoutCallbackURLs, isPublic, pkceEnabled, isGroupRestricted, launchURL, requiresReauthentication, requiresPushedAuthorizationRequests, credentials } = b;
  if (typeof name !== "string" || name.length < 1 || name.length > 64) return err("name must be 1 to 64 characters", 400);
  for (const [k, v] of [["isPublic", isPublic], ["pkceEnabled", pkceEnabled], ["isGroupRestricted", isGroupRestricted], ["requiresReauthentication", requiresReauthentication], ["requiresPushedAuthorizationRequests", requiresPushedAuthorizationRequests]] as const)
    if (v != null && typeof v !== "boolean") return err(`${k} must be a boolean`, 400);
  if (requiresReauthentication) return err("requiresReauthentication is not supported", 400);
  if (requiresPushedAuthorizationRequests) return err("requiresPushedAuthorizationRequests is not supported", 400);
  if (credentials != null) {
    const fed = (credentials as { federatedIdentities?: unknown }).federatedIdentities;
    if (typeof credentials !== "object" || (fed != null && (!Array.isArray(fed) || fed.length > 0))) return err("federated identities are not supported", 400);
  }
  const lists: string[][] = [];
  for (const [k, v, min] of [["callbackURLs", callbackURLs, 1], ["logoutCallbackURLs", logoutCallbackURLs ?? [], 0]] as const) {
    if (!Array.isArray(v) || !v.every((x) => typeof x === "string")) return err(`${k} must be an array of strings`, 400);
    const clean = validateUris(v, min);
    if (typeof clean === "string") return err(`${k}: ${clean}`, 400);
    // Stored values must equal what was sent, or the Terraform provider sees a diff forever.
    if (clean.length !== v.length || clean.some((u, i) => u !== v[i])) return err(`${k} must not contain duplicates, empty entries or surrounding whitespace`, 400);
    lists.push(clean);
  }
  let launch: string | null = null;
  if (launchURL != null && launchURL !== "") {
    if (typeof launchURL !== "string" || launchURL.length > 2048) return err("launchURL must be a string of at most 2048 characters", 400);
    const clean = validateUris([launchURL]);
    if (typeof clean === "string") return err(`launchURL: ${clean}`, 400);
    if (clean[0] !== launchURL) return err("launchURL must not have surrounding whitespace", 400);
    launch = launchURL;
  }
  return { name, uris: lists[0], logout: lists[1], isPublic: isPublic ? 1 : 0, pkce: pkceEnabled === false ? 0 : 1, restricted: isGroupRestricted ? 1 : 0, launch };
}

async function createClient(req: Request, env: Env) {
  const b = await body(req);
  const f = parseClient(b);
  if (f instanceof Response) return f;
  if (b.id != null && (typeof b.id !== "string" || !CLIENT_ID.test(b.id))) return err("id must match [A-Za-z0-9._~-] and be 1 to 128 characters", 400);
  const id = (b.id as string | undefined) ?? newId();
  const r = await env.DB.prepare(
    `INSERT INTO clients (id, name, secret_hash, redirect_uris, logout_redirect_uris, is_public, pkce_required, is_group_restricted, launch_url, created_at)
     SELECT ?1, ?2, '', ?3, ?4, ?5, ?6, ?7, ?8, ?9 WHERE NOT EXISTS (SELECT 1 FROM clients WHERE id = ?1)`,
  ).bind(id, f.name, JSON.stringify(f.uris), JSON.stringify(f.logout), f.isPublic, f.pkce, f.restricted, f.launch, now()).run();
  if (r.meta.changes !== 1) return err("Client id already exists", 409);
  return json(await (await getClient(env, id)).json(), 201);
}

async function updateClient(req: Request, env: Env, m: RegExpMatchArray) {
  const f = parseClient(await body(req));
  if (f instanceof Response) return f;
  // A client switched to public must not keep a secret.
  const r = await env.DB.prepare(
    `UPDATE clients SET name = ?2, redirect_uris = ?3, logout_redirect_uris = ?4, is_public = ?5, pkce_required = ?6, is_group_restricted = ?7, launch_url = ?8,
       secret_hash = CASE WHEN ?5 = 1 THEN '' ELSE secret_hash END WHERE id = ?1`,
  ).bind(m[1], f.name, JSON.stringify(f.uris), JSON.stringify(f.logout), f.isPublic, f.pkce, f.restricted, f.launch).run();
  return r.meta.changes === 1 ? getClient(env, m[1]) : err("Client not found", 404);
}

async function deleteClient(_req: Request, env: Env, m: RegExpMatchArray) {
  const r = (await env.DB.batch(clientDeleteStatements(env, m[1])))[2];
  return r.meta.changes > 0 ? new Response(null, { status: 204 }) : err("Client not found", 404);
}

async function setSecret(req: Request, env: Env, m: RegExpMatchArray) {
  // The provider may send no body for a generated secret.
  const b = (await req.clone().text()).trim() === "" ? {} : await body(req);
  const given = b.secret;
  if (given != null && given !== "" && (typeof given !== "string" || !SECRET.test(given))) return err("secret must be 24 to 256 printable ASCII characters without spaces", 400);
  const secret = typeof given === "string" && given !== "" ? given : randomToken();
  const r = await env.DB.prepare("UPDATE clients SET secret_hash = ?2 WHERE id = ?1 AND is_public = 0").bind(m[1], await sha256(secret)).run();
  if (r.meta.changes === 1) return json({ id: "", secret });
  return (await env.DB.prepare("SELECT 1 FROM clients WHERE id = ?1").bind(m[1]).first()) ? err("Public clients have no secret", 400) : err("Client not found", 404);
}

async function setAllowedGroups(req: Request, env: Env, m: RegExpMatchArray) {
  const ids = idList((await body(req)).userGroupIds);
  if (!ids) return err("userGroupIds must be an array of strings", 400);
  if (!(await env.DB.prepare("SELECT 1 FROM clients WHERE id = ?1").bind(m[1]).first())) return err("Client not found", 404);
  if (!(await allExist(env, "groups", ids))) return err("Unknown group id", 400);
  // Pocket ID keeps is_group_restricted separate from the list, so it is not touched here.
  await env.DB.batch([
    env.DB.prepare("DELETE FROM client_groups WHERE client_id = ?1").bind(m[1]),
    ...ids.map((g) => env.DB.prepare("INSERT INTO client_groups (client_id, group_id) VALUES (?1, ?2)").bind(m[1], g)),
  ]);
  return getClient(env, m[1]);
}

const one = (h: (req: Request, env: Env, m: RegExpMatchArray, role: Role) => Promise<Response>): Handler => h;
export const clientRoutes: [string, RegExp, Handler, Role][] = [
  ["GET", /^\/api\/oidc\/clients$/, one(listClients), "admin"],
  ["POST", /^\/api\/oidc\/clients$/, one(createClient), "admin"],
  ["GET", /^\/api\/oidc\/clients\/([^/]+)$/, one((_r, e, m) => getClient(e, m[1])), "admin"],
  ["PUT", /^\/api\/oidc\/clients\/([^/]+)$/, one(updateClient), "admin"],
  ["DELETE", /^\/api\/oidc\/clients\/([^/]+)$/, one(deleteClient), "admin"],
  ["POST", /^\/api\/oidc\/clients\/([^/]+)\/secret$/, one(setSecret), "admin"],
  ["PUT", /^\/api\/oidc\/clients\/([^/]+)\/allowed-user-groups$/, one(setAllowedGroups), "admin"],
];
