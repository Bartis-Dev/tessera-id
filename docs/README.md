# Tessera ID

A small passkey-only OpenID Connect provider for `id.bartis.dev`, running as one Cloudflare Worker with D1. It replaced a single-server Pocket ID so that sign-in no longer depends on one machine. Design and decisions: [superpowers/specs/2026-12-02-idp-design.md](superpowers/specs/2026-12-02-idp-design.md).

Scope in one line: authorization code flow with PKCE (S256; required per client by default, always for public clients), RP-initiated logout, WebAuthn passkeys, users, groups, clients restricted to groups, single-use login links, and the Pocket ID admin API subset that the Pocket ID Terraform provider and filer2 use (spec: [superpowers/plans/2026-12-03-admin-api.md](superpowers/plans/2026-12-03-admin-api.md)). Everything else is intentionally missing (passwords, refresh tokens, consent, dynamic registration).

## Architecture

- One Worker (`src/index.ts`, plain `fetch` router, no framework), TypeScript, `jose` for JWTs, `@simplewebauthn/server` for WebAuthn.
- D1 (`DB`) holds everything; schema only via `migrations/`. Secrets at rest (sessions, codes, tokens, API keys, client secrets, login links) are SHA-256 hashes.
- Static assets (`public/`: CSS, the passkey script, the bundled `@simplewebauthn/browser`) are served through the `ASSETS` binding. The CSP allows no inline script.
- A cron every 10 minutes deletes expired rows. Rate limits use the Workers rate-limit bindings (`AUTH_LIMIT`, `API_LIMIT`).

| Route | Purpose |
|---|---|
| `GET /.well-known/openid-configuration`, `GET /.well-known/jwks.json` | Discovery and signing keys |
| `GET /authorize`, `POST /token`, `GET\|POST /userinfo` | OIDC |
| `GET\|POST /end-session` | RP-initiated logout (`post_logout_redirect_uri` must be a registered logout URI) |
| `GET /signin`, `POST /webauthn/login/{options,verify}` | Passkey sign-in |
| `GET /account`, `POST /webauthn/register/{options,verify}`, `POST /account/passkeys/{id}/{rename,delete}`, `POST /signout` | Own passkeys |
| `GET\|POST /lc/{token}` | Login link: GET confirms, POST consumes (scanners cannot burn it) |
| `GET\|POST /setup` | First-admin setup (only while no user exists, needs `SETUP_TOKEN`; 404 afterwards) |
| `/admin/...` | Admin UI (needs a passkey sign-in no older than 15 min) |
| `/api/...` | Pocket ID compatible admin API, header `X-API-KEY` (users, user-groups, oidc/clients) |

## Local development and tests

```sh
npm ci
npm run typecheck
npm test              # vitest inside workerd, D1 migrations applied automatically
npm run test:scripts  # node --test: the Pocket ID import script
npm run e2e           # manual, needs Go and a local Chrome
```

`npm run e2e` (`e2e/run.mjs`) applies the migrations to a separate local D1 (`.wrangler/e2e-state`), seeds a user, group, clients, session, login link and API key, starts `wrangler dev` on `http://localhost:8787` (with `ISSUER`, `ORIGIN`, `RP_ID` overridden by `--var`), then runs:

1. `e2e/e2e_test.go`: `go-oidc` + `oauth2` (PKCE, nonce, `groups`, `email`, `name`, single-use code) and filer2's `pocketid` client against `/api`.
2. `e2e/browser.mjs`: Chrome with a CDP virtual authenticator registers a passkey from a login link, signs out, signs in with the passkey and runs `/authorize`. Screenshots go to `e2e/screenshots/` (gitignored).

Terraform smoke (manual): `e2e/terraform/main.tf` uses the real provider `Trozz/pocketid` 2.5.0. Start `wrangler dev --port 8788` on a seeded local D1 with an `admin` API key (`api_keys.role = 'admin'`), then `TF_VAR_key=<key> terraform apply`, change something, `apply` again, `plan -detailed-exitcode` must exit 0, then `destroy`. Last run 2026-12-03: all green.

It writes a throwaway `.dev.vars` (test key) and removes it afterwards. CI does not run e2e.

## Configuration

Vars in `wrangler.jsonc`: `ISSUER` and `ORIGIN` (`https://id.bartis.dev`), `RP_ID` (`id.bartis.dev`), `RP_NAME` (the instance name shown in page titles, the top bar, the sign-in page and the OS passkey dialog; empty falls back to "Tessera ID", and exactly "Tessera ID" keeps the badge logo type), and `API_GROUPS` (comma-separated group names that API keys may manage, prod: `filer2`).

API keys have a role, chosen when the key is created in the admin UI:

- `scoped` (default, filer2): read users and groups, create non-admin users, replace the members of groups listed in `API_GROUPS` only (others: 403), and create login links only for users that were created through a scoped key (`users.created_by_scoped_key`), have no passkey and belong solely to `API_GROUPS` groups (any scoped key, not only the one that created the user, so filer2 keeps working after a key rotation; a leaked key cannot take over an existing account, even a passkey-less one made in the admin UI or whose passkeys were deleted, or reach LabExtend's groups; the rule is re-checked when the link is used, and revoking the key invalidates its links; users it creates always have `email_verified: false`). Residual risk: a leaked scoped key can claim a still-pending invitation before the invitee does and add its own passkey; revoke the key and delete that user if that is suspected. Applying migration 0002 deletes all pending sign-in links and marks every existing user as not created by a scoped key, so invitations that were pending before 0002 must be re-issued from the admin UI. Every other API route answers 403.
- `admin` (Terraform): the full admin API, equivalent to an admin account (it can create admins and sign-in links for anyone). Treat it like the owner's passkey: keep it in a password manager or the Terraform backend's secret store only. Login links it mints are bound to the key and stop working when the key is revoked; the user page in the admin UI shows the number of open sign-in links and can revoke them.

Not implemented on purpose: `/api/version/current` (so the provider uses the legacy single-secret endpoint), custom claims, logos, application configuration, SCIM, LDAP. `requiresReauthentication`, PAR and federated client credentials are rejected with 400.

Secrets (Worker secrets, never in git):

- `SETUP_TOKEN` (optional): enables `/setup` for creating the first admin from the browser while the users table is empty. Delete it after setup if you like; setup is closed anyway once a user exists.
- `SIGNING_KEY`: RSA-2048 private JWK with a `kid`. Generate it to stdout and pipe it straight into the secret (the value never touches the chat or a file):

  ```sh
  node -e 'import("jose").then(async j=>{const {privateKey}=await j.generateKeyPair("RS256",{extractable:true,modulusLength:2048});const k=await j.exportJWK(privateKey);k.kid=Date.now().toString(36);k.alg="RS256";k.use="sig";console.log(JSON.stringify(k))})' | npx wrangler secret put SIGNING_KEY
  ```

  Keep a copy in your password manager or secret store by piping the same command into its CLI instead, never into a file in the repo.
- `SIGNING_KEY_NEXT` (optional): a second key that is published in the JWKS but not used for signing yet.

Key rotation:

1. Generate a new key (same command, different `kid`) and `wrangler secret put SIGNING_KEY_NEXT`. The JWKS now contains both keys; wait until clients have refreshed their JWKS (go-oidc re-fetches on an unknown `kid`, other clients cache for a while; one hour is the token lifetime, so wait at least that).
2. Move the new key to `SIGNING_KEY` (`wrangler secret put SIGNING_KEY`), then `wrangler secret delete SIGNING_KEY_NEXT`. Tokens signed with the old key expire within an hour. An `id_token_hint` signed by a removed key is treated as no hint at `/end-session` (confirm page), so RP logouts keep working after rotation.
3. Update the stored copy in your password manager.

## Deploy

Applying migration 0002 invalidates outstanding sign-in links (their origin is unknown); re-issue any that are still needed. The old Worker keeps running between `migrations apply` and the end of `deploy`; links it mints in that window carry no key binding, so right after the deploy run `npx wrangler d1 execute <db> --remote --command "DELETE FROM login_links WHERE api_key_hash IS NULL"` (this also drops admin-UI links from that minute; re-issue them). Users filer2 creates in that window are not flagged as invitees; re-invite them from the admin UI.

Staging first, production after. Staging is a separate Worker (`tessera-staging`) with its own D1 (`tessera-staging`) on `id-test.bartis.dev` (`env.staging` in `wrangler.jsonc`). Wrangler does not inherit `vars`, `d1_databases` and `ratelimits` into an environment, so they are repeated there; `triggers` (cron), `assets`, `observability`, `compatibility_*` and `workers_dev` are inherited. With environments defined, wrangler asks for an explicit target: use `-e staging` or `--env=""` for production.

```sh
# staging
npx wrangler d1 create tessera-staging --jurisdiction eu   # copy database_id into env.staging
npx wrangler d1 migrations apply tessera-staging --remote -e staging
# SIGNING_KEY for staging: same command as below with `-e staging` (use a separate key)
npx wrangler deploy -e staging
# production, after staging looks right
npx wrangler d1 create tessera --jurisdiction eu           # copy database_id into the top level
npx wrangler d1 migrations apply tessera --remote --env=""
npx wrangler deploy --env=""
```

Staging has its own data, so there is nothing to reset: delete and recreate the `tessera-staging` database (or just rerun the import) when you want a clean slate. Passkeys are bound to `id-test.bartis.dev` there.

Production serves `id.bartis.dev` through the custom-domain route in `wrangler.jsonc` (`workers_dev` is off, so there is no other public URL).

## Migrating from Pocket ID

1. Stop Pocket ID and copy its SQLite file (`pocket-id.db` plus `-wal`) out of its data volume (written against the v2.19.2 schema; the spec lists what was checked).
2. `node scripts/import-pocketid.mjs pocket-id.db out.sql`, then `npx wrangler d1 execute tessera --remote --env="" --file out.sql`. IDs are kept (so `sub` stays), passkeys keep working when Tessera runs on the same domain as Pocket ID did (the passkey RP ID is the domain; sign counters start at 0). Imported clients get an unusable random secret.
3. Test on a staging instance first with a fresh passkey and a test client (passkeys of the real domain do not work on another domain).
4. Cutover: point the domain at the Worker (custom-domain route in `wrangler.jsonc`, `wrangler deploy`; this replaces the old DNS record). In the admin UI remove redirect URIs that were only there for testing, rotate the secret of every imported client and put the new secrets into the apps, create new API keys. Restart the apps: OIDC libraries cache the discovery document at startup and keep calling Pocket ID's old endpoint paths otherwise.
5. Keep Pocket ID stopped but intact until you are sure. Rollback = point the DNS record back and start Pocket ID again; passkeys added after the cutover exist only in Tessera, there is no reverse export.

## Recovery: owner lost all passkeys

```sh
node scripts/login-link.mjs <username> --remote            # production
node scripts/login-link.mjs <username> --remote --env staging   # staging (id-test.bartis.dev)
```

Prints a single-use link valid for one hour (uses `wrangler d1 execute`, so it needs the Cloudflare login on that machine). Open it, press Continue, add a passkey.

## Gotchas

- `compatibility_date` is `2026-08-01` because `@cloudflare/vitest-pool-workers` 0.23.0 only supports workerd up to 2026-08-22; tests must match production. Raise both together.
- Passkeys are bound to the RP ID (`id.bartis.dev`). They do not work on any other domain, so temporary-domain tests need fresh passkeys.
- Client secrets cannot be imported (Pocket ID stores them hashed): rotate every client secret after the import.
- Deleting a passkey (own, or by an admin) signs out other sessions of that user; the own delete keeps the current session.
- Scoped API keys cannot create admin users; admin keys can (treat them like the owner's passkey). A login link from a session does not count as a fresh passkey sign-in, so it cannot open the admin UI.
- `Referrer-Policy` is `same-origin`, not `no-referrer`: with `no-referrer` Chrome sends `Origin: null` on form POSTs and the CSRF check rejects every form.
- The `__Host-` session cookie needs HTTPS; `http://localhost` is the only plain-HTTP origin browsers accept (used by e2e).
- After switching an app's IdP or changing endpoint paths, restart the app: go-oidc clients (LabExtend, filer2) cache discovery at startup.
