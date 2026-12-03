# idp: passkey-only OIDC provider on Cloudflare Workers + D1

Date: 2026-12-02. Status: draft for approval.

## Intent

Replace Pocket ID (id.bartis.dev, a single Docker host with a SQLite volume) with
a small, self-owned identity provider that runs only on Cloudflare Workers + D1. Sign-in for
LabExtend and filer2 then no longer depends on one server. It must stay as lean and as
secure as possible: few features, small attack surface, code one person can read end to end.

Owner decisions so far: own lean build (Authrim rejected: ~1.1M LOC, many CF products, pre-1.0),
private repo `Bartis-Dev/idp`, keep the domain `id.bartis.dev`, apps keep fine-grained
permissions themselves (the IdP only says who someone is, which groups they are in, and whether
they may enter an app).

## Goals

- OIDC authorization code flow for confidential clients, passkeys only (WebAuthn).
- Users, groups, group membership, clients restricted to groups (same model as Pocket ID).
- Existing passkeys keep working after cutover (no re-registration), existing `sub` values stay,
  issuer stays `https://id.bartis.dev`, so LabExtend's issuer+subject account links stay valid.
- filer2 keeps working without code changes: the IdP serves the subset of the Pocket ID admin
  API that `filer2/internal/pocketid` calls.
- Small admin UI for the owner; self-service page for every user to manage their passkeys.
- Invite / recovery via single-use, expiring login links.

## Non-goals

- Passwords, email codes, SMTP, social login, MFA beyond the passkey itself.
- Implicit/hybrid flows, device flow, client credentials, dynamic client registration,
  refresh tokens, consent screens (all clients are first-party), SAML, SCIM, LDAP.
- Fine-grained authorization (stays in the apps).
- Multi-tenancy, custom claims, theming, i18n (UI in English).

## Anti-goals (failure even if it works)

- Any way to get a token for a client without a valid passkey assertion or a valid single-use link.
- A loose redirect URI check, a reusable auth code, or a token for a user outside the client's groups.
- Growing into a platform: if a feature is not needed by LabExtend or filer2 today, it is not built.

## Constraints

- Cloudflare Workers + D1 only (plus rate-limit bindings, secrets, cron). No KV, DO, R2, Queues.
  The account has Workers Paid (another project uses it); the design also fits the free plan limits.
- Passkey RP ID is `id.bartis.dev` and must not change.
- Clients today (both Go, `coreos/go-oidc` + `x/oauth2`, PKCE S256 + nonce + state, use discovery):
  - LabExtend: scopes `openid profile email groups`; reads `email`, `name`,
    `preferred_username`, `groups`. Allowed groups `labextend`, `labextend-admins`.
  - filer2: scopes `openid email profile`; reads `email`, `name`; allowed group `filer2`.
    Admin API calls (base `https://id.bartis.dev/api`, header `X-API-KEY`):
    `GET /users` and `GET /user-groups` (paginated: query `pagination[page]`,
    `pagination[limit]`; response `{data:[...], pagination:{totalPages}}`),
    `POST /users` (`username, email|null, firstName, lastName, isAdmin`),
    `GET /user-groups/{id}` (`{users:[{id}]}`), `PUT /user-groups/{id}/users` (`{userIds:[]}`,
    replaces the list), `POST /users/{id}/one-time-access-token` (`{ttl: seconds}` ->
    `{token}`); filer2 builds the link as `https://id.bartis.dev/lc/{token}`.

## Approaches considered

| Approach | Trade-off | Decision |
|---|---|---|
| Keep Pocket ID, harden host | Proven (fosite), zero work; single node stays | Rejected by owner |
| Authrim on Workers | Certified OIDC; ~1.1M LOC, D1+KV+R2+Queues+DOs, pre-1.0, PKCE optional | Rejected: too heavy |
| Lean own Worker (TS, jose, SimpleWebAuthn) | Tiny, fits Workers; protocol layer is our own code | **Chosen**, with strict scope, tests against RFC 9700 pitfalls and an opus security review before cutover |

## Design

### Stack

TypeScript Worker, same layout and conventions as the author's other Workers (plain `fetch` router, no web
framework, exact-pinned deps). Libraries: `jose` (JWT sign, JWK), `@simplewebauthn/server`
(registration + assertion verification). Browser side: `@simplewebauthn/browser` bundled as one
small static script. Tests: `vitest` with `@cloudflare/vitest-pool-workers` (real workerd + D1).
Go is not used: it does not run natively on Workers.

### Data (D1, migrations only)

- `users(id TEXT PK /* Pocket ID uuid kept as sub */, username UNIQUE, email, first_name,
  last_name, is_admin, disabled_at, created_at)`
- `groups(id TEXT PK, name UNIQUE, created_at)`; `group_members(group_id, user_id, PK both)`
- `credentials(id TEXT PK /* base64url credential id */, user_id, public_key BLOB /* COSE */,
  sign_count, transports, backup_eligible, backup_state, name, created_at, last_used_at)`
- `clients(id TEXT PK /* client_id */, name, secret_hash /* sha256 of 32-byte random secret */,
  redirect_uris JSON, created_at)`; `client_groups(client_id, group_id)` (no rows = all users)
- `sessions(id_hash PK, user_id, created_at, expires_at)`
- `webauthn_challenges(id PK, challenge, user_id NULL, purpose, expires_at)` (TTL 5 min)
- `auth_codes(code_hash PK, client_id, user_id, redirect_uri, code_challenge, nonce, scope,
  auth_time, expires_at)` (TTL 60 s)
- `login_links(token_hash PK, user_id, expires_at)` (single-use, TTL max 31 days)
- `api_keys(key_hash PK, name, created_at)`

All secrets at rest are stored as SHA-256 hashes (they are 256-bit random values, so no slow hash
is needed). Cron every 10 min deletes expired rows.

### OIDC endpoints

- `GET /.well-known/openid-configuration`, `GET /.well-known/jwks.json`
- `GET /authorize`: requires `response_type=code`, known `client_id`, `redirect_uri` exactly equal
  to a registered one (string compare, no prefix/wildcard), `code_challenge` with method `S256`
  (PKCE mandatory for every client; since 2026-12-03 per client, see plans/2026-12-03-admin-api.md S5), `scope` containing `openid`. Errors before the redirect URI
  is validated are shown as a page, never redirected. No session -> passkey sign-in page, then
  continue. Signed-in user not allowed by `client_groups` -> error page. Otherwise issue code
  and redirect with `code` + `state`.
- `POST /token`: `grant_type=authorization_code`, client auth via `client_secret_basic` or
  `client_secret_post` (constant-time compare of hashes). Code consumed atomically
  (`DELETE ... RETURNING`), must match client, redirect_uri, PKCE verifier and be unexpired.
  Returns `id_token` (RS256, 1 h; `iss, sub, aud, exp, iat, auth_time, nonce`, plus
  `email, email_verified, name, given_name, family_name, preferred_username` for scopes
  `email`/`profile`, `groups` (names) for scope `groups`) and an opaque `access_token`
  (1 h, stored hashed) for userinfo. `Cache-Control: no-store`.
- `GET|POST /userinfo`: bearer access token -> same claims as the id_token.
- Group membership and disabled state are re-checked at `/authorize` and at `/token`.

Signing key: RSA-2048 private JWK in Worker secret `SIGNING_KEY` with a `kid`; optional
`SIGNING_KEY_NEXT` published in JWKS for rotation. RS256 because both clients and every OIDC
client support it; cost is ~1 ms per sign.

### Passkeys

- RP ID `id.bartis.dev`, origin `https://id.bartis.dev`, `userVerification: required`,
  attestation `none`, resident keys required (usernameless sign-in: discoverable credentials).
- Challenges are single-use (deleted on verify) and bound to their purpose.
- `sign_count` is updated; a counter that goes backwards on a non-zero counter is rejected
  (synced passkeys report 0, which is accepted).
- A user can hold several passkeys; the last one cannot be deleted by the user themselves.

### Sessions and browser security

- Session cookie `__Host-idp_session`, HttpOnly, Secure, SameSite=Lax, 7 days absolute, random
  256-bit id stored hashed; sign-out deletes the row. Disabling a user deletes their sessions.
- State-changing browser requests (admin UI, passkey management) require a same-origin `Origin`
  header and SameSite cookie; the admin UI additionally requires a passkey sign-in no older than
  15 min.
- Headers on every response: strict CSP (self only, no inline script), HSTS, `frame-ancestors
  'none'`, `X-Content-Type-Options`, `Referrer-Policy: same-origin`.
- Rate limits (Workers rate-limit binding, like other Workers): sign-in/verify and `/token` per IP,
  admin API per key.

### Login links (invite + recovery)

`/lc/{token}`: valid, unexpired, unused -> token deleted, session created, user is sent to the
passkey page to register a passkey (and then wherever they came from). Created by the admin UI,
by the admin API (filer2 invites) and by a recovery script (`scripts/login-link`, runs
`wrangler d1 execute` with a locally generated token) for the case "owner lost all passkeys".

### Admin API (Pocket ID compatible subset for filer2)

Exactly the endpoints and shapes listed under Constraints, under `/api`, authenticated by
`X-API-KEY` (hashed in `api_keys`). Nothing else from the Pocket ID API.

### UI

Server-rendered HTML from the Worker plus one CSS file with design tokens (light base, one
accent, per the global UX baseline) and one small JS file for WebAuthn. Pages: sign-in, error,
my passkeys (list, add, rename, delete), admin (users: create, edit, disable, delete, login link,
groups; groups: create, members; clients: create with redirect URIs and allowed groups, secret
shown once, rotate secret; API keys: create shown once, revoke). The Vercel UI SDK is not used:
it is React, and a React app here would multiply the code for a handful of forms.

### Migration and cutover

1. Copy Pocket ID's SQLite file from the volume on the Docker host; check its real schema
   (v2.19.2) against the import script before running it.
2. `scripts/import-pocketid`: reads users, user_groups, user_groups_users, webauthn_credentials
   (credential_id, public_key COSE, transport, backup flags), oidc_clients (+ callback URLs,
   allowed groups) and writes SQL for D1. IDs are kept. Pocket ID has no sign counter column, so
   counters start at 0. Client secrets cannot be carried over (stored hashed): new secrets are
   generated and put into LabExtend's swarm secret and filer2's config; filer2 also gets a new API key.
3. Test on a temporary domain with a fresh passkey and a test client (passkeys of the real domain
   do not work there), run the full flow with both Go clients' libraries.
4. Cutover: point `id.bartis.dev` to the Worker (custom domain), roll out new client secrets,
   sign in to LabExtend and filer2, run a filer2 invite. Pocket ID stays stopped but intact for
   two weeks; rollback = DNS back to Traefik + old secrets.

### Verification

- Unit/integration tests in workerd for every anti-goal: wrong/extra redirect URI, missing or
  plain PKCE, reused code, expired code, code for another client, wrong verifier, user outside
  client groups, disabled user, replayed challenge, wrong origin/RP ID, CSRF on admin forms,
  reused login link, API without key.
- An end-to-end test with real `go-oidc` against `wrangler dev` (small Go test program).
- Opus security review of the whole repo before cutover; findings fixed before go-live.

## Facts checked during review (Pocket ID main branch, 2026-12-02)

- WebAuthn user handle = `[]byte(user.ID)`, the UUID **string** bytes
  (`backend/internal/webauthn/models.go`). New registrations use the same handle format.
  Assertions are looked up by credential id; the returned user handle must equal the owner's id.
- `PublicKey` is go-webauthn's raw COSE key bytes, which is what SimpleWebAuthn stores too.
- `sub` = `user.ID` unchanged (`backend/internal/oidc/claims_service.go`), so keeping ids keeps subjects.
- `bartis.dev` is a Cloudflare zone (henry/lucy.ns.cloudflare.com); `id.bartis.dev` is a DNS-only
  A record to the old server. Cutover = attach the Worker custom domain (replaces the record);
  rollback = recreate that A record.
- Prod runs v2.19.2, not main: the first plan task is a read-only spike on a copy of the real
  DB that checks these facts and the RP ID before anything else is built on them.

## Calls made by Claude (owner may override)

- D1 created with EU jurisdiction.
- `sessions` gets `passkey_at`; a session from a login link may register passkeys but does not
  count as a fresh passkey sign-in, so it cannot open the admin UI.
- `/lc/{token}`: GET shows a confirm button, POST consumes the token (link scanners and mail
  prefetch cannot burn it). filer2 only builds the URL, so this is compatible.
- `email_verified: true` when an email is set, omitted otherwise (neither client reads it).
- Admin API contract = only the fields filer2's Go client reads (`id`, `username`, `email`,
  `firstName`, `lastName`, group `id`/`name`, group `users[].id`).
- Rollback window: passkeys added after cutover exist only in the new IdP; after a rollback
  those users get a Pocket ID login link. No reverse export.

## Left to the builder

File layout, exact HTML/CSS, router shape, test helpers, how the browser JS is bundled, CI
(GitHub Actions on the self-hosted runners: typecheck + tests; deploy by hand with
`wrangler deploy`, as other Workers do).

## Spike result (2026-12-02, copy of the live v2.19.2 DB)

- Data: 1 user, 3 groups (`filer2`, `labextend`, `labextend-admins`), 3 memberships,
  2 passkeys, 2 clients (`labextend`, filer2 with a uuid client id), 1 API key, 0 custom claims.
- `users`: id is a 36-char UUID string; `last_name` and `display_name` are NOT NULL (may be
  empty), `disabled` and `is_admin` booleans, `email` nullable.
- `webauthn_credentials`: `public_key` 77 bytes starting with `0xA5` (COSE map), `credential_id`
  16/20 raw bytes, `transport` is a JSON array stored as BLOB (`["internal","hybrid"]`),
  `backup_eligible`/`backup_state` = 1 (synced passkeys). No sign counter column.
- `oidc_clients.callback_urls` is a JSON array stored as BLOB; `is_group_restricted` flag plus
  `oidc_clients_allowed_user_groups`. filer2 also lists `http://localhost:8080/auth/callback`.
- RP ID is not stored in the DB; it derives from `APP_URL=https://id.bartis.dev`.
- Import keeps an empty `last_name` as '' (the schema column is NOT NULL); `name` claim = first + last (Pocket ID's
  `display_name` is not carried over).
