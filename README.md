<p align="center"><img src="public/logo.svg" width="96" alt="Tessera ID logo"></p>

<h1 align="center">Tessera ID</h1>

<p align="center">A passkey-only OpenID Connect provider that runs entirely on Cloudflare Workers and D1.<br>No server, no container, no database to babysit. Fits the Workers free plan.</p>

---

Tessera ID is a small identity provider for your own apps. Users sign in with a passkey (Face ID, Touch ID, Windows Hello, a security key or a synced passkey from a password manager). There are no passwords to leak, reset or phish. Apps connect through standard OpenID Connect, so anything that can "Sign in with OIDC" works: Grafana, Portainer, Immich, Nextcloud, your own Go or Node app, and so on.

It speaks a large part of the [Pocket ID](https://github.com/pocket-id/pocket-id) admin API, so the Pocket ID Terraform provider and Pocket ID API clients work against it, and a Pocket ID database can be imported including the passkeys (users keep signing in with the passkeys they already have).

## Why

> I built Tessera ID because the login for all my apps should not depend on my own infrastructure. My Pocket ID ran on one server; when that server was down, nobody could sign in anywhere, including to the tools I would need to fix it. Tessera ID runs on Cloudflare's edge instead, so authentication stays online even when my servers are not. *- [Bartis](https://bartis.me)*

## Features

- **Passkeys only.** WebAuthn sign-in without usernames ("discoverable credentials"), multiple passkeys per user, rename and delete in the account page. Single-use sign-in links to invite users and to recover access.
- **OpenID Connect.** Authorization code flow with PKCE (S256), RS256-signed ID tokens, `userinfo`, discovery and JWKS, `openid profile email groups` scopes, RP-initiated logout (`end_session_endpoint`), `prompt=none`, the `iss` response parameter. Confidential and public clients.
- **Users, groups and access control.** Restrict a client to groups; group names are delivered in the `groups` claim so apps can map them to roles. Access is re-checked on every authorization and token exchange, so removing someone from a group takes effect immediately.
- **Admin UI** for users, groups, clients and API keys. It requires a passkey sign-in from the last 15 minutes.
- **Pocket-ID-compatible admin API** (`X-API-KEY`), see [below](#pocket-id-compatibility).
- **Security by default.** All secrets at rest (sessions, codes, tokens, API keys, client secrets, links) are stored as SHA-256 hashes. Single-use codes and links are consumed atomically. Strict CSP without inline scripts, HSTS, `__Host-` session cookie, origin-checked forms, rate limits on sign-in, token and API endpoints. Self-hosted fonts, no third-party requests.
- **Small.** Under 2,500 lines of TypeScript, two runtime dependencies ([jose](https://github.com/panva/jose) and [SimpleWebAuthn](https://simplewebauthn.dev)), no framework. 160+ tests run inside the real Workers runtime, plus an end-to-end run with `go-oidc`, a headless Chrome with a virtual authenticator and the real Terraform provider.

## Cloudflare free plan

Everything Tessera ID uses is available on the Workers free plan: one Worker, one D1 database, static assets, rate-limiting bindings, one cron trigger and a custom domain.

| Free plan limit | What Tessera ID needs |
|---|---|
| 10 ms CPU per request | Measured in production over a week: median 0.3 ms, p99 3.0 ms, p99.9 5.2 ms |
| 100,000 requests per day | A sign-in into an app is about 5 to 8 requests (authorize, sign-in page, passkey options and verify, token, userinfo). Static files are served by Cloudflare and do not count. That is well over 10,000 sign-ins per day. |
| D1: 5 GB, 5 M rows read and 100 k rows written per day | A few rows per sign-in; expired rows are cleaned up every 10 minutes |

If you outgrow it, the Workers paid plan ($5/month) lifts every one of these limits without any change to Tessera ID.

## Pocket ID compatibility

| Area | Supported |
|---|---|
| OIDC for apps | Yes. Point an app at Tessera's issuer URL instead of Pocket ID's; it uses the discovery document, so endpoint paths do not matter. |
| Terraform provider (`Trozz/pocketid`) | `pocketid_user`, `pocketid_group`, `pocketid_client` (incl. allowed groups, client secret, public clients, logout URLs), `pocketid_one_time_access_token`. Tested: apply, update, plan without drift, destroy. |
| Admin API | `users` (CRUD, groups, one-time access tokens), `user-groups` (CRUD, members), `oidc/clients` (CRUD, allowed groups, secret) |
| Import | `scripts/import-pocketid.mjs` imports users, groups, passkeys and clients from a Pocket ID SQLite database |
| Not supported | Passwordless email links, LDAP, SCIM, custom claims, application configuration and logos, refresh tokens, consent screen, client federated identities, pushed authorization requests. The API answers clearly (400 or 404) instead of pretending. |

API keys come in two roles. An **admin** key can do everything the admin API offers, like a Pocket ID API key; use it for Terraform. A **scoped** key can only list users and groups, create non-admin users, manage the members of the groups named in `API_GROUPS`, and create invite links for users that were created through a scoped key, as long as they have no passkey yet and belong only to those groups. That is enough for an app that invites its own users, and a leaked scoped key cannot take over accounts that already have a passkey or were created any other way. It can, like anyone holding an invite link, claim a pending invitation first, so revoke a scoped key as soon as it may have leaked.

## Deploy your own

You need a Cloudflare account, a domain on Cloudflare, and Node.js 22 or newer.

```sh
git clone https://github.com/Bartis-Dev/tessera-id && cd tessera-id
npm ci
npx wrangler login
npx wrangler d1 create tessera            # put the database_id into wrangler.jsonc
```

Edit `wrangler.jsonc`: set the route to your domain (for example `id.example.com`), and `ISSUER`, `ORIGIN`, `RP_ID` and `RP_NAME` to match. `RP_NAME` is the name shown everywhere: page titles, the top bar, the sign-in page and the OS passkey dialog (default "Tessera ID"). Remove the `env.staging` block if you do not want a staging instance. Then:

```sh
npx wrangler d1 migrations apply tessera --remote
# Signing key: generated and piped straight into the secret, it is never written to disk.
node -e 'import("jose").then(async j=>{const {privateKey}=await j.generateKeyPair("RS256",{extractable:true,modulusLength:2048});const k=await j.exportJWK(privateKey);k.kid=Date.now().toString(36);k.alg="RS256";k.use="sig";console.log(JSON.stringify(k))})' | npx wrangler secret put SIGNING_KEY
npx wrangler deploy
```

Create the first admin in the browser, no SQL needed:

```sh
node -e "console.log(require('crypto').randomBytes(24).toString('base64url'))"   # generate a token
npx wrangler secret put SETUP_TOKEN                                               # paste it
```

Open `https://id.example.com/setup`, enter the token and a username, then add a passkey on the page you land on. Optionally remove the token afterwards with `npx wrangler secret delete SETUP_TOKEN` (`/setup` answers 404 anyway once a user exists).

Everything else (users, groups, clients, API keys) is done in the admin UI at `/admin` or through the API. Keep a copy of the signing key in your password manager; the operations runbook in [docs/README.md](docs/README.md) covers key rotation, backups, recovery and importing from Pocket ID.

### Connecting an app

Create a client in the admin UI (or with Terraform), then configure the app with:

- Issuer / discovery URL: `https://id.example.com` (`/.well-known/openid-configuration`)
- Client ID and secret: shown once when the client is created
- Scopes: `openid profile email groups`
- Redirect URI: exactly as registered (https, or http on localhost)

## Development

```sh
npm run typecheck
npm test          # vitest inside workerd, migrations applied automatically
npm run e2e       # local wrangler dev + go-oidc + headless Chrome passkey flow (needs Go and Chrome)
```

The Terraform smoke test lives in `e2e/terraform/`. Architecture, routes, configuration and the operations runbook: [docs/README.md](docs/README.md).

## License

[MIT](LICENSE): free to use, change and share for any purpose, commercial or not. The bundled fonts (Hanken Grotesk, JetBrains Mono) are under the SIL Open Font License, see `public/fonts/`.
