# Audit round 4: Tessera ID (admin API, end-session, roles)

Auditor: independent pass, state of HEAD `7ba683d` plus working tree (no repo changes made).
Scope: whole codebase, extra depth on `git diff 2cbbf84..HEAD`. `npm test`: 14 files, 180 tests passed.
Throwaway verification under `C:\tmp\tessera-audit4` (real Chrome via playwright-core, see M2).

Checked and found sound (no finding): scoped vs admin route gating (`api.ts:325-329`, every new row is `admin`), scoped `isAdmin`/`emailVerified` handling, last-admin guard (single-statement `keepLastAdmin`), disable cleanup in the same batch, PKCE downgrade both ways (`oidc.ts:86-93`, `177-186`), public-client and empty-secret client auth (`oidc.ts:162-164`), code consumption before checks, `/userinfo` re-checks (active user, client exists, group rule), group-restricted rule fail-closed, client delete purging codes/tokens, end-session hint verification (alg pinned, kid lookup, iss), `post_logout_redirect_uri` exact match against the hint's/given client, no silent logout without a matching hint, CSRF (`sameOrigin`) on every cookie-authenticated POST, admin UI fresh-passkey gate, HTML escaping in admin/logout/sign-in pages, parameterised SQL, D1 param chunking, WebAuthn challenge single-use and counter CAS, Terraform provider 2.5.0 create/update sending `isGroupRestricted` derived from `allowed_user_groups` (so Terraform-made clients with groups are restricted), import script quoting and restriction mapping.

---

## M1 (Medium): a leaked scoped key can still take over passkey-less accounts it did not create

- `src/links.ts:12-19` (`scopedLinkBlock`), `src/api.ts:252-266` (`setMembers`), `src/api.ts:282-288` (`accessToken`)
- Docs: `README.md:49` ("a leaked scoped key cannot take over existing accounts"), `docs/README.md:50` ("so a leaked key cannot take over an existing account").

The rule allows a link for any non-admin user with zero passkeys whose groups are all in `API_GROUPS`, and "no group" counts as allowed (`[].every(...) === true`). In addition, a scoped key may put *any* user id into an `API_GROUPS` group (`setMembers` checks only the group name), so even a user who is in no group, or only in `filer2`, qualifies. The rule never checks who created the user.

Scenario: the admin creates `alice` in the admin UI (or via Terraform `pocketid_user` + `pocketid_one_time_access_token`) and sends her a 7-day link. Alice has no passkey yet. An attacker holding the filer2 key calls `GET /api/users` (finds alice's id), `POST /api/users/<id>/one-time-access-token {"ttl":60}` (allowed: not admin, 0 credentials, no groups), opens `/lc/<token>`, consumes it, and registers their own passkey. The re-check at consume passes too. The attacker now holds a permanent passkey on alice's account, signs into every unrestricted client as alice (same `sub`, admin-vouched `email_verified: true`), and into restricted ones once alice is added to their groups; alice later adds her own passkey and notices nothing. The same window exists for every user whose passkeys an admin deleted for recovery, and for imported users without passkeys.

Fix: bind scoped links to users the scoped key created. Add `users.created_by_key TEXT` (hash of the creating scoped key, set in `createUser` for scoped keys) and require `created_by_key IS NOT NULL` (or equal to the minting key) in `scopedLinkBlock`, in addition to the current checks. filer2's flow (create user, add to group, mint link: `filer2 internal/api/admin.go:222-242`) keeps working. Alternatively drop the vacuous "no group is fine" and forbid scoped `setMembers` from adding users that the key did not create; the creator binding is simpler and closes both paths. Correct the two doc sentences either way.

## M2 (Medium): end-session confirm page cannot redirect to the client; CSP `form-action 'self'` blocks it in Chrome

- `src/logout.ts:242-244` (confirm form), `src/logout.ts:274` (303 to `post_logout_redirect_uri`), `src/index.ts:35` and `public/_headers:2` (`form-action 'self'`).

When a session exists and the request has no matching hint (no `id_token_hint`, or a hint for another user), the user gets the confirm page; its form POSTs to `/end-session`, which answers 303 to the client's registered logout URI. Chrome enforces `form-action` on the redirect chain of a form submission, so the navigation is blocked. Verified with real Chrome (playwright-core, channel chrome) using the exact CSP: a same-origin form POST answered with 303 to another origin stays on the form page with the console error `Sending form data to '.../end-session' violates the following Content Security Policy directive: "form-action 'self'"`; the control (303 to a same-origin path) navigates. The server has already deleted the session, but the user is left on the confirm page with no feedback and never returns to the app. This hits every RP that does not send `id_token_hint` (spec S6 explicitly supports `client_id` + `post_logout_redirect_uri`), and every logout after a hint/session user mismatch. No test or e2e covers the browser path.

Fix: on the confirm POST, do not redirect cross-origin from a form response. Render the "You are signed out" page with a link (or `<meta http-equiv="refresh" content="0;url=...">`, which is a plain navigation and not subject to `form-action`) to the validated destination incl. `state`. Keep the 302/303 for the GET and hint paths. Add an e2e step (confirm page, click, land on the client URL).

## L1 (Low): login links minted before migration 0002 escape the new key binding and re-check

- `migrations/0002_admin_api.sql:19`, `src/links.ts:21-25` (`apiKeyHash === null` means admin-UI link, no re-check).

`api_key_hash` is added as NULL for all existing rows, so every scoped-key link minted before the deploy (TTL up to 31 days) is treated like an admin-UI link: it is not re-checked at use (user since promoted to admin, given a passkey, or moved into a non-API group) and it survives revoking the key. `docs/README.md:50` says "revoking the key invalidates its links", which is false for those links.

Fix: since 0002 is not applied yet, add `DELETE FROM login_links;` (or `DELETE FROM login_links WHERE api_key_hash IS NULL;` before the column exists, i.e. all of them) to 0002 and re-issue any admin-UI link that is still needed; or note the gap in the runbook and wait 31 days.

## L2 (Low): after a signing key rotation, RP logout with an old `id_token_hint` fails with a 400 page

- `src/logout.ts:222-237`, `src/logout.ts:256` and `279`; `docs/README.md:69`.

The hint is only accepted against the current `SIGNING_KEY`/`SIGNING_KEY_NEXT`, and the rotation runbook deletes the old key from both slots in step 2. RPs keep the ID token for the length of their own session (days), Tessera sessions last 7 days. After a rotation, every RP logout that sends its stored hint gets "Invalid sign-out request" (400) and the IdP session stays alive, so the user is silently not signed out at Tessera. The same runbook step also makes still-valid ID tokens (up to 1 h) unverifiable at RPs immediately, contrary to "Tokens signed with the old key expire within an hour".

Fix: in the runbook, move the old key into `SIGNING_KEY_NEXT` after promoting the new one and keep it for at least the session lifetime (7 days) before deleting; or, in `endSession`, treat a hint whose `kid` is unknown as "no hint" (fall through to the confirm page) instead of 400, while keeping 400 for bad signatures with a known `kid`.

## L3 (Low): public clients running in a browser cannot use Tessera (no CORS on discovery, JWKS, token, userinfo)

- `src/oidc.ts:111-117`, `src/oidc.ts:199-209`, `src/keys.ts:44-67`; README.md:20 ("Confidential and public clients"), `e2e/terraform/main.tf:33-38` (public client with callback `http://localhost:5173/cb`, i.e. an SPA).

No response carries `Access-Control-Allow-Origin` and there is no `OPTIONS` route, so a browser SPA (the usual reason for a public client) cannot read `/.well-known/openid-configuration`, `/.well-known/jwks.json`, the `/token` response or `/userinfo` (the latter also needs a preflight for the `Authorization` header). Native/CLI public clients work. Pocket ID, which this replaces, serves these endpoints with CORS. No current app is affected (all confidential), but the advertised feature does not work for SPAs.

Fix: send `Access-Control-Allow-Origin: *` (no credentials) on discovery, JWKS, `/token` and `/userinfo`, and answer `OPTIONS` for `/token` and `/userinfo` with `Access-Control-Allow-Headers: authorization, content-type` and `Access-Control-Allow-Methods: GET, POST`. None of these endpoints use cookies, so `*` is safe. Or document that public clients are native-only.

---

BLOCKING FINDINGS: 2
ALL FINDINGS: 5

## Fixes

- M1: `users.created_by_scoped_key` (0002, default 0), set to 1 by `POST /api/users` with a scoped key. `scopedLinkBlock` (shared by mint and consume re-check) now also requires the flag. Tests: mint refused for admin-UI-made and passkey-deleted users, consume re-check refuses once the flag is gone, flag set per key role. README.md and docs/README.md reworded.
- M2: the same-origin confirm POST at `/end-session` answers 200 with the signed-out page, a "Continue to <client name>" link and `<meta http-equiv="refresh">` to the validated URI (with state). GET and cross-origin RP POST flows keep 302/303. Tests added. The suggested e2e browser step was not added.
- L1: `DELETE FROM login_links;` in 0002; noted under "Deploy" in docs/README.md.
- L2: an `id_token_hint` with an unknown kid counts as no hint (confirm page); known kid with bad signature or wrong iss stays 400. Tests for both. Rotation runbook note added.
- L3: `Access-Control-Allow-Origin: *` on discovery, JWKS, `/token`, `/userinfo`; OPTIONS preflight for `/token` (POST) and `/userinfo` (GET, POST) answers 204 with allow headers and max-age 86400, no credentials header. Tests added.
