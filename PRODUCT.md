# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users
- **Operators**: people who self-host Tessera on their own Cloudflare account (Workers + D1) as the single sign-on for their own apps. Technical, often running a handful of self-hosted tools. The first operator is the author (instance at id.bartis.dev).
- **Members**: the people an operator invites. On the author's instance these are future collaborators (currently one). In general they can be anyone an operator invites, technical or not. Their whole contact with Tessera is: open an invite link, add a passkey, later sign in with that passkey when an app sends them over, and occasionally manage their passkeys.

## Product Purpose
A passkey-only OpenID Connect identity provider that runs entirely on Cloudflare Workers + D1. It exists because Pocket ID, which it is modelled on, cannot run on Workers. Success: an operator deploys it in minutes from good docs, connects their apps through standard OIDC, and members sign in with a passkey without ever seeing a password.

## Positioning
Not a competitor to Pocket ID. Same idea (passkeys only, small, self-hosted), different home: serverless on Cloudflare, no server or container to keep alive. Planned to be open source with docs good enough to deploy quickly on Workers + D1; other runtimes may come later, Workers + D1 first.

## Operating Context
- Members arrive from another app ("Sign in with Tessera") or from an invite link, usually on a phone or laptop with a platform passkey (iCloud Keychain, Google Password Manager, Windows Hello) or a security key.
- Operators use the admin area occasionally: invite users, manage groups, connect an app (client, redirect URIs, allowed groups), API keys.
- Apps integrate through standard OIDC discovery (authorization code + mandatory PKCE, confidential clients), plus a Pocket ID compatible subset of the admin API for invite flows.

## Capabilities and Constraints
- Passkeys only: no passwords, no email codes, no SMTP. Recovery is a single-use login link created by an admin or a CLI script.
- Server-rendered HTML from the Worker, one stylesheet and two small scripts as static assets; strict CSP (`default-src 'self'`): no inline script or style, no third-party fonts or CDNs, so fonts must be self-hosted files.
- Pages today: sign in, your passkeys (account), invite/login link, error pages, admin (overview, users, user detail, groups, clients incl. edit, API keys), one-time secret pages.
- Instance name for the passkey dialog comes from config (`RP_NAME`); the product name on the pages is Tessera.
- Open decision: how an operator's own instance name or logo appears for a public open-source release (currently not configurable).

## Brand Commitments
- Name: **Tessera ID**, short Tessera (renamed 2026-12-03 to stand apart from Tesseral, a commercial auth/SSO product, and other Tessera projects; owner's choice; a Roman tessera was a token shown as proof of identity or right of entry).
- Credit: at most a very small, unobtrusive note linking to the author (bartis.me) or the project; nothing if it feels like too much. Owner decision pending in the design phase.
- Owner rejects generic "AI-looking" design; must not look like a template.

## Evidence on Hand
- Running instance at https://id.bartis.dev (production) and https://id-test.bartis.dev (staging).
- No testimonials, users, metrics or press exist; do not invent any.

## Product Principles
1. Passkeys are the whole story: never hint at passwords or fallbacks that do not exist.
2. Trust at a glance: a member landing from another app must immediately understand where they are and that it is safe.
3. Small and readable: few pages, few words, every screen does one job.
4. Operator-friendly: an admin task should take seconds and never surprise (secrets shown once, clear consequences).
5. Built for Workers + D1: nothing in the design may require a server, an external font host or third-party script.

## Accessibility & Inclusion
WCAG 2.2 AA: keyboard operable, visible focus, sufficient contrast, `prefers-reduced-motion` respected, readable on phones. Members may be non-technical.
