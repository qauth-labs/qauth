---
title: Portal guide
description: The developer portal's session model, required environment variables, and every flow it implements, each traced to its route and server action.
sidebar:
  order: 1
lastVerified: '2026-12-14'
---

`apps/developer-portal` (Nx project `developer-portal`) is a TanStack Start + React 19
application. It is where a developer registers an account, verifies their email, logs in, and
manages the OAuth clients they use against the auth-server. This page describes what is in the
tree today; there is no prior prose on this app to lean on, so every claim below is traced to a
file.

## The session model

The portal owns its own session — it does not reuse the auth-server's hosted-UI session cookie
(see [the consents page](#the-consents-page) below, where that distinction used to break a page). The session lives in an `HttpOnly`, signed, `__Host-` prefixed cookie,
and the property worth understanding before extending this app is that **tokens never reach the
browser**: every call to the auth-server is made from a TanStack Start server function, running
on the server, and the browser only ever holds the signed cookie.

- **Cookie name**: `__Host-qauth_portal_session`
  (`apps/developer-portal/src/server/session-cookie.ts:5`).
- **Payload**: `{ accessToken, refreshToken, expiresAt }`
  (`apps/developer-portal/src/server/session-cookie.ts:7`, the `PortalSessionPayload` interface).
- **Signing**: HMAC-SHA256 over the base64url-encoded payload, compared with `timingSafeEqual`
  on verification — `createHmac('sha256', secret).update(value).digest('base64url')`
  (`apps/developer-portal/src/server/session-cookie.ts:25`) and the constant-time comparison at
  `apps/developer-portal/src/server/session-cookie.ts:45`. The signature is not encryption: the
  payload is base64url, not encrypted, so it is unreadable-by-accident but not confidential
  against anyone who can read the cookie value directly (nobody but the browser and the portal's
  own server should be able to).
- **Cookie attributes**: `Path=/`, `HttpOnly`, `Secure`, `SameSite=Lax`, and
  `Max-Age=<PORTAL_SESSION_TTL>`, set in `setSessionCookieHeader`
  (`apps/developer-portal/src/server/session-cookie.ts:61`, the `Max-Age` line itself is
  `apps/developer-portal/src/server/session-cookie.ts:69`).
  `Secure` is always emitted regardless of environment — the code comment at
  `apps/developer-portal/src/server/session-cookie.ts:56` notes that the `__Host-` prefix
  requires it per RFC 6265bis §4.1.3.2, and browsers reject the `Set-Cookie` header outright
  without it, even on `localhost`. Developing over plain HTTP therefore requires looping back
  through `localhost` (which browsers treat as a secure context) or a TLS-terminating proxy.
- **TTL**: `PORTAL_SESSION_TTL`, an environment variable defaulting to `900` seconds
  (`apps/developer-portal/src/server/config.ts:3`) — this is the cookie's `Max-Age`, i.e. how
  long the browser keeps the cookie at all.

That TTL is a separate number from the `expiresAt` field inside the payload. `expiresAt` is
computed at login as `Date.now() + result.data.expires_in * 1000`
(`apps/developer-portal/src/server/actions/login.server.ts:16`) — the auth-server's own access
token lifetime, not `PORTAL_SESSION_TTL`. Every server function that needs the current user reads
the cookie and separately checks `Date.now() >= session.expiresAt`
(e.g. `apps/developer-portal/src/server/actions/current-user.server.ts:14`) before trusting the
access token inside it, so a cookie that outlives the token it carries is still treated as
expired.

The payload also carries a `refreshToken`, but nothing in the portal currently reads it back out
to refresh an expired access token. The comment directly above that expiry check says so:

> Refresh-token rotation lives in Phase 2.x; for now an expired session bounces the user to
> `/login`.
> — `apps/developer-portal/src/server/actions/current-user.server.ts:12`

So today, once `expiresAt` passes, the developer is signed out and has to log in again — the
stored `refreshToken` is inert.

**Login** (`apps/developer-portal/src/server/actions/login.server.ts`) calls
`authServerClient.login` (`apps/developer-portal/src/server/actions/login.server.ts:13`), a JSON
`fetch` to the auth-server's `/auth/login`, and on success sets the session cookie via
`setSessionCookieHeader` (`apps/developer-portal/src/server/actions/login.server.ts:20`).
**Logout** (`apps/developer-portal/src/server/actions/logout.server.ts`) reads the current
session, calls the auth-server's `/auth/logout` with the access token
(`apps/developer-portal/src/server/actions/logout.server.ts:11`), and always clears the cookie
(`apps/developer-portal/src/server/actions/logout.server.ts:14`) — even if the upstream call
fails, the developer's browser stops holding a session.

Every route under `_authed` (`apps/developer-portal/src/routes/_authed.tsx`) gates on this same
cookie: `beforeLoad` calls `currentUserFn` and redirects to `/login` when it returns `null`
(`apps/developer-portal/src/routes/_authed.tsx:9`).

## Environment variables

Four environment variables are required or configurable server-side
(`apps/developer-portal/src/server/config.ts`; `PORTAL_TRUST_PROXY` in
`apps/developer-portal/src/server/trust-proxy.ts`):

| Variable                | Required | Default | What it does                                                                                                                                                                                                                               |
| ----------------------- | -------- | ------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `AUTH_SERVER_URL`       | Yes      | —       | Base URL of the auth-server the portal's server functions call. Read at `apps/developer-portal/src/server/config.ts:1`.                                                                                                                    |
| `PORTAL_SESSION_SECRET` | Yes      | —       | HMAC-SHA256 key used to sign and verify the session cookie. Read at `apps/developer-portal/src/server/config.ts:2`.                                                                                                                        |
| `PORTAL_SESSION_TTL`    | No       | `900`   | Session cookie `Max-Age` in seconds. Parsed at `apps/developer-portal/src/server/config.ts:3`.                                                                                                                                             |
| `PORTAL_TRUST_PROXY`    | No       | —       | Proxy addresses (single IPs, comma-separated) allowed to report the client address. Parsed at `apps/developer-portal/src/server/trust-proxy.ts`; an invalid value stops the server at startup (`apps/developer-portal/src/node-entry.ts`). |

`AUTH_SERVER_URL` and `PORTAL_SESSION_SECRET` are enforced at startup: `config.ts` throws if
either is missing, but only when running server-side (`import.meta.env.SSR`,
`apps/developer-portal/src/server/config.ts:9`) — the comment there explains why: this
module can be pulled into a client bundle chunk via the server actions, where `process.env` is
always empty, so the check is scoped to avoid a false failure in the browser.

## Flows

### Register → verify → login → logout

- **Register** (`/register`, `apps/developer-portal/src/routes/register.tsx`) submits email and
  password through `registerFn` → `registerHandler`
  (`apps/developer-portal/src/server/actions/register.ts:5`), which calls the auth-server's
  `/auth/register`. The auth-server answers every address with the same `202`, whether it was free
  or already had an account, so the page shows the same "check your inbox" screen for both, with
  the address as typed and a resend option, and never says "address already registered". The
  mail says what comes next: a verification link, or a notice that the address already has an
  account. The page does not log the developer in.
- **Verify** (`/verify?token=...`, `apps/developer-portal/src/routes/verify.tsx`) validates the
  token shape client-side (64 hex characters) and opens on a confirmation step that asks for the
  account's password. Submitting calls `verifyFn`
  (`apps/developer-portal/src/server/actions/verify.ts`), which sends the token and the password
  to the auth-server's `POST /auth/verify`. The token proves the mailbox and the password proves
  the registrant, so the owner of an address cannot verify an account someone else registered
  with it by following the link. The page does not verify on load, so a link scanner or a
  prefetch cannot either. A wrong password keeps the form open, and the token is not consumed.
- **Login** (`/login`, `apps/developer-portal/src/routes/login.tsx`) — see the session model
  above. On failure the page always shows the same generic "Invalid email or password" message
  regardless of the underlying error code, an explicit anti-enumeration choice
  (`apps/developer-portal/src/routes/login.tsx:43`). The message also asks a developer who has
  just signed up to confirm the address first: while the realm requires verified accounts
  (`accounts.requireVerifiedAccount`, the default) the auth-server refuses an unverified account with the same `401` as a wrong password. The page
  also has a "Forgot password? Coming soon." line
  (`apps/developer-portal/src/routes/login.tsx:79`) — there is no
  password-reset endpoint anywhere in `apps/auth-server`, so that line is accurate as written,
  not a stale claim.
- **Logout** is a button in the authed layout's header
  (`apps/developer-portal/src/routes/_authed.tsx:35`) that calls `logoutFn` and navigates
  to `/login`.

### OAuth client management

All of `/clients` sits under the `_authed` layout.

- **List** (`/clients`, `apps/developer-portal/src/routes/_authed/clients.index.tsx`) calls
  `listClientsFn` on mount and renders one card per client.
- **Create** (`/clients/new`, `apps/developer-portal/src/routes/_authed/clients.new.tsx`) submits
  a form to `createClientFn`; on success it shows the one-time secret reveal (below) before
  routing to the new client's detail page.
- **Detail** (`/clients/$clientId`,
  `apps/developer-portal/src/routes/_authed/clients.$clientId.tsx`) loads one client via
  `getClientFn` and is also where edit, delete, the client's secrets (its Credentials), and API-key
  management all live.
- **Edit** is the same detail page in an editing state, submitting to `updateClientFn`
  (`apps/developer-portal/src/routes/_authed/clients.$clientId.tsx:71`, the `handleSave`
  function).
- **Delete** is a confirmation modal calling `deleteClientFn`
  (`apps/developer-portal/src/routes/_authed/clients.$clientId.tsx:101`, the `handleDelete`
  function); the modal's own copy says the deletion "cannot be undone."

Every client-management server function (`apps/developer-portal/src/server/actions/clients.server.ts`)
follows the same shape: read the access token out of the signed session cookie
(`apps/developer-portal/src/server/actions/clients.server.ts:20`), return an `UNAUTHENTICATED`
result if it's missing or expired, and
otherwise proxy the call to the auth-server with `Authorization: Bearer <token>`. The access
token is attached server-side on every request; the browser never sees it.

### The one-time secret reveal and the Credentials section

A confidential client's secret is shown exactly once — at creation
(`apps/developer-portal/src/routes/_authed/clients.new.tsx:86`, the `SecretReveal` render) or
when a secret is added in the client's Credentials section
(`apps/developer-portal/src/components/client-secrets-section.tsx:302`) — through the shared
`SecretReveal` component of the design system (`libs/ui/src/interactive/secret-reveal.tsx`). Its
own doc comment states the mechanism plainly:

> A client's credentials, its secret shown once, in a dialog that Escape and the backdrop cannot
> close, so the secret is not lost by a stray click. The secret is a prop and is never written to
> any store: when the parent removes this component, the value is gone.
> — `libs/ui/src/interactive/secret-reveal.tsx:22`

A confidential client holds one or two secrets, and either authenticates it (#606). The
Credentials section (`ClientSecretsSection`,
`apps/developer-portal/src/routes/_authed/clients.$clientId.tsx:208`) lists them with their
label, when each was added and when it last authenticated the client, and offers **Add a secret**
(while fewer than two are held) and **Retire** (while two are). Rotating a secret is therefore:
add a second one, move the app to it, wait until the old one's last use stops moving, then retire
the old one. While the auth servers are being upgraded to the release that brings this, a server
of the previous release accepts only the first secret: an app moves to the second once the upgrade
is done. A retired secret answers `invalid_client` from then on; the only secret is never
retired. There is no "view secret again" affordance anywhere: the list carries no value, and the
detail view says the secrets are "Managed under Credentials below. A value is shown only once,
when it is created." (`apps/developer-portal/src/routes/_authed/clients.$clientId.tsx:199`). A
public client (`tokenEndpointAuthMethod === 'none'`) has no secret and no Credentials section
(`apps/developer-portal/src/routes/_authed/clients.$clientId.tsx:197`).

The absence of a "view again" button is a UI convenience, not the guarantee. "Never retrievable"
is enforced two levels below it, and neither is client-side:

- **At the type level**, the portal's own client for the developer API's clients distinguishes the
  shapes.
  `OAuthClient` (`apps/developer-portal/src/server/auth-server-client.ts:82`) — what every list
  and get call returns — has no `clientSecret` field at all; the comment above it says why:
  "deliberately absent here — it only exists on {@link ClientWithSecret}"
  (`apps/developer-portal/src/server/auth-server-client.ts:79`). `ClientWithSecret`
  (`apps/developer-portal/src/server/auth-server-client.ts:163`) is a distinct type, returned
  **only** by the create call, and `ClientSecretWithValue`
  (`apps/developer-portal/src/server/auth-server-client.ts:185`) only by the add of a secret.
  There is no portal API call that can ask for a client or its secrets and get a value back
  outside those two responses — the types the other calls return cannot carry one.
- **On the auth-server**, where the actual guarantee is enforced: a client create (`POST` on the
  developer API's clients, or the deprecated `/api/clients`) and the add of a secret generate
  the secret, hash it with Argon2id, and keep the plaintext only in a local variable
  (`generateClientSecret`, `apps/auth-server/src/app/helpers/client-secrets.ts:89`). Only the hash
  is passed to the repository (`apps/auth-server/src/app/helpers/developer-clients.ts:409` for a
  client, `apps/auth-server/src/app/helpers/client-secrets.ts:128` for a secret); the plaintext is
  spread into the HTTP response once (`apps/auth-server/src/app/routes/developer/clients.ts:257`
  and `apps/auth-server/src/app/routes/developer/client-secrets.ts:142`, and
  `apps/auth-server/src/app/routes/clients/index.ts:224` on the deprecated path) and then goes
  out of scope. No code path — in the portal or the auth-server — reads a plaintext secret back
  out of storage, because no plaintext secret is ever stored.

So a portal contributor who "improves" `SecretReveal` to add a persistence layer would not
weaken this guarantee — they'd just be caching a value the auth-server never lets them fetch
again. The enforcement that matters lives in the response shapes and the database column, not in
this component.

### The Sessions section

The client page's Sessions section (`ClientSessionsSection`,
`apps/developer-portal/src/components/client-sessions-section.tsx`) lists who is signed in to the
client and which grants it can still refresh (#625), fifty at a time with **Show more**. Each user
is named by their profile's display name and their opaque id, never by address; a user who has
not shared their profile with the client (no `profile` in their consent), or has no name, is an
"Unnamed user"; no token, hash or address the session was used from is shown. **End** ends the client's
part of one session: the user is signed out of this client only, its refresh tokens from that
sign-in stop working, and the client is told by back-channel logout. **Revoke** revokes one refresh
token's family. Each asks first in a confirmation dialog. **Revoke all access…** ends every session
and revokes every refresh token of the client; its dialog enables the button only once the client
ID is typed, and the developer API checks the typed value again.

### API keys

Static developer API keys let a client authenticate without the full OAuth flow, and — per
ADR-008 — they are environment-gated: only a client whose effective environment resolves to
`development` may mint one (see
[Environment-Aware Authorization](/operate/environment-authorization/#static-developer-api-keys)
for the resolver). This shipped as issues #97 (backend) and #98 (portal UI), and the code is in
the tree today: `apps/developer-portal/src/components/api-keys-section.tsx`.

The management UI is **not** a standalone page — it is a section embedded in the client-detail
page, rendered under the client's own fields
(`apps/developer-portal/src/routes/_authed/clients.$clientId.tsx:216`). Its own doc comment
describes the gate:

> Environment gating: the create form renders ONLY when `client.staticApiKeysAllowed` is true (a
> `development` client). For a `staging`/`production` client the form is replaced with guidance
> to use the OAuth `client_credentials` grant. As defense-in-depth, a `403` from the mint endpoint
> is still handled gracefully (it surfaces the same guidance), so the UI stays correct even if the
> gate flag is stale.
> — `apps/developer-portal/src/components/api-keys-section.tsx:39`

A newly created key's plaintext is shown once, in the same non-dismissible-modal pattern as the
client secret (`apps/developer-portal/src/components/api-keys-section.tsx:281`); the list
view afterwards only ever shows the masked `prefix…last4` form. Revoking a key
(`apps/developer-portal/src/components/api-keys-section.tsx:108`, the `handleRevoke` function) is
an idempotent soft-delete — a revoked key is still listed, marked "Revoked," and cannot
authenticate again.

### The consents page

`/consents` (`apps/developer-portal/src/routes/_authed/consents.tsx`) lists the OAuth clients a
developer has granted access to and lets them revoke a grant. Revoking forces a fresh consent
prompt the next time that app hits `/oauth/authorize`.

Each app is named the way the consent screen names it (#915): first what the auth server verified
(the host of a CIMD client's client id URL, or the domain an operator set, with its registrable
domain in bold), else "Unverified app", and only then the name the app declared about itself, in a
line labelled as declared (`apps/developer-portal/src/components/consent-client.tsx`). The data is
the developer API's `client` member; the page computes none of it.

It reaches the auth-server the same way every other authenticated page does: through TanStack
Start server functions (`apps/developer-portal/src/server/actions/consents.server.ts`), which read
the developer's access token from the signed, HttpOnly `__Host-qauth_portal_session` cookie and
attach it as `Authorization: Bearer <token>`. No token or session cookie reaches the browser, and
the page sits under the `_authed` layout, so an anonymous visitor is redirected to `/login` rather
than shown a network `401`.

The auth-server endpoints behind it are the developer API's consents, `GET` and `DELETE` on
`/developer/v1-rc.0/consents` (#524; `apps/auth-server/src/app/helpers/family-consents.ts`),
behind the developer family's token guard and scoped to the token's `sub`, the same auth model as
the developer API's clients. The deprecated `/api/consents` serves the same data in its old shape. A consent belonging to another user
is reported as `404`, never `403`, so the API cannot be used to discover that someone else's
consent id exists.

#### Why there are two consent surfaces

The auth-server also serves a cookie-authenticated `/consents`
(`apps/auth-server/src/app/routes/consents/index.ts`) for its own hosted UI. The two differ only in
how the caller authenticates; ownership and auditing are shared through
`apps/auth-server/src/app/helpers/consent-management.ts` so they cannot drift apart on the part
that matters.

The cookie surface requires a per-session CSRF token echoed back as `X-CSRF-Token`, because a
cookie is ambient authority a cross-site page can make the browser attach. The developer API
requires none: a Bearer token has to be put on the request by code that already holds it. The
cookie surface is deprecated too: the account API's `/account/v1-rc.1/consents` replaces it once
the account console ships (v0.4).

> **Historical note (fixed in #366).** This page used to be the portal's one exception to the
> "server functions are the only callers of auth-server endpoints" rule — it called `fetch()`
> straight from the browser with `credentials: 'include'`, expecting the auth-server's
> `__Host-qauth_session` cookie. Three independent blockers made that impossible for a
> portal-authenticated developer: that cookie is set only by the auth-server's own `POST /ui/login`
> (`apps/auth-server/src/app/routes/ui/login.ts:449`), which the portal's login flow never visits;
> it is `SameSite=Lax` (`apps/auth-server/src/app/helpers/session-cookie.ts:371`), so it is
> withheld from cross-site `fetch()` subresource requests whatever `credentials: 'include'` says;
> and CORS `origin` resolves to `false` in production unless an operator sets `CORS_ORIGIN`
> (`apps/auth-server/src/app/plugins/cors.ts:48`). The shipped topology is cross-origin to begin with —
> [Docker](/operate/docker/#developer-portal) runs `auth-server` and `developer-portal` as separate
> Compose services on different ports. A fourth blocker was waiting behind those: the page never
> read the CSRF token out of the list response, so its `DELETE` would have been refused even had
> the rest lined up.

## See also

- [Known gaps](/portal/known-gaps/) — the dashboard's stale API-keys card.
- [Environment-Aware Authorization](/operate/environment-authorization/) — the ADR-008 policy
  that gates static API keys.
- [Hosted UI](/integrate/hosted-ui/) — `/ui/login`, `/ui/consent`, and the `__Host-qauth_session`
  cookie the auth-server's own cookie-authenticated `/consents` surface uses.
- [Docker](/operate/docker/#developer-portal) — how the portal is deployed and where
  `AUTH_SERVER_URL` / `VITE_AUTH_SERVER_URL` point in that setup.
