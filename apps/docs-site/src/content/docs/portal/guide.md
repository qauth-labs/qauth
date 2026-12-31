---
title: Portal guide
description: The developer portal's session model, required environment variables, and every flow it implements, each traced to its route and server action.
sidebar:
  order: 1
lastVerified: '2026-12-31'
---

`apps/developer-portal` (Nx project `developer-portal`) is a TanStack Start + React 19
application. It is where a developer signs in, or starts a sign-up on the realm's hosted pages, and
manages the OAuth clients they use against the auth-server. This page describes what is in the
tree today; there is no prior prose on this app to lean on, so every claim below is traced to a
file.

## The session model

The portal signs developers in through its realm's `/oauth/authorize`, as the system client
(#710; ADR-017 phase F0 and Decision 12). The system client is a `private_key_jwt` client with
the `web_redirect` first-party profile, so the realm shows no consent screen for it. The portal
is a backend for frontend (ADR-019 Decision 3): **the access and refresh tokens never reach the
browser**. They stay in the portal server's session store, and the browser holds only an HttpOnly
cookie with a session id. The ID token passes through the browser once, as the `id_token_hint` of
the sign-out redirect to the realm's end-session endpoint, in a `Location` header no page script
reads. The flow is
`@qauth-labs/node`'s (`apps/developer-portal/src/server/portal-auth.ts:285`,
`createPortalAuth`):

- **Start** (`GET /auth/login`, `apps/developer-portal/src/routes/auth/login.ts`): the server
  sends the browser to the `authorization_endpoint` of the realm's discovery document, with PKCE
  (S256), `state` and `nonce` (`apps/developer-portal/src/server/portal-auth.ts:322`). It asks
  for `openid`, `email` and both developer scopes, and no `resource`, so the token's audience is
  the system client's own: the developer API's. A short-lived login cookie, `__Host-qauth-login`,
  carries what the callback needs. One address may start twenty sign-ins a minute; more get `429`.
- **Callback** (`GET /auth/callback`): the server checks `state` and the `iss` of the response,
  redeems the code at `/oauth/token` with a client assertion signed by the portal's client key,
  and checks the ID token and its `nonce`
  (`apps/developer-portal/src/server/portal-auth.ts:396`). It then starts a session
  (`apps/developer-portal/src/server/portal-auth.ts:417`), ending the one the browser held
  before, and sends the browser to where the sign-in started (`/dashboard` by default; only a
  path of the portal is followed). A callback that fails sends the browser to
  `/login?failed=true`.
- **The cookie**: `__Host-qauth_portal_session`
  (`apps/developer-portal/src/server/portal-auth.ts:92`), `Path=/`, `HttpOnly`, `Secure`,
  `SameSite=Lax`. Its value is the session id, 32 random bytes in base64url, and nothing else.
  On a loopback URL over plain `http` (development), the cookie is `qauth_portal_session`,
  without `Secure`. The session lasts 8 hours at most
  (`apps/developer-portal/src/server/portal-auth.ts:102`).
- **The access token**: a server function takes it from the session
  (`apps/developer-portal/src/server/actions/session.server.ts:14`). When it is due, the server
  refreshes it with a client assertion; one refresh runs at a time per session. When the realm
  refuses the refresh (the refresh token was revoked, the browser session behind it ended), the
  session ends, and the next page goes to `/login`.
- **Sign-out** (`POST /auth/logout`, a form in the signed-in header): only a same-origin post is
  taken (`apps/developer-portal/src/server/portal-auth.ts:427`); any other gets `403`. The
  server revokes the refresh token at `/oauth/revoke` with a client assertion, drops the session,
  clears the cookie, and sends the browser to the realm's end-session endpoint with the ID token
  as `id_token_hint` (`apps/developer-portal/src/server/portal-auth.ts:452`). The realm ends its
  own session there at once and sends the browser back to `/login`, so the next sign-in asks for
  the password again. A sign-out with no session left in the portal (it lapsed, or the portal
  restarted) still sends the browser to the end-session endpoint, without a hint: the realm asks
  it to confirm, then ends its sign-in. A session store that cannot be read fails the sign-out
  rather than clearing the cookie.

The session store is in memory. A restart signs every developer out, and a portal of more than
one instance needs sticky sessions.

Every route under `_authed` (`apps/developer-portal/src/routes/_authed.tsx`) gates on this
session: `beforeLoad` calls `currentUserFn`, which asks the realm's userinfo with the session's
access token, and redirects to `/login` when it returns `null`
(`apps/developer-portal/src/routes/_authed.tsx:17`).

### The start-up check

With sign-in set up, the portal checks the system client's row before it listens
(`apps/developer-portal/src/node-entry.ts:73`; `checkClientRow` at
`apps/developer-portal/src/server/portal-auth.ts:485`). It reads the realm's discovery document,
which must name a revocation and an end-session endpoint, and then revokes a random token with a
client assertion. The realm answers `200` for a token it does not know, and `invalid_client` when
the row does not take the portal's key: another key, another authentication method, or no such
client. Last, it asks the authorization endpoint for a sign-in to its callback,
`<PORTAL_URL>/auth/callback`, with `prompt=none` and no browser session: the realm checks the
client, the redirect URI and the grant before it looks for a person, and answers a request it
takes with `login_required` on the callback. On `invalid_client`, or on any other answer to the
sign-in request (a callback the row does not list, for one), the portal logs why and exits. A
realm it cannot reach yet, or that answers `429` or a `5xx`, is retried every 2 seconds for a
minute (`apps/developer-portal/src/server/startup-check.ts:25`). The check proves the row is a
`private_key_jwt` client that holds the portal's public key and lists its callback. It cannot see
the row's scopes, which the realm reads only once a person is signed in, or its first-party
profile; the migration runner sets both (`web_redirect`), and a row without the profile shows the
consent screen at sign-in.

## Environment variables

The portal's server reads these (`apps/developer-portal/src/server/config.ts`, the sign-in
settings in `apps/developer-portal/src/server/settings.ts`, `PORTAL_TRUST_PROXY` in
`apps/developer-portal/src/server/trust-proxy.ts`):

| Variable                 | Required | Default    | What it does                                                                                                                                                                                                                               |
| ------------------------ | -------- | ---------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `AUTH_SERVER_URL`        | Yes      | —          | Base URL of the auth-server the portal's server functions call. Read at `apps/developer-portal/src/server/config.ts:30`.                                                                                                                   |
| `PORTAL_ISSUER`          | Sign-in  | —          | The issuer of the realm the system client is in, exactly as its discovery document names it: `https`, or `http` on a loopback host.                                                                                                        |
| `PORTAL_CLIENT_KEY_FILE` | Sign-in  | —          | The file holding the system client's private JWK, with its `alg`. The realm holds the public half.                                                                                                                                         |
| `PORTAL_URL`             | Sign-in  | —          | The portal's public origin, with no path: the callback is `<origin>/auth/callback`, and a sign-out returns to `<origin>/login`.                                                                                                            |
| `PORTAL_CLIENT_ID`       | No       | `system`   | The system client's `client_id`: the auth server's `SYSTEM_CLIENT_ID`.                                                                                                                                                                     |
| `PORTAL_TRUST_PROXY`     | No       | —          | Proxy addresses (single IPs, comma-separated) allowed to report the client address. Parsed at `apps/developer-portal/src/server/trust-proxy.ts`; an invalid value stops the server at startup (`apps/developer-portal/src/node-entry.ts`). |
| `PORTAL_TWIN_URL`        | No       | —          | The origin of the portal of the other realm of a sandbox pair: the paired sandbox's on a live realm's portal, the live realm's on the sandbox's. The flow test console's Sandbox/Live switch links to it.                                  |
| `SECURITY_HSTS_ENABLED`  | No       | `true`     | `false` sends no `Strict-Transport-Security` for the portal's host. The auth server's own setting, with the same checks ([Browser security](/operate/browser-security/#the-consoles-and-the-developer-portal)).                            |
| `SECURITY_HSTS_MAX_AGE`  | No       | `31536000` | The `max-age` of that header, in seconds. A value that is not a whole number stops the server at startup, and a blank one is `0`, with which browsers forget the rule.                                                                     |

`AUTH_SERVER_URL` is enforced at startup: `apps/developer-portal/src/node-entry.ts` reads the
configuration before the server listens, and a missing address stops it. Importing `config.ts` reads
nothing, since the bundler can pull that module into a client chunk through the server actions, where
`process.env` is always empty.

The three sign-in variables go together, all or none
(`apps/developer-portal/src/server/settings.ts:259`). With none, the portal starts with sign-in
not set up: its sign-in page says so, and `/auth/login` answers `404`. Some but not all, or a key
file that holds no private key or no `alg`, stops the server at startup. The migration runner
provisions the system client the portal signs in as (`SYSTEM_CLIENT_REDIRECT_URI` with
`SYSTEM_CLIENT_JWKS` or `SYSTEM_CLIENT_JWKS_URI`): the callback, the sign-out page of each
callback's origin, the developer API's audience, the portal's scopes, and the hosted flow
`register`, without which the realm refuses the portal's sign-up.

## Flows

### Sign up → sign in → sign out

- **Sign up** (`GET /register`, `apps/developer-portal/src/routes/register.ts`) is a route of the
  server, not a page. It starts a sign-in as `/auth/login` does, under the same per-address limit,
  with `prompt=create` (`apps/developer-portal/src/server/portal-auth.ts:385`): the realm's hosted
  pages take the address, mail it a code and ask for a password, and the browser comes back to
  `/auth/callback` with a code like any other. A developer who is signed in goes to `/dashboard`.
  While the realm offers no sign-up, or its discovery document cannot be read, the browser goes to
  `/login`. The portal has no form for a registration, and no email verification page.
- **Sign in** (`/login`, `apps/developer-portal/src/routes/login.tsx`) — see the session model
  above. The page has one button, a form that starts the sign-in at `/auth/login`
  (`apps/developer-portal/src/routes/login.tsx:74`); the realm's own sign-in page takes the
  password. After a sign-in that did not finish, the page says so without saying why. The "Create
  account" link to `/register` shows only while the realm allows sign-up
  (`apps/developer-portal/src/routes/login.tsx:87`): the portal reads `prompt_values_supported` in
  the realm's discovery document, which lists `create` only then, and keeps the answer for five
  minutes.
- **Sign out** is a form in the authed layout's header
  (`apps/developer-portal/src/routes/_authed.tsx:85`) that posts to `/auth/logout`.

### The portal's address and the dashboard

`/` (`apps/developer-portal/src/routes/index.tsx`) draws no page: it sends a developer with a live
session to `/dashboard` and anyone else to `/login` (#1512). `/dashboard`
(`apps/developer-portal/src/routes/_authed/dashboard.tsx`) lists the portal's tools, each card with
the link that opens it: OAuth clients, API keys (they are on each client's own page, so the card
leads to the client list), resource servers, the CIMD validator and the token inspector.

A person's own consents are not in the portal. They belong to the person's account, so the account
console's connected apps page lists and disconnects them for every user (#691,
[ADR-020 §3](/reference/records/adr/020-ui-surfaces-and-acceptance-criteria/)).

### OAuth client management

All of `/clients` sits under the `_authed` layout.

- **List** (`/clients`, `apps/developer-portal/src/routes/_authed/clients.index.tsx`) calls
  `listClientsFn` on mount and renders one card per client.
- **Create** (`/clients/new`, `apps/developer-portal/src/routes/_authed/clients.new.tsx`) is the
  type-first add-app wizard (#603) that the admin console shares
  (`libs/ui/src/client-wizard/add-app-wizard.tsx`). It asks what the developer is building: a web
  app with a backend, a single-page app, a mobile or desktop app, an MCP server, an agent or a
  machine client. The answer sets the client: a single-page app, or a mobile or desktop app, is a
  public client (with a note that a backend for frontend is the recommended pattern for the
  first); an agent authenticates with `private_key_jwt` alone and is offered no secret method; a
  machine client gets `client_credentials` and no redirect URI. Every client that signs people in
  requires PKCE. A web app's, a single-page app's or an agent's redirect URIs are `https`: the
  wizard takes a loopback URL only for a development client, which the portal does not make (the
  server accepts one in any environment under ADR-008's loopback carve-out, and the full form
  registers it). A mobile or desktop app's may be a private-use scheme named after a domain, a
  loopback URL or `https` (RFC 8252). The developer API creates every client in production and
  sets no DPoP, agent flag or keys (#384), so the review names what the realm's admin sets. The
  wizard submits to `createClientFn`, then shows the client ID, the secret once when the client
  authenticates with one (never a `private_key_jwt` client's), and a snippet for what was built
  (`snippetsForApp`, `libs/ui/src/sdk-snippets/index.ts`). An MCP server is registered as a
  resource server, not as a client: the wizard says so and links to the resource server
  registration (below). When a create gets no answer, the client may have been made or not: the
  wizard and the full form say so, link to the client list and offer no second create.
  `?type=<answer>` opens the wizard at an answer's details, and `?form=advanced` keeps the full
  form, which shows the one-time secret reveal (below) before routing to the new client's detail
  page.
- **Detail** (`/clients/$clientId`,
  `apps/developer-portal/src/routes/_authed/clients.$clientId.tsx`) loads one client via
  `getClientFn` and is also where edit, delete, the client's secrets (its Credentials), and API-key
  management all live.
- **Edit** is the same detail page in an editing state, submitting to `updateClientFn`
  (`apps/developer-portal/src/routes/_authed/clients.$clientId.tsx:93`, the `handleSave`
  function).
- **Delete** is a confirmation modal calling `deleteClientFn`
  (`apps/developer-portal/src/routes/_authed/clients.$clientId.tsx:125`, the `handleDelete`
  function); the modal's own copy says the deletion "cannot be undone."

Every client-management server function (`apps/developer-portal/src/server/actions/clients.server.ts`)
follows the same shape: read the access token out of the signed session cookie
(`apps/developer-portal/src/server/actions/clients.server.ts:22`), return an `UNAUTHENTICATED`
result if it's missing or expired, and
otherwise proxy the call to the auth-server with `Authorization: Bearer <token>`. The access
token is attached server-side on every request; the browser never sees it.

### Resource servers

An MCP server, or any API that takes the realm's access tokens, is registered as a resource server
(#605). The pages sit under the `_authed` layout, and the header links them.

- **List** (`/resource-servers`,
  `apps/developer-portal/src/routes/_authed/resource-servers.index.tsx`) loads the developer's own
  resource servers on the server (`listResourceServersFn`) and shows each with its status.
- **Register** (`/resource-servers/new`,
  `apps/developer-portal/src/routes/_authed/resource-servers.new.tsx`) asks for the server's URL
  (its resource indicator, the audience of the tokens it takes), a name, and its scopes, one a
  line: the scope, a space, then the words a user is asked to allow. The page refuses a form it
  cannot read before it sends anything (`apps/developer-portal/src/components/resource-server-form.ts`),
  and the developer API refuses a URL that is not `https` (an `http` URL of a loopback host only in
  a development realm), one with a fragment or a trailing slash, one the realm already registers or
  names as another party's client's audience or `client_id`, one of QAuth's own scopes, a scope the
  realm already holds for someone else (in its scope catalog, or defined or listed by a resource
  server or a client the developer does not own), and a developer's 21st resource server. The add-app wizard's MCP server answer leads
  here.
- **Detail** (`/resource-servers/$resourceServerId`) says where the server stands: pending until an
  admin approves it while the realm asks for an approval (`resourceServers.approvalRequired`, on by
  default), and its scopes are not granted for it until then; approved; rejected, which a change submits again; or disabled, which only an
  admin undoes. It lists the scopes, and gives the protected resource metadata (RFC 9728) the
  server publishes, with its URL, and the `@qauth-labs/resource-guard` configuration that publishes
  them, each ready to copy. The metadata is what resource-guard serves for that configuration
  (`protectedResourceMetadata`, `libs/ui/src/sdk-snippets/protected-resource-metadata.ts`, held to
  the SDK by its unit test). Another developer's resource server answers 404, and the page says it
  was not found.

The developer is told by mail when an admin approves or rejects one of their resource servers.

### The flow test console

`/flow-test` (`apps/developer-portal/src/routes/_authed/flow-test.tsx`, #715) runs the
authorization code flow with PKCE (S256) against one of the developer's own clients and shows each
step. The portal's server is the client in the run (`apps/developer-portal/src/server/flow-test.ts`):

- **Which client may run.** The page reads the realm through the developer API
  (`GET /developer/v1-rc.1/realm`): its name and issuer, whether it is a paired sandbox, and
  `flowTestEnvironments`, the effective environments (ADR-008) whose clients the console runs
  there. A live realm runs development and staging clients; its sandbox (ADR-019 Decision 11) runs
  production clients too. So the console never makes a live realm's production tokens, which that
  realm's resource servers accept. The portal's server checks the rule when a run starts and again
  before the code is exchanged, whatever the page shows. The client must also be on, take the
  authorization code grant, authenticate with no secret or a client secret
  (`client_secret_basic`, `client_secret_post`), and list the console's redirect URI,
  `<PORTAL_URL>/flow-test/callback`, which the page shows ready to copy. A `private_key_jwt`
  client cannot run: the portal does not hold its key.
- **The request.** The server makes the `state` and the code verifier and keeps both in the run,
  in its own memory beside the portal session (`apps/developer-portal/src/server/flow-test-runs.ts`).
  The verifier leaves the server only in the token request. The `state` goes out in the
  authorization request, whose parameters the page lists, and comes back with the realm's answer;
  nothing on the page or in its address carries the run. The page sends the browser to the realm.
- **The answer.** The realm sends the browser to `GET /flow-test/callback`. The server checks
  `state` first, then `iss` (RFC 9207): the realm's issuer, and required when its discovery says it
  sends one. A mismatch stops the run, and its code is never used. The code stays in the run and
  the browser goes on to `/flow-test`.
- **The exchange.** The code and the verifier leave the run as the exchange starts, so each is
  sent once. A confidential client's secret is pasted for this run: it goes to the token endpoint
  in that one request and is kept and logged nowhere.
- **The tokens.** The token response goes to the page once and is not kept. The page decodes the
  access token and the ID token in the browser (`apps/developer-portal/src/components/jwt-decode.ts`),
  each labelled as a test token with a copy button; no signature is checked there.
- **Failures.** Each refusal and each OAuth error the realm answers is shown with its code and a
  hint (`apps/developer-portal/src/components/flow-test-errors.ts`). Log lines name the stage and
  the error code alone.

A run lasts ten minutes. A new run replaces the last; signing out, or a new sign-in in the same
browser, drops it. The page shows the active realm and, on a realm of a sandbox pair, the
Sandbox/Live switch, which links to the other realm's portal (`PORTAL_TWIN_URL`): each realm of a
pair has a portal of its own, since the two share no users.

### The one-time secret reveal and the Credentials section

A confidential client's secret is shown exactly once — at creation
(`libs/ui/src/client-wizard/add-app-wizard.tsx:1010`, the wizard's last step, or
`apps/developer-portal/src/routes/_authed/clients.new.tsx:229`, the full form's `SecretReveal`) or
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
`apps/developer-portal/src/routes/_authed/clients.$clientId.tsx:244`) lists them with their
label, when each was added and when it last authenticated the client, and offers **Add a secret**
(while fewer than two are held) and **Retire** (while two are). Rotating a secret is therefore:
add a second one, move the app to it, wait until the old one's last use stops moving, then retire
the old one. While the auth servers are being upgraded to the release that brings this, a server
of the previous release accepts only the first secret: an app moves to the second once the upgrade
is done. A retired secret answers `invalid_client` from then on; the only secret is never
retired. There is no "view secret again" affordance anywhere: the list carries no value, and the
detail view says the secrets are "Managed under Credentials below. A value is shown only once,
when it is created." (`apps/developer-portal/src/routes/_authed/clients.$clientId.tsx:235`). A
public client (`tokenEndpointAuthMethod === 'none'`) has no secret and no Credentials section
(`apps/developer-portal/src/routes/_authed/clients.$clientId.tsx:233`).

The absence of a "view again" button is a UI convenience, not the guarantee. "Never retrievable"
is enforced two levels below it, and neither is client-side:

- **At the type level**, the portal's own client for the developer API's clients distinguishes the
  shapes.
  `OAuthClient` (`apps/developer-portal/src/server/auth-server-client.ts:87`) — what every list
  and get call returns — has no `clientSecret` field at all; the comment above it says why:
  "deliberately absent here — it only exists on {@link ClientWithSecret}"
  (`apps/developer-portal/src/server/auth-server-client.ts:84`). `ClientWithSecret`
  (`apps/developer-portal/src/server/auth-server-client.ts:168`) is a distinct type, returned
  **only** by the create call, and `ClientSecretWithValue`
  (`apps/developer-portal/src/server/auth-server-client.ts:190`) only by the add of a secret.
  There is no portal API call that can ask for a client or its secrets and get a value back
  outside those two responses — the types the other calls return cannot carry one.
- **On the auth-server**, where the actual guarantee is enforced: a client create (`POST` on the
  developer API's clients, or the deprecated `/api/clients`) and the add of a secret generate
  the secret, hash it with Argon2id, and keep the plaintext only in a local variable
  (`generateClientSecret`, `apps/auth-server/src/app/helpers/client-secrets.ts:105`). Only the hash
  is passed to the repository (`apps/auth-server/src/app/helpers/developer-clients.ts:456` for a
  client, `apps/auth-server/src/app/helpers/client-secrets.ts:144` for a secret); the plaintext is
  spread into the HTTP response once (`apps/auth-server/src/app/routes/developer/clients.ts:281`
  and `apps/auth-server/src/app/routes/developer/client-secrets.ts:160`, and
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
(`apps/developer-portal/src/routes/_authed/clients.$clientId.tsx:252`). Its own doc comment
describes the gate:

> Environment gating: the create form renders ONLY when `client.staticApiKeysAllowed` is true (a
> `development` client). For a `staging`/`production` client the form is replaced with guidance
> to use the OAuth `client_credentials` grant. As defense-in-depth, a `403` from the mint endpoint
> is still handled gracefully (it surfaces the same guidance), so the UI stays correct even if the
> gate flag is stale.
> — `apps/developer-portal/src/components/api-keys-section.tsx:43`

A newly created key's plaintext is shown once, in the same non-dismissible-modal pattern as the
client secret (`apps/developer-portal/src/components/api-keys-section.tsx:305`); the list
view afterwards only ever shows the masked `prefix…last4` form. Revoking a key
(`apps/developer-portal/src/components/api-keys-section.tsx:121`, the `handleRevoke` function) is
an idempotent soft-delete — a revoked key is still listed, marked "Revoked," and cannot
authenticate again.

## See also

- [Environment-Aware Authorization](/operate/environment-authorization/) — the ADR-008 policy
  that gates static API keys.
- [Hosted UI](/integrate/hosted-ui/) — the sign-in and consent pages, and the
  `__Host-qauth_session` cookie.
- [Docker](/operate/docker/#developer-portal) — how the portal is deployed and where
  `AUTH_SERVER_URL` points in that setup.
