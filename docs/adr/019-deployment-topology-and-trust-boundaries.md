# ADR-019: Deployment Topology, Trust Boundaries and Key Custody

**Status:** Accepted 2026-10-11 — records the maintainer's decisions of 2026-10-08, 2026-10-09 and 2026-10-10.  
**Date:** 2026-10-09  
**Authors:** QAuth Team

> Nothing below was implemented when this record was accepted; the amendments below record what has
> been built since. This record fixes six things:
>
> - where a realm lives on the wire;
> - who owns the browser session;
> - how sign-in screens reach the engine;
> - who may administer what;
> - how roles split across machines;
> - where keys live.
>
> For production, it supersedes the environment-variable key model of
> [ADR-001](./001-jwt-key-management.md). See Decision 9.
>
> **Amended 2026-10-09** with the effects of the maintainer's 2026-10-09 answers to ADR-014 to
> ADR-017. Those records hold the reasons.
>
> - Decision 3: a realm's `ssoMaxLifespan` also caps refresh families, and "sign out everywhere"
>   is defined.
> - Decision 7: the Authority Tree's realm-admin powers map onto the permission catalog.
>
> **Amended 2026-10-10** with the maintainer's answers on the UI scope, given on 2026-10-09 and
> 2026-10-10. ADR-020 records the screens.
>
> - Decision 3: one browser may hold several accounts' sessions for a realm.
> - Decision 5: the UI list, the theme tier and the federation section of the admin console.
> - Decision 7: a two-admin approval rule for security operations.
> - Decision 8: event delivery through a transactional outbox and a delivery role.
> - Decision 9: two more key purposes.
> - New Decisions 10 to 12: where settings live, the paired sandbox realm, and plugins.
>
> **Amended 2026-10-19** with the maintainer's decision of 2026-10-11 on simple mode. Decision 1
> gave simple mode one realm and one host, and Decisions 3 and 5 made the admin console a client of
> a separate operator realm.
>
> - Decisions 1, 3 and 5: in simple mode the default realm is also the operator realm. Adding a
>   second realm splits the two; Decision 1 names that step, and the upgrade guide documents it.
>
> **Amended 2026-10-19** with the maintainer's decision of 2026-10-11 on the bot challenge. ADR-017
> Decision 7 holds the engine's side.
>
> - Decision 5: the reference ceremony app ships a same-origin proof-of-work challenge. An operator
>   may name script hosts for a hosted challenge provider. They apply to the sign-up and sign-in
>   pages only, and the default is empty. A required challenge needs JavaScript.
>
> **Amended 2026-10-20** with the maintainer's decision of 2026-10-11 on the error format.
> Decision 7 defined the API families and did not say how they report errors.
>
> - Decision 7: the API families, and every other route that is not an OAuth protocol endpoint,
>   answer an error with an RFC 9457 problem details document that carries a stable `code` and a
>   `trace_id`. OAuth protocol endpoints keep the error shape their specification defines.
>
> **Amended 2026-10-22** with the maintainer's decision, taken in the review of this amendment, on
> what may be cached. Decision 5 put `Cache-Control: no-store` on every `/ui/*` response, hashed
> assets included. That defeated the browser cache and worked against the per-page size budget of
> ADR-020 §5.
>
> - Decision 5: pages and API answers keep `no-store`. A static file whose name carries a hash of
>   its content may be cached as immutable. The proxy decides which responses qualify.
>
> **Amended 2026-10-24** with the maintainer's decision of that day: before 1.0.0 every
> QAuth-defined version is a release candidate (ADR-018 §5).
>
> - Decision 4 and the open questions: the Interaction API is served at `/interaction/v1-rc.<M>`
>   until the release that ships 1.0.0, which serves `/interaction/v1`.
>
> **Amended 2026-10-24** with the maintainer's decision of that day on key variables that change
> after the import. Refusing them closed the only way to replace a signing key, because rotation
> through the store has not shipped yet. A warning replaces the refusal until it ships.
>
> - The answer on existing issuers: until manual rotation and emergency retirement ship, a key
>   variable that holds a new signing key replaces the store's active key of its algorithm at boot.
>   The replaced key is retired and leaves the JWKS at once, as a variable change took it out of
>   the JWKS before the key store, and the server warns. Once they ship, the boot refuses such a
>   variable again.
>
> **Amended 2026-10-24** with the maintainer's decision of that day on the OpenTelemetry export of
> events (#541). Decision 8 sends every outbound call that configuration causes through the egress
> client, but an operator's collector usually sits on a private network, often on plain `http`,
> which the client refuses, and its allowlist names hosts per realm while the collector serves the
> whole deployment.
>
> - Decision 8: the operator's telemetry export (OTLP) is outside the egress client. Its
>   destination comes only from deployment configuration, never from a realm admin, a client or an
>   end user. It follows no redirect, and caps the time and the size of each export's response.
>
> **Amended 2026-10-26** with the maintainer's decision on the admin scope names. Decision 7 named
> the scopes `admin:read`, `admin:write` and `admin:security`. Other servers use `admin:` for
> scopes of their own, such as GitHub's `admin:org`, so reserving that prefix would have refused
> ordinary scopes.
>
> - Decision 7: the admin API's scopes are `qauth:admin:read`, `qauth:admin:write` and
>   `qauth:admin:security`. Only the `qauth:` namespace is reserved, in any case: a realm's dynamic
>   registration allowlist cannot hold a scope in it, and discovery never lists one. Dynamic
>   registration drops such a scope like any other scope outside the allowlist, and registers the
>   client with the rest; it does not refuse the request.
>
> **Amended 2026-10-27** with the maintainer's decision of that day on the key custody adapters
> (#481, #578). Decision 8 sends every outbound call that configuration causes through the egress
> client, but a KEK custody adapter's key service serves the whole deployment, while the egress
> allowlist opens destinations per realm and a KEK has no realm.
>
> - Decision 8: the calls a KEK custody adapter (`libs/keys/*`, loaded by `KEK_PROVIDER`) makes to
>   its key service are outside the egress client. Their destination is deployment-wide operator
>   configuration, never caused by a request, a realm admin, a client, an end user or a fetched
>   document. The adapter carries its own transport limits: TLS only, with an operator-set CA file
>   where the service needs one, no redirect followed, and capped time and size of each response.
>   An adapter package stays free of server dependencies.
>
> **Amended 2026-11-01** with the internal listener (#496, PR #936), which carries Decision 8's
> mutual-TLS traffic between the roles. Decision 8 sends every outbound call that configuration
> causes through the egress client, which refuses the private addresses the roles reach one another
> on.
>
> - Decision 8: traffic between QAuth's own roles over the internal listener is not an outbound call
>   to a configured third party, and stays outside the egress client. The internal client reaches
>   only a role of the same deployment, such as the signer service at `SIGNER_URL`, set by the
>   operator and never by a realm admin, a client, an end user or a fetched document. It uses mutual
>   TLS 1.3 only, knows the server by a pinned certificate SAN, follows no redirect, never leaves
>   the base URL's path, and caps the time and the size of each response.
>
> **Amended 2026-11-01** with the maintainer's decision of that day on a realm's mail transport
> (#529, PR #937). A realm's SMTP relay is read from its policies, so once the admin API writes them
> (#517) a realm admin chooses the host. The egress client speaks HTTP only.
>
> - Decision 8: a realm's SMTP connection is outside the egress client and applies the same
>   destination rules itself. It resolves the host for each message, checks every address and
>   connects only to a checked public unicast address, with the host name as the TLS server name. A
>   private, loopback or link-local host is reached only when the operator lists it in
>   `SMTP_ALLOWED_HOSTS`, and a cloud metadata address never. STARTTLS is required unless the
>   operator sets `SMTP_ALLOW_PLAINTEXT`. Neither switch is a realm setting.
>
> **Amended 2026-11-04** with the maintainer's decision of 2026-11-02 on the step read's rate limit
> (#982). Decision 6 has the ceremony app's server read the current step for every browser, so the
> read counted per interaction, and one address could spend a fresh count on each random
> well-formed id.
>
> - Decision 6: the step read counts per realm and address, at the authorization endpoint's budget,
>   unless its client address (`request.ip`, as `TRUST_PROXY` resolves it, so the ceremony app
>   server's own address and never the proxy's; no other forwarded header) is one of the ceremony
>   app server's egress addresses, which the operator lists in `CEREMONY_APP_PEERS`. A listed peer's
>   read counts per interaction, under `CEREMONY_APP_PEER_RATE_LIMIT` reads a minute. The two are
>   set together, as ADR-017 Decision 7 has `FIRST_PARTY_BACKEND_PEERS` and its cap; the list is
>   empty by default. It applies to the step read only: the personal read, the answer and the
>   cancel carry the flow cookie, which the proxy strips from requests to the ceremony app, so only
>   the browser makes them, and they count per address.
> - QAuth bounds a listed address's step reads per interaction only, and cannot tell apart the
>   browsers behind it. The ceremony app's server limits the step reads it makes for each browser
>   itself, so a browser that hands it random ids does not cost QAuth a Redis read each. The list
>   never holds the reverse proxy's address or a range browsers reach QAuth from: every caller
>   from a listed address counts per interaction.
>
> **Amended 2026-11-04** with the maintainer's decision of that day on back-channel logout (#624):
> follow OpenID Connect Back-Channel Logout 1.0 as it is written. Decision 9 gave logout-token
> signing to the SET key, so that the delivery role could ask the signer for event tokens and never
> for a token of the token key. §2.4 says the keys that sign ID tokens sign logout tokens too, and a
> relying party verifies them at the realm's `jwks_uri` (§2.6), which holds no SET key
> (#865).
>
> - Decision 9: the access-token and ID-token key signs logout tokens, in the ID tokens' algorithm.
>   The SET key signs Security Event Tokens only. The realm JWKS and the SSF transmitter's JWKS are
>   unchanged.
> - Decision 9: the signer's grants name token types, not keys. The delivery role may have a
>   logout token signed with the token key and a SET with the SET key, and nothing else: no access
>   token, ID token or ID-JAG. The API role signs no logout token. The signer holds both kinds of
>   event token to their claims: no grant claim and no `nonce`, an `events` object, and for a
>   logout token the back-channel logout event alone, at most two minutes of life and no claim
>   outside its own (`aud`, `iat`, `exp`, `jti`, `events`, `sub`, `sid`).
> - What the delivery role can still do with the token key, if it is compromised, is sign logout
>   tokens for any client and session of its realm: a forged sign-out, never a sign-in.
>
> **Amended 2026-11-07** with the refresh-token rule of RFC 10017 (OAuth 2.0 for Browser-Based
> Applications, BCP) §6.3.2.3, which OAuth 2.1 `-17` §9.3.2 imports (#928, milestone v0.2 by the
> maintainer's decision). Decision 3 let a refresh family slide whenever its realm sets no
> `ssoMaxLifespan`, and the rule forbids a rotated token of a browser-based application to
> outlive the family's first token.
>
> - Decision 3: a browser-based client's refresh family never slides, whatever the realm sets.
>
> **Amended 2026-11-13** with the maintainer's decision of that day on a provider-issued key
> (#1073). Decision 9 pre-publishes the next signing key in JWKS before it signs, so a verifier
> that reads the JWKS knows the key first. A provider such as Sign in with Apple issues the
> client's `upstream_client_assertion` key itself and holds its public half before QAuth holds the
> key; it never reads QAuth's JWKS for it. The window would protect nothing there, and would keep a
> wrong, revoked or leaked provider key signing for its length.
>
> - Decision 9: the switch to a provider-issued key waiting as `next` runs as soon as it is
>   approved, with no pre-publication window. Keys QAuth generates keep the overlap.
>
> **Amended 2026-11-16** with the maintainer's issue of 2026-11-12 on account closing at a relying
> party (#1090). Decision 7 runs a service account's security operation only after a human
> approves it. A relying party that closes a person's account on its own side deletes the account
> on its realm the moment the person confirms, as a service account; had a human to approve each
> deletion, the account would stay alive and signed in until one did, while the relying party has
> already told the person it is gone.
>
> - Decision 7: one security operation runs with no approval. A service account that holds the
>   built-in role `account-closer`, which grants `users.delete` alone, on one realm deletes that
>   realm's accounts unattended. The operator grants it on the host, on one named realm, never on
>   every realm. A person who holds the role, a grant on every realm and a service account whose
>   client registered itself run every deletion with its approval. The two-admin rule still binds
>   it: where the realm makes a second admin mandatory for `users.delete`, the deletion needs its
>   approvals from anyone, so one admin of the realm can switch the unattended deletion off by
>   adding it to the mandatory set. The deletion still refuses a service account's account and an
>   admin's, and its audit row names the service account.
>
> **Amended 2026-12-13** with #1021, the maintainer's decision of that day on where a hosted bot
> challenge's script runs. The 2026-10-19 amendment let it run on the sign-up and sign-in pages.
> The reference proxy could not keep it there: those pages share one path with a password reset,
> consent and the logout confirmation, so the provider's script was allowed on all of them.
>
> - Decision 5: no ceremony page on a realm host allows a third-party script. The `captcha` step's
>   page frames a document of a challenge host, a host other than every realm host, and that
>   document alone names the provider's script hosts. The interaction page's CSP gains the
>   challenge host as its one frame source. The provider's script leaves the realm's trusted
>   computing base.
>
> **Amended 2026-12-16** with ADR-020's amendment of that day, the maintainer's decision on the
> surfaces' client keys (#677). A surface with a BFF (the account console, the admin console and
> the developer portal) is a confidential client: it authenticates to the token endpoint with
> `private_key_jwt`, so it holds its own client key. Two sentences below read wider than they
> mean; neither forbids that key.
>
> - Decision 5: "the console holds no keys" is about the federation signer's keys.
> - Decision 9: "the admin, UI and interaction roles hold no private keys" is about the keys this
>   decision keeps per realm and per purpose. A BFF's client key is not one of them (ADR-020 §1).

## Context

QAuth's 1.0 is aimed at self-hosting developers. Its stability promise is a wire-level promise. An
independent external security audit covers it before 1.0.

A promise of that kind needs a written topology first. Some parts of the topology cannot change
after 1.0 without breaking deployed clients, passkeys or federation partners:

- the host a realm's issuer lives on;
- the host a passkey is bound to;
- the origin that owns the browser session;
- the API a sign-in screen uses to reach the engine.

Two browser rules shape most of the answers below.

- A `__Host-` cookie must carry `Path=/` and no `Domain` attribute. It belongs to a whole host,
  never to a path.
- A WebAuthn relying-party ID (RP ID) is the page's host or a parent domain of it. A passkey works
  only under the RP ID it was registered for.

So two realms on one host would share one session cookie and one RP ID.

### What exists today and what this record changes

| Area                      | Today                                                                                                                                                                           | This record                                                                                                                      |
| ------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| Realm, host, issuer       | One issuer per deployment, from `JWT_ISSUER`. Requests resolve to the default realm through `getOrCreateDefaultRealm`, named by `DEFAULT_REALM_NAME`.                           | One host and one issuer per realm (Decision 1).                                                                                  |
| Custom domains            | MVP-PRD defers them to Phase 6+.                                                                                                                                                | In 1.0 (Decision 1).                                                                                                             |
| Passkeys                  | No passkey sign-in.                                                                                                                                                             | RP ID is the realm's exact host, locked after the first enrolment (Decision 2).                                                  |
| Browser session           | `__Host-qauth_session`, HMAC-signed with `SESSION_COOKIE_SECRET`. Session data lives only in Redis. The auth server does not use the `sessions` table.                          | Lives only on the realm's auth host. Postgres is the source of truth and Redis a cache (Decision 3).                             |
| Developer portal session  | The `__Host-qauth_portal_session` cookie carries the access and refresh tokens, HMAC-signed with `PORTAL_SESSION_SECRET`.                                                       | Tokens move server-side. The cookie carries only a session id (Decision 3).                                                      |
| Logout                    | No end-session endpoint. `POST /auth/logout` revokes the user's refresh tokens.                                                                                                 | RP-initiated logout and OIDC Back-Channel Logout 1.0. No front-channel logout (Decision 4).                                      |
| Sign-in screens           | The auth server renders `/ui/login`, `/ui/consent`, `/ui/resume/{handle}`, `/ui/wallet-login` and `/ui/wallet-link` itself.                                                     | A separate reference ceremony app on the public Interaction API (Decisions 5 and 6).                                             |
| Resuming an authorization | A Redis pending-authorization stash, picked up by `/ui/resume/{handle}` after sign-in.                                                                                          | Replaced by the Interaction API (Decision 6).                                                                                    |
| Management API            | `/api/clients`, with its API-key routes, and `/api/consents` accept only the portal's system-client token (`assertManagementToken`). `roles` and `user_roles` are not enforced. | Three API families, one audience per token. Admin access by scope and role, DPoP-bound, passkey-gated (Decision 7).              |
| Scale-out                 | Every auth-server instance serves every route and reads every key.                                                                                                              | Roles of one codebase over one transactional store (Decision 8).                                                                 |
| Keys                      | Read from environment variables or files on every instance. Retired keys are not published, named or used to verify (three gaps, below).                                        | Per realm and per purpose, envelope-encrypted in Postgres, held by a signer role, rotated every 90 days by default (Decision 9). |
| Settings                  | Most policies are environment keys: `ACCESS_TOKEN_LIFESPAN`, `REFRESH_TOKEN_LIFESPAN`, `REQUIRE_VERIFIED_ACCOUNT`, `PASSWORD_MIN_SCORE`, `EMAIL_FROM_*`, `SMTP_*` and `CIMD_*`. | Deployment switches stay in the environment. Realm policies live on the realm row (Decision 10).                                 |
| Sandbox                   | None.                                                                                                                                                                           | A paired sandbox realm with its own host, issuer and keys (Decision 11).                                                         |
| Plugins                   | `CredentialProvider` implementations compiled into the auth server.                                                                                                             | Operator-installed, in-process plugins on the AuthMethod contract (Decision 12).                                                 |

Today's key and secret variables include:

- `JWT_PRIVATE_KEY`, `JWT_RS256_PRIVATE_KEY` and `JWT_MLDSA_PRIVATE_KEY`;
- `OID4VP_VERIFIER_SIGNING_KEY` and `OID4VP_RESPONSE_KEY_SECRET`;
- `SESSION_COOKIE_SECRET` and `PORTAL_SESSION_SECRET`.

The JWT plugin can already publish retired keys under their own `kid`. A rotation still forces
users to sign in again, because of three separate gaps. ADR-001's status note records them.

- **Not wired.** No configuration key holds a retired key or the Ed25519 key's `kid`, and the app
  passes neither to the plugin. The JWKS holds only the active keys.
- **Not named.** Access tokens and EdDSA ID tokens carry no `kid` header, so a token cannot name
  the retired key that signed it.
- **Not verified.** The server's own checks verify with the active key only. A retired key would be
  published but would not verify.

Status 2026-10-31: all three gaps are closed. Each realm publishes its own keys and every token
names its key (#491); the server verifies with the realm's active keys and its retired keys still
inside their retention, picked by `(kid, alg)` (#492). ADR-001's status note has the details.

## Decision

### 1. Realm, host and issuer

- Each realm has its own host and its own issuer.
- The host is a subdomain or any hostname the operator configures. Custom domains are part of 1.0.
  Only operator-realm admins assign a realm's host. Hosts are unique across all realms, sandbox
  twins included, and a wildcard host is refused.
- A single-realm simple mode uses the deployment's configured host as the default realm's issuer.
  That is the host of the configured issuer, never the host a request names.
- In simple mode the default realm is also the operator realm. Decided 2026-10-11 (maintainer). Its
  admins are operator-realm admins, its service accounts live in it (Decision 7), and the admin
  console is a client of it (Decisions 3 and 5). Simple mode needs no second realm or host for
  administration.
- Adding a second realm splits the operator realm from the default realm. This step is the
  operator-realm split. The default realm keeps its host and its issuer, which are permanent
  (below). The operator realm becomes a realm of its own, on a host of its own. The upgrade guide
  documents the split.
- QAuth needs a dedicated host. It never runs under a path of a shared host.
  - `__Host-` cookies need `Path=/`.
  - WebAuthn RP IDs are host-scoped.
- Path-based realms are rejected. For example, Keycloak uses the `/realms/{name}` form. Realms on
  one host would share the session cookie and the RP ID.
- A realm's issuer host is permanent. Changing it breaks issued tokens, registered clients, enrolled
  passkeys and federation identity.

How a request finds its realm:

- A request belongs to the realm whose configured host, or one of whose configured endpoint hosts
  (Decision 8), equals the request's authority. The match is exact and case-insensitive, on the
  port-less ASCII form of the host. The authority is the `Host` header (`:authority` in HTTP/2). A
  forwarded host counts only when the hop that sent it is listed in `TRUST_PROXY` (Decision 8).
- Endpoint hosts are assigned and kept unique like realm hosts, and a server-to-server caller
  addresses the realm by one of them. An internal host name is configured the same way. For
  example, the developer portal's server reaches the auth server at `AUTH_SERVER_URL`
  (`http://auth-server:3000` in the Compose file); the operator configures that name as an endpoint
  host of the realm, and those calls keep working. An endpoint host answers no browser-session
  endpoint of Decision 8 (authorize, the ceremony UI, end-session and approval); a request for one
  there gets 421.
- The internal admin listener is not routed by host: it takes the realm from the request, within
  the caller's grant (Decision 7).
- A request that matches no realm host or endpoint host is refused with `421 Misdirected Request`.
  It gets no realm context: no cookie, no discovery and no fallback to the default realm. Simple
  mode refuses every host but its configured host and endpoint hosts in the same way. Only the
  health endpoints, which carry no realm data, answer on any host.
- No URL is built from the request. The issuer, the discovery and JWKS URLs, every endpoint URL,
  the links in mail, redirect targets, `verification_uri`, the WebAuthn origin and RP ID checks,
  and cookie attributes all come from the realm row.
- Every lookup by a user, client, session, consent or refresh-family id also takes the resolved
  realm id. A session, cookie or token that belongs to another realm is rejected.

### 2. Passkey RP ID

- The RP ID is the realm's exact host by default.
- A parent domain is allowed only by explicit operator opt-in, with a warning.
- The RP ID is locked after the first passkey enrolment in that realm.

A parent-domain RP ID lets every host under that domain request assertions for the realm's
passkeys. A changed RP ID orphans every passkey already enrolled.

### 3. Session ownership and storage

Ownership:

- The browser session lives only on the realm's auth host.
- Its cookie is a `__Host-` cookie with no `Domain` attribute.
- There is no SSO across realms. A realm trusts another only through upstream OIDC or OpenID
  Federation.
- Every other UI keeps its own BFF session, with its tokens stored server-side.
- The admin console is a client of the operator realm. In simple mode that is the default realm.
  After the operator-realm split it is a separate realm, on its own host (Decision 1).
- The developer portal follows the same rule. Its tokens move server-side, and its cookie carries
  only a session id. This lands with ADR-017 F0.

Storage:

- Postgres is the source of truth for sessions.
- Redis is a cache in front of it.
- Last-seen updates are throttled.

Today browser sessions live only in Redis. The `sessions` table exists in the schema, but the auth
server does not use it.

Lifetime and sign-out everywhere, decided 2026-10-09 (maintainer):

- When a realm sets `ssoMaxLifespan`, that limit also caps the realm's refresh-token families.
  Today the `realms` table has the column, but no code reads it.
- A browser-based client's refresh family never slides, whatever the realm sets. Added
  2026-11-07 (#928) for RFC 10017 §6.3.2.3 and OAuth 2.1 `-17` §9.3.2: a rotated refresh token of
  a browser-based application must not outlive the family's first token.
  - A browser-based client is a public client (`token_endpoint_auth_method` `none`) with a
    redirect URI that is not a native app's, in practice an `https` one. A public client whose
    every redirect URI is an `http` loopback one (RFC 8252 §7.3) or a private-use scheme one
    (§7.1) is a native app. A client with both kinds is browser-based.
  - Each rotated token of a browser-based client expires no later than the token it replaces, so
    no token of the family expires after the first one. The family then lasts the realm's refresh
    lifetime from its start at most, and a shorter `ssoMaxLifespan` or browser session still ends
    it sooner. A realm that raises its refresh lifetime later does not lengthen a live family.
  - Confidential clients and native apps keep the sliding expiry, as above.
  - A native app that calls back on a claimed `https` URI (RFC 8252 §7.2) is treated as
    browser-based: the server cannot tell that URI from a web page's.
  - Requiring a family maximum (`ssoMaxLifespan`) for such clients instead was not chosen. A
    maximum longer than the first token's lifetime would still let the family outlive it, which
    the rule forbids.
- "Sign out everywhere" revokes the user's session rows in Postgres and clears them from the
  cache. It also sends back-channel logout (Decision 4).

Several accounts on one browser, decided 2026-10-10 (maintainer). This widens the 2026-10-08 rule
of a single browser session on the auth host:

- One browser may hold sessions for several accounts of the same realm.
- `prompt=select_account` shows a chooser. With `prompt=none`, more than one account session and no
  hint naming one, the answer is `account_selection_required` (OpenID Connect Core 1.0 §3.1.2.6).
- Each account session keeps its own `sid`, its own back-channel logout and its own sign-out. A user
  can sign out of one account or of all accounts on the browser.
- The ownership rules above still hold: the sessions live only on the realm's auth host, under
  `__Host-` cookies with no `Domain` attribute. How the cookies are laid out is an implementation
  detail inside that rule.
- There is still no SSO across realms.

### 4. Logout

- 1.0 ships RP-initiated logout, as ADR-017 F0 describes.
- 1.0 ships OIDC Back-Channel Logout 1.0.
- There is no front-channel logout.
- Authority Trees survive sign-out, as ADR-014 parked decision 1 records. A tree ends by explicit
  revocation or by expiry.

### 5. User interfaces are separate, replaceable clients

Headless means the core has no UI of its own. Every UI is a separate, replaceable client of public
APIs:

- the reference ceremony app;
- the admin console, with its federation section;
- the developer portal;
- the account console, which holds the Authority Tree screens.

The account console is the "portal" that ADR-014 names for agent owners. That follows from the
API families of Decision 7: an agent belongs to a human account, and its owner acts through the
account API.

The admin console is a client of the operator realm (Decision 3). In simple mode that is the
default realm, so a one-host deployment runs the console without a second realm, host or issuer.
After the operator-realm split (Decision 1), the console signs in on the operator realm's own host.

The federation section is part of the admin console, not a separate app. It opens when the console
connects to a federation-operator deployment's admin API. That deployment's signer role signs; the
console holds no keys. Decided 2026-10-10 (maintainer). These are the federation signer's keys: the
console's own `private_key_jwt` client key, which its BFF authenticates to the token endpoint with,
is allowed (ADR-020 §1). Amended 2026-12-16 (maintainer).

The reference ceremony app covers these ceremonies:

- login and consent;
- Authority Tree approval;
- registration and password reset;
- passkey enrolment;
- wallet sign-in;
- device-code entry for the RFC 8628 device authorization grant;
- the account chooser for several accounts on one browser (Decision 3).

How it is deployed:

- It is deployed separately from the auth server.
- It is served on the realm origin under `/ui/*`, through reverse-proxy path routing.
- The proxy strips QAuth's cookies from requests to `/ui/*`.
- It uses only the public Interaction API. It has no private shortcut into the engine.
- Today's server-rendered pages move into it: `/ui/login`, `/ui/consent`, `/ui/resume`,
  `/ui/wallet-login` and `/ui/wallet-link`.
- The pending-authorization mechanism behind `/ui/resume/{handle}` does not move. The Interaction
  API replaces it (Decision 6).
- The proxy routes `/ui/*` on the normalised path, and the auth server answers no `/ui/*` path
  itself. A request that a path variant routes the wrong way fails instead of reaching the other
  side.
- The reference ceremony app refuses a request that carries a QAuth cookie, so a proxy that does
  not strip them fails at once.

> **As implemented (#709).** The auth server's sign-in, consent, resume and account pages are gone,
> and it answers `404` for every `/ui/*` path. The emailed verification link's form moved from
> `POST /ui/verify` to `POST /auth/verify/form`.
>
> **As implemented (#711).** The emailed verification link, its page and that form are gone. A mailed
> code on the ceremony app's pages verifies an address.

The ceremony app is part of the realm's trusted computing base, whether it is the reference app or
a replacement. It shares the realm origin, so it sees every credential typed into it, and script it
runs can act as the signed-in user on that origin. Replacing it is a security decision of the
operator, like installing a plugin (Decision 12).

A ceremony page trusts nothing navigational from its URL that the server has not bound to the
interaction. It reads one opaque interaction id from the URL. The client, the redirect target and
everything else it shows come from the Interaction API. There is no `return_to`, redirect or client
parameter.

Customisation comes in three tiers:

1. Theme: brand settings in the admin console. They cover the logo, colours, a font from a safe
   list, per-locale strings, links and dark mode. There are no uploaded templates and no custom CSS
   or JavaScript. Decided 2026-10-10 (maintainer).
2. Fork the reference app.
3. Build your own UI on the API.

A component library builds on `libs/ui`.

Every ceremony page meets one baseline:

- WCAG 2.2 AA.
- A strict CSP, with no third-party scripts, a hosted bot-challenge provider's included: its script
  runs in a frame, on a challenge host of its own (below).
- `frame-ancestors 'none'`.
- Password, the email-code step and TOTP work without JavaScript. Their forms post directly to the
  auth server, with the step's CSRF value (Decision 6).
- Passkeys need JavaScript. So does a required bot challenge (below).

The proxy enforces the header part of the baseline. On every `/ui/*` response it sets the CSP
(scripts from the realm origin only, no third-party script; on the interaction page, the challenge
host of a hosted bot challenge as its one frame source, when one is set up), `frame-ancestors
'none'`, `Referrer-Policy: no-referrer`
and `Cache-Control`, replacing whatever the app sent. `Cache-Control` is `no-store`, except on the
fingerprinted static assets below. A replacement app cannot loosen them. QAuth's reference proxy
configuration does this. The reference ceremony app runs under that policy with no inline script;
the stack spike of ADR-020 §6 checks it.

**What may be cached**, decided in the review of the 2026-10-22 amendment (maintainer).

- Pages and API answers keep `Cache-Control: no-store`. Under `/ui/*` that is every HTML page,
  redirect and error, and every other answer but the assets below. The engine sets `no-store` on
  every Interaction API answer too. These carry the step's CSRF value, the interaction's display
  data or personal data, and no browser or shared cache keeps them.
- A static file whose name carries a hash of its content may be cached as immutable:
  `Cache-Control: public, max-age=31536000, immutable` (RFC 9111, RFC 8246).
- The proxy sends that header only when all of these hold. Every other `/ui/*` response gets
  `no-store`.
  - The path is under the ceremony app's asset prefix, `/ui/assets/` in the reference
    configuration, and the app's build puts nothing there but files it named by their content.
    The reference app's Vite build does this by default (`assets/[name]-[hash][extname]`); a file
    it does not hash, from Vite's `public/` directory, is served from outside the prefix.
  - The path matches
    `^/ui/assets/(?:[A-Za-z0-9._-]+-)?[A-Za-z0-9_-]{8,}\.(?:js|mjs|css|woff2|woff|svg|png|jpg|jpeg|gif|webp|avif|ico)$`.
    The hash is the last segment before the extension: at least eight characters of the URL-safe
    base64 alphabet the build writes, eight by default. The extensions are the script, stylesheet,
    font and image types; a source map, an HTML file or any other type gets `no-store`. The
    pattern alone cannot tell `logo-standard.svg` from a hashed name, which is why the prefix must
    hold only hashed files.
  - The answer is a `200` or a `304` to a `GET` or `HEAD`.
  - The answer sets no cookie.

Why this is safe:

- What `no-store` protects lives in pages and API answers: the step's CSRF value, the
  interaction's display data, the account chooser's list and error details. A fingerprinted asset
  is the same bytes for every user of the realm. The proxy strips QAuth's cookies from the request,
  so the answer cannot depend on the session either.
- A changed file gets a new name, because the hash is of its content. The page that names it is
  `no-store`, so the next page load names the new file. A fixed script reaches every browser at its
  next page load, with no cache purge; the old file may stay in a cache, but no page loads it.
- The proxy cannot check that a hash in a name is the hash of the content. The app's build
  guarantees it. An app that changes a file under an unchanged hashed name leaves browsers on the
  old file for up to a year. That is a fault of the ceremony app, which is part of the realm's
  trusted computing base anyway (above). An app that writes no hashed names gets `no-store` on
  every response: slower, never looser.

**Bot challenge**, decided 2026-10-11 (maintainer); where a hosted provider's script runs,
decided 2026-12-13 (maintainer, #1021). ADR-017 Decision 7 says when the engine requires one and
how it checks the answer.

- The reference ceremony app ships a proof-of-work challenge. Its script is the app's own and is
  served from the realm origin, so the CSP above needs no exception for it. The engine issues the
  puzzle and checks the answer.
- An operator may add their own hosted challenge provider. It answers the step on the sign-up and
  sign-in pages; on every other ceremony page, a required challenge is the built-in proof of work.
- A hosted provider's script never runs on a realm host. The `captcha` step's page frames a
  document of a challenge host, `/ui/challenge/`, and that document alone loads the provider's
  script and renders its widget. The frame hands the provider's token to the page with
  `postMessage`, and the page posts it to the engine as `captcha_token`, as it posts a solved
  puzzle. The page takes a message from that frame on the challenge host's origin alone. The
  frame answers the first page that starts it, and its CSP lets only the realm origins the
  operator names frame it.
- The challenge host is a host of its own, never a realm host, and best on a registrable domain
  other than the realms'. QAuth's `__Host-` cookies never reach it, and the Interaction API
  refuses an answer that is not same-origin (Decision 6), so the provider's script cannot answer a
  step itself. A frame sandboxed to an opaque origin on the realm host was the other way to keep
  the script off the realm origin, but Turnstile does not run there: tested on 2026-12-13 with its
  test key, its script drops every message from an opaque origin. hCaptcha runs in either.
- Only the challenge document's CSP names the provider's script hosts, in its script, style,
  connect and frame sources. On a realm host, the interaction page's CSP gains the challenge host
  as its one frame source and nothing else. No page where a password, a code or a consent is typed
  runs the provider's script: not the sign-in and sign-up pages, nor a password reset, consent or
  the logout confirmation, which share their path. The provider's script stays out of the realm's
  trusted computing base. It sees only its frame, and what it can give the page is a token, which
  the engine checks with the provider.
- The challenge host and the script hosts are unset by default, so by default no ceremony page
  frames or runs a third-party script. They are operator configuration, not a brand setting: the
  theme tier still allows no custom JavaScript.
- A required challenge needs JavaScript, whichever provider answers it. A user without JavaScript
  cannot complete a step that requires one; the challenge is never skipped for them (ADR-017
  Decision 7).

### 6. The Interaction API

**Name.** "Interaction API" is QAuth's name. It is not a spec term. Its neighbours are:

- "End-User interaction" and the `interaction_required` error in OpenID Connect Core 1.0;
- GNAP (RFC 9635);
- the "interactions" of a widely used open-source Node.js OpenID Provider library, for example
  `oidc-provider`.

**Model.** The API is browser-facing and same-origin.

- A cookie and a CSRF token protect it.
- Credentials go straight from the browser to the engine.
- The UI server holds no privileged key.

**Flow binding and CSRF.** The proxy strips QAuth's cookies from `/ui/*`, so the ceremony app can
neither see nor mint a session-bound value. The engine supplies it.

- The authorization endpoint creates the interaction. It sets a `__Host-` flow cookie (`HttpOnly`,
  `Secure`, `SameSite=Lax`) bound to it, and redirects to `/ui/*` with an opaque interaction id.
- The id alone cannot answer a step. With it, the ceremony app's server reads the current step: its
  typed display data and a CSRF value for that step. That read returns no personal data. Personal
  data, such as the account chooser's list, reaches the page only through a call that carries the
  flow cookie.
- Every answer, whether an Interaction API call or a no-JS form post, carries the flow cookie and
  the step's CSRF value, and comes from the realm origin. The engine checks all three. The ceremony
  app embeds the CSRF value; it cannot mint one.
- A CSRF value is valid for one step and is never put in a URL.
- A flow is usable only in the browser that started it. The session id is rotated at
  authentication.
- A link QAuth mails points at the auth server, not at `/ui/*`. Opening it starts an interaction in
  that browser, with its own flow cookie, as the authorization endpoint does.

**One grammar, two transports, one engine.**

- The Interaction API shares its step grammar with FiPA. ADR-017 Decision 3 defines that grammar.
- The Interaction API is the transport for browser ceremonies.
- The FiPA endpoint is the transport for first-party native apps.
- One engine sits behind both. It is the engine of ADR-017 F1. Its abuse controls apply to both
  transports whatever `FIRST_PARTY_LOGIN_ENABLED` says (ADR-017 Decision 7).
- Web front-ends use the redirect flow. This answers ADR-017 parked question 1.

**Display rules.**

- The API returns typed data from the auth server's own records only. It never returns HTML,
  save one page (amended 2026-12-11, #619): a form post whose answer leaves the realm origin gets
  a page of the realm origin that leads on to the destination, a refresh and a link and nothing
  else, built from the interaction record and the realm (ADR-020's follow-up on `form-action`).
- Client-supplied names are untrusted. So the screen shows the verified domain: the CIMD URL host,
  or the federation entity id and its trust marks.
- For an Authority Tree approval, the passkey challenge is bound to the hash of the canonical
  request.

The verified domain, per client class:

- **CIMD client:** the host of the client ID URL, shown in its ASCII (punycode) form. The
  registrable domain is highlighted. A host under a shared-hosting suffix, from the private section
  of the Public Suffix List, is flagged. Unless the realm's `allowlist` trust policy accepts the
  host, the consent screen shows the whole client ID URL under it, as text and never as a link
  (amended 2026-12-24, #917): on a host that serves many people's files, the host alone does not say
  whose document it is. The account console's list of connected apps always shows that URL, on an
  allowlisted host too, and names it in the message after a removal (amended 2026-12-31, #1856): the
  person chooses there which app to remove, and two apps may share a host.
- **Federation client:** the entity id and its validated trust marks.
- **Client an admin registered:** the domain the admin set on it.
- **Dynamically registered or developer-portal client:** none. The screen says the app is
  unverified and shows the host that receives the code. A loopback redirect is shown as "this
  device", with a warning. The client-supplied name appears only below that, marked as declared by
  the app.

A client-supplied name, logo or link is data. It is length-capped, stripped of control and
bidirectional characters, and never shown above or instead of the verified domain. No logo is
loaded from a client-supplied URL at render time. A logo appears only when an admin uploaded it, or
when the server fetched it through the egress client (Decision 8) and re-encoded it. It is served
from the realm origin. An unverified client shows no logo.

The same rule holds on every screen that names a client: consent, device-code entry, the approval
page and the account console's applications list.

**Contract.**

- The path is versioned: `/interaction/v1-rc.<M>` until 1.0.0, and `/interaction/v1` from the
  release that ships 1.0.0 (ADR-018 §5).
- It is published as OpenAPI, plus JSON Schema for the steps.
- It is inside the 1.0 stability promise.

**What it replaces.** The Interaction API replaces today's internal pending-authorization stash and
`/ui/resume/{handle}`.

### 7. API families and admin authorization

There are three API families. Each token carries one audience.

| Family    | Caller    | Today                                                            |
| --------- | --------- | ---------------------------------------------------------------- |
| admin     | Operator  | No admin API.                                                    |
| account   | End user  | Cookie-authenticated `GET /consents` and `DELETE /consents/:id`. |
| developer | Developer | `/api/clients`, its API-key routes, and `/api/consents`.         |

**Error format**, decided 2026-10-11 (maintainer).

- The admin, account and developer APIs answer an error with an RFC 9457 problem details document,
  sent as `application/problem+json`. So does every other route that is not an OAuth protocol
  endpoint.
- Every problem document carries two extension members:
  - `code`, a stable, machine-readable name for the error. A client branches on `code`, never on
    `title` or `detail`, whose wording may change.
  - `trace_id`, the id under which QAuth logged the request. An operator finds the failure by it.
- The `code` values are part of the 1.0 stability promise (ADR-018 §5). A published code keeps its
  meaning within 1.x and is removed only under ADR-018's deprecation rule. A minor release may add
  codes, so a client treats a code it does not know by its HTTP status.

OAuth protocol endpoints keep the error shape their specification defines, because the clients and
libraries written to that specification parse it. A protocol endpoint is one whose error response
an OAuth, OpenID Connect or OpenID for Verifiable Presentations specification defines: among them
authorization, token, revocation, introspection, device authorization, dynamic registration,
userinfo, the FiPA authorization challenge endpoint and the wallet-facing OID4VP endpoints. For
example:

- the token endpoint answers with the `error` and `error_description` of RFC 6749 §5.2;
- a bearer-protected endpoint answers with the `WWW-Authenticate` challenge of RFC 6750 §3;
- the authorization endpoint sends an error back to the client in the redirect, with the RFC 9207
  `iss`, unless the client or its redirect URI is invalid (RFC 6749 §4.1.2.1).

Today one global error handler answers every route with QAuth's own JSON body: `error`,
`statusCode` and usually `code`, plus `error_description` on OAuth errors. No route sends
`application/problem+json`. The request id goes back only in the response header that
`REQUEST_ID_HEADER` names, `x-request-id` by default.

**Who administers what.**

- Operator-realm admins manage any realm, by grant.
- Realm-local admins manage only their own realm. Their token's `iss` must be that realm's issuer.
- Realm-local admins never manage the operator realm.

**Permissions.**

- Scopes are coarse and independent: `qauth:admin:read`, `qauth:admin:write` and
  `qauth:admin:security`. They sit in the `qauth:` namespace, which only QAuth's own scopes use
  (amended 2026-10-26).
- Scopes are intersected with roles.
- Roles are built from a permission catalog. Custom roles are allowed.

**Authority Tree powers.** ADR-014 gives a realm admin three powers. They map onto the permission
catalog. This answers ADR-015 parked question 10. Decided 2026-10-09 (maintainer).

- Revoke-by-agent needs `qauth:admin:security`, with a fresh passkey approval for each operation.
- Disabling a transmitter needs the same.
- The view the agent's public profile withholds needs `qauth:admin:read`.

**Credentials.**

- Admin tokens are DPoP-bound and short-lived.
- Admin sign-in needs a passkey.
- A security operation needs a fresh passkey approval bound to that operation. It uses the
  mechanism of ADR-014 §14.
- Security operations include key rotation, realm deletion and ownership transfer. The next
  paragraph defines them by effect.

**Security operations, defined by effect.** An admin API operation needs `qauth:admin:security`
because of what it does, not because of the screen it sits on. The developer API's changes to a
client or resource the caller owns (ADR-012) and the account API's changes to the caller's own
account keep their own rules. An admin API operation is a security operation when it:

- changes which credentials, links or addresses can authenticate or recover an account: a set-up or
  reset link the admin copies; an account's identifier or contact address; removing a passkey, TOTP
  or recovery codes; an upstream provider, trusted issuer or AuthMethod plugin and its mappers;
  unlinking an upstream or wallet account, and linking an enterprise ID-JAG subject to a user
  (an admin never links any other upstream or wallet account: those are linked only when the user
  signs in to the existing account, ADR-020 §3. The ID-JAG link is the one exception, because the
  operator already chose to trust that issuer; [ADR-011](./011-enterprise-managed-authorization.md)
  gate 14); the realm's mail transport and sender;
  loosening the allowed sign-in methods or the MFA, password or brute-force policy;
- changes what a token asserts or who receives it: mappers, the scope catalog, roles and groups and
  their assignment to accounts, resource-server and audience registration, an agent type's
  `is_agent`, `max_agent_mode`, `spawn_allowlist`, `registered_rights` and grants (ADR-014 §1, §5),
  the verified domain an admin sets on a client (Decision 6), and a client's redirect URIs,
  authentication method or first-party trust, including its first-party policy and switching PKCE
  or DPoP off for it (ADR-017 Decision 2);
- issues a token or session for someone other than the caller, such as an act-chain token (below);
- changes who administers: granting or removing an admin role, creating an admin or a service
  account, and the two-admin configuration below;
- imports a realm file, or promotes a sandbox configuration into a live realm, whose diff holds any
  change listed here (Decision 11);
- acts as a federation operator: entity configuration, subordinates, metadata policy, trust marks,
  explicit registration and federation keys;
- is named as one elsewhere in this record: the Authority Tree powers above, key operations
  (Decision 9), loosening the environment posture (Decision 10) and revoking sessions or
  refresh-token families in bulk (ADR-020 §3).

`qauth:admin:write` covers the rest: display data, and operational changes with none of these
effects. A permission that performs a security operation exists only under `qauth:admin:security`,
so no custom role reaches one through `qauth:admin:write`. Sending a set-up or reset link to the
contact address already on the account is not a security operation. The link reaches only the person
a self-service reset reaches, and it does no more than ADR-017 Decision 8's reset could. Apart from
the copy operation, which returns its link once to the admin who performs it, no event, log, webhook
payload, admin view or API response carries a set-up or reset link, code or token.

Brand strings and links are not security settings: they are display data under `qauth:admin:write`
on the ceremony pages. Mail takes the brand's logo, colours and strings but no brand link (ADR-020
fork C). Brand settings never form or replace a mail's link, code or pass, which the server builds
from the realm row (Decision 1).

A service account has no passkey. It can file a security operation, for example a realm-file import
from CI, but the operation runs only after a human admin approves it with a fresh passkey. That
approval stands in for the requester's own; where the realm requires a second admin, a second,
different human admin approves too. The one exception (amended 2026-11-16, #1090): a service account
that holds the built-in role `account-closer` on one realm, granted on the host, deletes that
realm's accounts with no approval, unless the realm makes a second admin mandatory for the
deletion. It lets a relying party that closes an account on its side delete it at once.

**Two-admin approval**, decided 2026-10-10 (maintainer).

- The admin console recommends a second admin's approval for every `qauth:admin:security` operation.
- A realm chooses the operations where it is mandatory. Deleting a user's passkey or TOTP is the
  first example.
- The second admin approves with their own fresh passkey. Nobody approves their own request.
- A realm with one admin sees a warning. If a mandatory rule leaves no second admin, the break-glass
  CLI below is the way out. For anything but an emergency key retirement, it enrols a new admin, who
  can approve only 7 days later (below); until then the operation fails closed.
- Both approvals land in the admin events.

How the rule protects itself:

- Once any operation is mandatory, these are themselves mandatory two-admin operations: changing
  the mandatory set, creating an admin, granting or removing `qauth:admin:security`, and changing an
  admin's credentials, identifier or contact address through the admin API. One admin alone can
  only tighten the mandatory set, by adding an operation. An admin's change to its own credentials,
  identifier or contact address through the account API needs no second admin: it follows the
  account API's own rules (ADR-017 Decision 8, ADR-020 §3), and that admin cannot approve for the
  next 7 days (below).
- The approver is a different account that held `qauth:admin:security` in the target realm before
  the request was made. In the 7 days before the request it was not created or granted a role, and
  its credentials, identifier and contact address did not change, whoever made the change. The
  automatic password disable of ADR-017 Decision 7 is not such a change. It approves with a passkey
  credential that is not registered to the requester's account. The admin event records both
  credential ids.
- An approval is single use and expires within minutes. Its passkey challenge is bound to the hash
  of the canonical operation: the target, the parameters, the realm, the requester and a nonce.
- The approver sees the operation rendered from the stored request. Text the requester adds, such
  as a reason, is shown as quoted text and never as the operation.
- If a mandatory rule cannot be met, the operation fails closed.
- The rule binds accounts, not people. One person who set up two admin accounts before any
  operation was mandatory can still satisfy it, so the admin events show who created each approver.
  Whoever holds the host and the KEK stands outside the rule through the break-glass CLI, whose
  every use is recorded and announced (below).

**Automation.**

- Service accounts live in the operator realm.
- They use `client_credentials` with `private_key_jwt`.
- CI exchanges its workload OIDC token through RFC 8693 token exchange.
- There are no static admin keys.

**Acting for a user.**

- There is no classic impersonation.
- An admin acting for a user gets an act-chain token.
- That action is visible in the audit log and on the user's account page.
- Acting for a user is a security operation. An act-chain token never counts as the user's fresh
  authentication. The account API refuses it on every route that changes a credential, an
  identifier, the contact address or a linked account, and on account deletion.

**Operations.**

- The admin API runs on a separate internal listener. The listener trusts no caller for its network
  position: every call carries a DPoP-bound admin token and is authorized as above.
- Bootstrap and break-glass go through a CLI.
  - The break-glass CLI runs only on a host that holds the database credentials and the KEK. It is
    not reachable over the network.
  - It can create a one-time admin enrolment and retire a key in an emergency (Decision 9). It never
    sets a password and never imports a key.
  - Each use records the operating-system user in the audit log and sends a critical security event
    on every event route.
- Every admin action lands in an immutable audit log. The roles that write it hold only `INSERT` on
  it. Each row carries the hash of the row before it, so a changed or removed row breaks the chain.
  Only the retention job deletes, oldest rows first, and only after the event routes have offered
  them.
- An admin-events API reads that log.

Today the management API accepts only the portal's system-client token, checked by
`assertManagementToken`. The `roles` and `user_roles` tables exist, but nothing enforces them.

### 8. Distributed roles over one transactional store

- A distributed deployment runs the same codebase, split by role.
- All roles share one transactional store.
- Security-critical state is never split across databases. That covers:
  - refresh-token rotation;
  - single-use codes;
  - consent revocation;
  - the Authority Tree ledger and its cascades.
- Internal traffic uses mTLS or workload identity.
- Each realm has one issuer, with consistent discovery on every node.
- Trusted proxy hops are configured explicitly.
- Every node checks a configuration digest at boot.

Where endpoints sit:

- Browser-session endpoints sit on the realm host. They are authorize, the ceremony UI, end-session
  and approval.
- API endpoints may sit elsewhere. They are token, introspection, revocation, JWKS and admin. Off
  the realm host, the admin API answers on its internal listener (Decision 7), and every other API
  endpoint a server-side caller uses answers on the realm's endpoint hosts (Decision 1): the first
  four, userinfo, the account and developer APIs, and the legacy `/auth/*` routes until ADR-017
  removes them (Decision 12).
- RFC 8414 metadata allows endpoints on other hosts.

How revocation reaches resource servers:

- short token lifetimes;
- introspection for high-risk calls;
- OpenID Shared Signals Framework (SSF) streams with CAEP events, which 1.0 ships as one of the
  event routes below.

**Event delivery**, decided 2026-10-10 (maintainer). ADR-018 §3 lists the four routes.

- Each event is written to a transactional outbox in Postgres, in the same transaction as the change
  it records. No event is lost when a node fails.
- A delivery role reads the outbox and sends signed webhooks and SSF streams. It runs in-process in
  a single deployment, like the signer.
- Delivery is at least once. Every event carries a stable id, so a receiver drops duplicates.
- The cursor-based event API reads the same store.
- The delivery role holds no private keys. The signer role signs Security Event Tokens and webhook
  payloads (Decision 9).
- OpenTelemetry export is telemetry each role emits. The event API and webhooks are the channels
  that guarantee delivery.

**Outbound calls.** Every outbound call that configuration or user input causes goes through one
SSRF-safe egress client. That covers webhooks, SSF push, back-channel logout, upstream discovery,
JWKS, token and userinfo calls, federation statements, CIMD and client `jwks_uri` fetches,
bot-challenge verification, breach-list lookups and logo fetches. Plugins use the same client
(Decision 12). Two calls are outside it. The first is the operator's OpenTelemetry export (OTLP).
Its destination comes only from deployment configuration, never from a realm admin, a client or an
end user. The collector it reaches usually sits on a private network, which the client refuses. It
follows no redirect, and caps the time and the size of each response (amendment of 2026-10-24). The
second is a KEK custody adapter's calls to its key service (`libs/keys/*`, loaded by
`KEK_PROVIDER`). That destination is deployment-wide operator configuration and has no realm for
the allowlist to name; the adapter uses TLS only, follows no redirect and caps the time and the size
of each response (amendment of 2026-10-27). Traffic between QAuth's own roles over the internal
listener is not an outbound call to a configured third party and stays outside the client too: the
internal client reaches only a role of the same deployment, such as the signer service at
`SIGNER_URL`, over mutual TLS with the server's identity pinned (amendment of 2026-11-01). A realm's
SMTP connection is outside it as well, because the client speaks HTTP only; it applies the same
destination rules itself, with STARTTLS required unless the operator sets `SMTP_ALLOW_PLAINTEXT`
(second amendment of 2026-11-01). Like the client's exchanges, each mail's name lookup and SMTP
session run in a process of their own, which the server kills at the mail's deadline; how many run
at once is bounded, in all and per relay (amendment of 2026-12-26). The client:

- serves every HTTP method, not only `GET`;
- uses `https` only, with no credentials in the URL;
- resolves the name once per request, checks every address and connects only to a checked address;
- never connects to a private, loopback, link-local or otherwise non-public address, unless a
  deployment-level allowlist names that host or range and the destination was set by the operator
  or an admin, for a realm that the allowlist entry names. Realm admins cannot edit that list, and a
  destination that a client, an end user or a remote document supplies never uses it;
- re-checks a redirect target by the same rules before it follows it;
- caps the time and the size of every response.

A destination is checked when it is registered and again at every delivery. That holds for a
`backchannel_logout_uri`, a webhook or SSF endpoint, and the owner-registered webhook of ADR-014
decision 16. Every URL an upstream's discovery or federation document names passes the same check,
and the document's `issuer` must equal the configured one. Neither those URLs nor a
`backchannel_logout_uri` that a client registers ever use the allowlist, so neither reaches a
private or loopback address, even for a development client. An operator whose upstream provider
sits on a private address sets the provider's endpoints in its configuration instead of taking them
from discovery. A back-channel logout endpoint on a private address is set on the client by an
admin, not by the client's own registration.

The delivery role does not share network reach with the signer or the internal admin listener. In
a distributed deployment it runs with egress rules that block the cloud metadata address, Redis,
the signer, the admin listener and every database access beyond its outbox credentials. In a single
deployment, where it runs in-process, the egress client is its only way out, and the admin listener
trusts no caller for its network position (Decision 7).

### 9. Key custody

**Storage.**

- Keys are kept per realm and per purpose.
- They are stored envelope-encrypted in Postgres.
- The key-encryption key (KEK) comes from a pluggable provider.
- The default provider reads the KEK from an environment variable or a file.
- Optional packages add adapters, for example for a cloud key management service, a secrets vault
  or an HSM through PKCS#11.
- The local backend stays the default. EdDSA and ML-DSA support varies across KMS products.

**One key per purpose.**

- access-token, ID-token and logout-token signing (logout tokens amended 2026-11-04);
- Security Event Token (SET) signing;
- the federation entity key;
- the trust-anchor key;
- OID4VP verifier request signing;
- OID4VP response encryption;
- data-at-rest encryption;
- the cookie HMAC;
- webhook payload signing, per subscription. Added 2026-10-10;
- client-assertion keys QAuth uses as a relying party toward an upstream provider, for example the
  `private_key_jwt` key the My Number plugin needs. Added 2026-10-10;
- the upstream app identity keys a credential adapter mints from (ADR-014 §13), set in
  configuration or uploaded by the agent's owner, and the per-realm keys, one per purpose, that wrap
  an uploaded key and the pass-through token (ADR-016 §4). An uploaded key is stored only in that
  wrapped form and stays QAuth-side; no route returns it. Added 2026-10-10.

**Who holds keys.**

- A signer role holds the private keys.
- In a single deployment, the signer runs in-process.
- In a distributed deployment, other roles call the signer over mTLS.
- The trust-anchor key lives in a separate federation-operator deployment. It may be kept offline.
- The admin, UI and interaction roles hold no private keys. These are the keys this decision keeps
  per realm and per purpose: a surface's BFF holds its own `private_key_jwt` client key, and never
  a realm key (ADR-020 §1). Amended 2026-12-16 (maintainer).
- Only the browser-facing role holds the cookie HMAC secret.

How that separation is enforced:

- The KEK is provisioned only to the signer role. In a distributed deployment, only signer nodes
  receive it.
- Each role connects to Postgres as its own database user, with only the grants it needs. Only the
  signer's user can read the key table. A role that needs a symmetric secret, such as the
  browser-facing role's cookie HMAC, receives it from the signer.
- In a single deployment every role runs in one process, which is one trust domain. The separation
  protects keys once the roles run on separate nodes.

**Rotation.**

- Rotation is automatic and overlapping.
- The next signing key is pre-published in JWKS before it signs.
- The old key stays published for verification.
- The default period is 90 days. The operator can change it.
- A manual rotation needs `qauth:admin:security` plus a passkey approval.
- This record closes the three retired-key gaps that ADR-001's status note records: retired keys
  are published, every token names its key by `kid`, and verification resolves a retired key.
- Both keys of a hybrid pair rotate together, under the same overlap.
- The cookie HMAC and the data-at-rest key rotate the same way: the new key signs or encrypts, and
  the old one only verifies or decrypts until it is retired.
- Rotating the KEK re-wraps every stored key. It is a security operation.

**Emergency retirement.** A key that may be compromised is retired as soon as its retirement is
approved, as below. This is not a rotation, and the overlap above does not apply.

- It needs `qauth:admin:security`, a fresh passkey and the second admin where the realm requires one
  for key operations or bulk revocation; the other admins are notified. When no second admin can
  approve in time, the break-glass CLI does it (Decision 7).
- The key leaves the JWKS at once, and a new key starts signing.
- Its `kid` goes on a denylist that every verifier inside the auth server checks, whatever a JWKS
  cache holds, among them the token, introspection, userinfo, revocation and end-session endpoints.
  Introspection answers `active: false` for a token the key signed.
- Every session and refresh-token family issued under the key is revoked, with back-channel logout.
- A critical admin event and a security event naming the `kid` go out on every event route.
  `@qauth-labs/resource-guard` drops the key when that event reaches it, or at its next JWKS fetch.
- Both keys of a hybrid pair retire together.

**Relying parties' JWKS caches.** QAuth serves its JWKS with a cache lifetime of at most 5 minutes.
Its docs and SDKs state one rule for relying parties and resource servers: cache the JWKS for at
most 5 minutes, refetch it on an unknown `kid` at most once a minute, and drop a key the JWKS no
longer lists. `@qauth-labs/resource-guard` follows that rule by default.

**Relation to ADR-001.** This record supersedes ADR-001's environment-variable key model for
production. Today every instance reads its keys from environment variables or files.

### 10. Settings: deployment switches and realm policies

Decided 2026-10-10 (maintainer).

- **Deployment-wide switches stay in the environment.** Examples are `WALLET_FEDERATION_ENABLED`,
  `AUTHORITY_TREE_ENABLED`, the signing mode and experimental features. The console shows them read
  only.
- **Realm policies live in Postgres, on the realm row.** They change through the admin API and the
  admin console. They include sign-up, the verified-account requirement, password and MFA policy,
  session and token lifetimes, brand settings, upstream providers and the email sender. A change
  that Decision 7 counts as a security operation, such as the email sender, an upstream provider or
  a looser password or MFA policy, needs `qauth:admin:security` and a fresh passkey.
- **The environment only seeds a new realm's defaults.** Changing an environment key later does not
  change an existing realm.
- The admin API's realm representation and the declarative realm file of ADR-018 §5 carry these
  policies.

ADR-008's posture already lives in the database: `realms.max_environment_laxity` and
`oauth_clients.environment`. The admin console edits both. Tightening is free. Loosening needs
`qauth:admin:security` with a fresh passkey, and a second admin where the realm requires one
(Decision 7).

### 11. Paired sandbox realm

Decided 2026-10-10 (maintainer).

- A live realm can have a paired sandbox realm. It is a realm in its own right.
- It has its own host, issuer, keys and passkey RP ID, under Decisions 1, 2 and 9.
- Its ADR-008 ceiling is `staging`, so the developer portal's flow test console works there.
- It shares no users with the live realm. Its upstream providers use test accounts.
- Configuration moves from sandbox to live through the realm file's diff (ADR-018 §5). Secret values
  are never copied, so live secrets are set on the live realm.
- The admin console and the developer portal switch between sandbox and live with one control.

How a realm file reaches a live realm:

- Importing a realm file is not a privilege of its own. Each change in the diff is authorized as
  the single operation it equals, and the diff marks each change as tightening, loosening or
  neutral.
- The strictest change gates the import. If any change is a security operation (Decision 7), the
  import needs `qauth:admin:security`, a fresh passkey bound to the whole diff, and the second admin
  wherever the realm requires one for any change in it.
- A promotion from the sandbox is an import into the live realm.
- Fields that describe the sandbox's environment are not promoted unless they are selected one by
  one in the diff: `max_environment_laxity`, each client's environment, `http` and loopback redirect
  URIs, upstream endpoints and test accounts, webhook and SSF destinations, trust lists and plugin
  configuration.

The twin shares the deployment's database, KEK and signer role with the live realm. Its keys are
its own; its trust domain is the deployment's.

A production resource server rejects a sandbox token because the issuer differs. No extra check is
needed in the resource server. That is why a sandbox flag inside the live issuer was rejected:
every resource server would have to check that claim, and one that forgot would accept sandbox
tokens.

### 12. Plugins

Decided 2026-10-10 (maintainer).

- Plugins implement the AuthMethod contract. Examples are the Google, Microsoft, Apple, GitHub and
  My Number provider plugins of ADR-018 §3.
- A plugin is trusted code. The operator installs it with the deployment, and it runs in-process.
- The admin console can enable, configure and disable an installed plugin. It never uploads or edits
  plugin code. For the same reason there are no script mappers.
- A plugin holds no private keys. It asks the signer role, like every other component (Decision 9).
- A plugin makes its outbound calls through the egress client (Decision 8).
- Enabling or configuring a plugin that signs users in is a security operation (Decision 7).
- The plugin API is experimental in 1.0 (ADR-018 §4).

## Consequences

### Positive

- One realm maps to one host and one issuer. Cookies, passkeys and tokens cannot cross realms by
  sharing a host.
- Custom domains in 1.0 let an operator put each issuer under its own name.
- A UI can be replaced without touching the engine.
- One engine and one step grammar serve both browser ceremonies and first-party native apps.
- The ceremony app's server holds no privileged key, so a compromise there yields no signing key.
- Admin access is passkey-gated, DPoP-bound and audited. No static admin key exists to leak.
- Security operations are defined by effect, so `qauth:admin:write` alone cannot change who can sign
  in to an account or what its tokens assert.
- A compromised key is retired as soon as its retirement is approved, without waiting out the
  rotation overlap.
- A key rotation no longer forces users to sign in again.
- Security-critical state stays in one transactional store when a deployment scales out.
- The Interaction API is versioned and published, so a custom UI has a stable target.
- A returning browser loads the ceremony app's fingerprinted scripts, stylesheets, fonts and images
  from its cache, while every page and API answer stays `no-store`.
- Every non-protocol route reports errors one way, with a `code` a client can branch on and a
  `trace_id` an operator can look up. Protocol clients still get the shape their specification
  defines.
- A sandbox token can never pass a production resource server, because the issuer differs.
- Events survive node failures, because the outbox shares the transaction of the change.

### Negative

- The operator provisions DNS and TLS for every realm host. Automatic TLS (ACME) and DNS
  verification come later, with a hosted service.
- An issuer host chosen badly cannot be fixed later. The choice is permanent.
- There is no SSO across realms. A person with accounts in two realms signs in to each, unless the
  realms federate.
- A path-routing reverse proxy becomes a deployment requirement. Its cookie stripping for `/ui/*`
  and the baseline headers it sets must be configured correctly.
- The proxy's cache rule has two outcomes. A match written too wide would let a cache keep what it
  must not, so the reference configuration fixes the asset prefix, the hash form and the extension
  list, and everything else falls back to `no-store`.
- The ceremony app shares the realm origin, so it is part of the realm's trusted computing base. A
  compromised or careless replacement sees every credential typed into it and can act as the
  signed-in user.
- Every security operation costs a passkey approval, and some cost a second admin. Routine changes
  such as group membership become security operations.
- An admin that changes its own credentials, identifier or contact address, or that the break-glass
  CLI enrols, cannot approve for 7 days. Where no other admin can approve, a mandatory operation
  other than an emergency key retirement waits that long.
- An upstream provider on a private address cannot be set up through discovery. Its endpoints are
  set one by one in its configuration.
- In a single deployment every role shares one process, so the key separation of Decision 9 holds
  only once the roles run on separate nodes.
- Sessions in Postgres add writes on sign-in and throttled writes on activity.
- Envelope encryption, a signer role and automatic rotation are new code inside the audit's scope.
- Passkeys need JavaScript. Only password, the email-code step and TOTP work without it. A required
  bot challenge needs it too, so a user without JavaScript who meets one cannot finish that ceremony
  until they turn it on.
- An operator who adds a hosted bot-challenge provider provisions a challenge host for it, with its
  DNS and TLS, and registers that host with the provider. The provider's script runs there and
  draws what it likes in its frame on the `captcha` step's page, a field that asks for a password
  among it: no page that asks for one frames it, but a person may still type one in.
- Rebuilding today's server-rendered pages as a separate app is a large migration.
- Several accounts on one browser make session handling, sign-out and `prompt=none` more complex.
- A sandbox realm doubles the host, DNS and TLS work for every realm that uses one.
- Moving realm policies from environment keys to the realm row needs a one-time migration of today's
  values.
- The error body of every non-protocol route changes from today's JSON shape to problem details.
  Today's callers, the developer portal among them, must follow the change.
- Every `code` is a long-term surface. An error that needs a new meaning needs a new code.

### Neutral

- The single-realm simple mode keeps a one-host deployment simple.
- KMS, vault and HSM adapters are optional packages. The default needs no external service.
- The FiPA authorization challenge endpoint stays experimental in 1.0 until FiPA is an RFC. The
  engine behind it is stable, because the hosted pages use it.
- Web front-ends keep the standard redirect flow.

## Answers to the open questions (2026-10-09)

The maintainer answered these on 2026-10-09. Each answer is a decision of this record.

- **Breadth of administration.** SAML, LDAP, Kerberos and UMA are not in 1.0. ADR-018 says when
  SAML and LDAP come.
- **Support window.** ADR-018 sets it: a deprecation waits at least 12 months, and removal happens
  only in a new major release. So `/interaction/v1` stays served for at least 12 months after a
  successor ships, and until the next major release.
- **Session write throttle.** By default a session's last-seen time is written at most once a
  minute. The operator can change the interval.
- **Retired-key lifetime.** The next key is published in the JWKS 7 days before it starts signing.
  A retired key stays published for 14 days after rotation, and never for less than the longest
  lifetime of a token it signed. These defaults cover relying parties' JWKS caches. They apply to
  scheduled and manual rotation; an emergency retirement (Decision 9) unpublishes a key at once.
- **Existing issuers.** On upgrade, a deployment's current `JWT_ISSUER` becomes the issuer of its
  default realm, in single-realm mode. Keys from environment variables are imported once into the
  encrypted store at first boot. Existing clients and tokens keep working. After the import, the
  server warns at every boot while any imported key variable is still set, and the upgrade guide
  tells operators to remove them. Until manual rotation and emergency retirement ship, a key
  variable that holds a new signing key replaces the stored key (amendment of 2026-10-24). The guide also has them configure every internal host name a
  server-side caller already uses, such as the developer portal's `AUTH_SERVER_URL`, as an endpoint
  host (Decision 1).
- **ADR-013's return leg.** The endpoint the wallet returns to stays on the auth server, under the
  Interaction API path (`/interaction/v1-rc.<M>/` until 1.0.0). The Response Code binding and the
  signed `__Host-` binder cookie stay as they are. The ceremony app shares the realm origin, so the
  cookie keeps working. The ceremony app reads the flow's status only through the Interaction API.

## Open questions

None. The UI screen list was answered on 2026-10-09 and 2026-10-10; ADR-020 records it.

## Related

- [ADR-001: JWT Key Management Strategy](./001-jwt-key-management.md) — superseded for production
  by Decision 9.
- [ADR-005: Post-Quantum Cryptography — Hybrid Signing Roadmap](./005-pqc-hybrid-signing.md) — the
  ML-DSA key and the #248 checklist.
- [ADR-007: MCP-First Positioning](./007-mcp-first-positioning.md) — CIMD, whose URL host the
  consent screen shows.
- [ADR-008: Environment-Aware Authorization Posture](./008-environment-aware-authorization.md)
- [ADR-011: Enterprise-Managed Authorization](./011-enterprise-managed-authorization.md) —
  `private_key_jwt`.
- [ADR-012: Ownership of Dynamically Registered Clients](./012-dynamic-client-ownership.md) — the
  developer API family.
- [ADR-013: Same-Device Return Leg](./013-same-device-return-leg.md) — `/ui/wallet-login/return`
  and the `__Host-qauth_wallet_flow` binder cookie.
- [ADR-014: Authority Tree](./014-agent-authority-tree.md) — §14 remote approval; parked decision 1
  on sign-out.
- ADR-015 and ADR-016 — the rest of the Authority Tree records.
- ADR-017: First-Party Login — F0, F1, Decision 3 and parked question 1.
- [ADR-018: QAuth 1.0 — Scope, Stability Promise and Release Path](./018-1-0-scope-and-stability.md)
  — the 1.0 scope and the stability promise this topology serves.
- ADR-020 — UI surfaces and UX acceptance criteria.
- [Hosted UI guide](https://docs.qauth.dev/integrate/hosted-ui/) — today's server-rendered pages.
- [RFC 8246: HTTP Immutable Responses](https://www.rfc-editor.org/rfc/rfc8246)
- [RFC 8414: OAuth 2.0 Authorization Server Metadata](https://www.rfc-editor.org/rfc/rfc8414)
- [RFC 8628: OAuth 2.0 Device Authorization Grant](https://www.rfc-editor.org/rfc/rfc8628)
- [RFC 8693: OAuth 2.0 Token Exchange](https://www.rfc-editor.org/rfc/rfc8693)
- [RFC 9111: HTTP Caching](https://www.rfc-editor.org/rfc/rfc9111)
- [RFC 9449: OAuth 2.0 Demonstrating Proof of Possession (DPoP)](https://www.rfc-editor.org/rfc/rfc9449)
- [RFC 9457: Problem Details for HTTP APIs](https://www.rfc-editor.org/rfc/rfc9457)
- [RFC 9635: Grant Negotiation and Authorization Protocol (GNAP)](https://www.rfc-editor.org/rfc/rfc9635)
- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html)
- [OpenID Connect RP-Initiated Logout 1.0](https://openid.net/specs/openid-connect-rpinitiated-1_0.html)
- [OpenID Connect Back-Channel Logout 1.0](https://openid.net/specs/openid-connect-backchannel-1_0.html)
- [OpenID Federation 1.0](https://openid.net/specs/openid-federation-1_0.html)
- [OpenID Shared Signals Framework 1.0](https://openid.net/specs/openid-sharedsignals-framework-1_0-final.html)
- [Standard Webhooks](https://www.standardwebhooks.com/)
- [Web Authentication Level 3](https://www.w3.org/TR/webauthn-3/)
- [WCAG 2.2](https://www.w3.org/TR/WCAG22/)
