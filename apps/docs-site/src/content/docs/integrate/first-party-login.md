---
title: First-party login (FiPA)
description: The experimental authorization challenge endpoint, POST /oauth/authorize-challenge, for a native app's backend — who may call it, the checks every request passes, a sign-in round by round, what each answer means and the settings that govern it.
sidebar:
  order: 11
lastVerified: '2026-12-24'
experimental: true
---

> **Experimental.** The endpoint is item `fipa-challenge-endpoint` of the
> [experimental-feature registry](/reference/experimental-features/#fipa-challenge-endpoint):
> it may change in a minor release without a deprecation window, and the server
> logs a warning at boot while it is on. It stays experimental until every
> condition its registry entry lists holds, FiPA becoming an RFC among them.
> [ADR-017](/reference/records/adr/017-first-party-login/) has the whole design.

OAuth 2.0 for First-Party Applications, an IETF draft ("FiPA"), lets a native
app (iOS, Android, desktop) sign its users in with its own screens rather than a
browser window. The app never talks to QAuth: its backend calls
`POST /oauth/authorize-challenge` server to server, once per step of a sign-in,
and QAuth answers with the next step, a code, or `redirect_to_web` when the
sign-in must continue in a browser.

The endpoint drives the same sign-in engine as the hosted pages, one round per
request: a sign-in, a registration (`prompt=create`) or a password reset. A
step only a browser can serve, or a request the endpoint does not take, is
answered `redirect_to_web`, and the app continues on the
[redirect flow](/integrate/oauth-flow/) in the system browser.

A backend on Node.js uses [`@qauth-labs/node/first-party`](/sdks/first-party/), which does what this
page asks of the caller. In another language, start from the same page: it lists the steps, the
[JSON Schema of the wire](/first-party/v1-rc.0/wire.json) and the test vectors.

## Who may call it

Only an operator-flagged **`native_backend`** client: a `private_key_jwt`
client that no developer owns, that is not an agent and that neither dynamic
registration nor a Client ID Metadata Document created, with the
`authorization_code` grant and a policy that lists the flow the request starts
(`login`, `register`, `reset`). An operator sets the profile in the
`db:seed-oauth-clients` manifest. Every other client is refused with
`400 unauthorized_client`: a public client, a client with a secret, a
dynamically registered or CIMD client, an agent, and a `web_redirect` client,
which signs in on the redirect flow only. A CIMD client is refused before it
authenticates: the endpoint never fetches a metadata document.

No browser may call it. A request that carries `Origin` or `Sec-Fetch-Site` is
refused, the route sends no CORS header, and a preflight to it is answered as an
unknown route.

## What every request passes

In this order:

1. **The request itself.** No browser headers, no `OAuth-Client-Attestation`
   header (the endpoint cannot bind it yet, so no client believes its code is
   bound when it is not), no `DPoP` header while `DPOP_ENABLED` is off, for the
   same reason, and an `application/x-www-form-urlencoded` body, all checked
   before the body is read; then no parameter repeated. A failure is
   `400 invalid_request`. The body is at most 16 KiB, `413` beyond, and
   `client_assertion` at most 8192 characters; each of these refusals is
   recorded too.
2. **Client authentication, on every request**, of a stored client, as at
   [`/oauth/token`](/integrate/oauth-flow/#3-exchange-the-code-for-tokens), with
   three stricter rules for the assertion: `aud` is the issuer as its sole value
   (never the token endpoint URL), `iat` is required, and `exp - iat` is at most
   60 seconds. Its `jti` is single use. A failure is `401 invalid_client`.
3. **The first-party gate** above. A failure is `400 unauthorized_client`.
4. **The end user's address.** The assertion carries the address the app's user
   connected to the backend from, as the claim `qauth_end_user_ip`: an IPv4 or
   IPv6 literal of at most 45 characters. QAuth writes an IPv4-mapped IPv6
   address as IPv4, and outside a `development` client it refuses private,
   loopback, link-local, unique-local, shared (`100.64.0.0/10`), unspecified and
   multicast addresses. A missing or refused address is `400 invalid_request`.
   The signature proves which backend asserted the value, not that it is right:
   the backend derives it from its own peer address or a proxy chain it
   operates. QAuth never reads a forwarded header for it.
5. **The frozen request.** No request may carry `dpop_jkt`, `request` or
   `request_uri`: the `DPoP` proof names the key and proves it, and the endpoint
   does not read a request object. A request that presents an `auth_session` may
   not carry a parameter of the authorization request (below) either. Both are
   `400 invalid_request`, and the sign-in goes on with the same handle.
6. **The DPoP proof**, while `DPOP_ENABLED` is on: see
   [DPoP](#dpop-the-default) below. A refused proof is `400 invalid_dpop_proof`
   or `400 use_dpop_nonce`, and the sign-in goes on with the same handle.
7. **The `auth_session`**, when the request presents one: see below.
8. **The round itself**: the sign-in engine's limits first, then the
   authorization request's checks, then the step. A throttled round is `429`,
   whatever the request asks for.

## DPoP, the default

With `DPOP_ENABLED=true`, a `native_backend` client proves a key of its own on
every request ([RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)). The backend
makes one key pair, keeps it, and sends a fresh `DPoP` proof with every request to
this endpoint and to `/oauth/token`. A proof's `htm` is `POST` and its `htu` the
address of the endpoint it is sent to. QAuth binds to that key:

- **the `auth_session`**: a round without a proof of the key that round 0 proved
  is refused, and the handle stays good for the right one;
- **the code**: only a token request with a proof of the same key redeems it;
- **the access token**: it carries `cnf.jkt`, the response's `token_type` is
  `DPoP`, and a resource server that checks proofs takes it only with one.

The refresh token stays bound to the client, which authenticates on every
refresh (RFC 9449 §5). A refresh needs a proof too, and the new access token is
bound to the key of that proof, so a backend can move to a new key at a refresh.

**The nonce.** A proof of a `native_backend` client carries a nonce of QAuth
(RFC 9449 §8), here and at `/oauth/token`. A proof without one, or with an old
one, is `400 use_dpop_nonce`, and the answer's `DPoP-Nonce` header holds the one
to use. Every answer after a proof that passes carries the next one there. A
nonce is good for one to two minutes, on every node of the realm, so a backend
keeps the last one it was given and sees the error about once per quiet period.
**The retry needs a new client assertion as well as a new proof**: the `jti` of
each is single use, and the client authenticated before its proof was checked.
The retry sends the same `auth_session`, or the same code, again.

```http
HTTP/1.1 400 Bad Request
Cache-Control: no-store
DPoP-Nonce: 8Jm0xLwT3o1vXy6cQhRkZ2uNfE9sPaD4bGiKtWqHrMY

{ "error": "use_dpop_nonce", "iss": "https://auth.example.com" }
```

**Switching it off.** The operator may set `dpop_bound_access_tokens: false` for
one client, in the manifest or through the admin API, where it needs
`qauth:admin:security` and a fresh passkey approval, as `pkce_required: false`
does. Such a client may call without a proof and gets Bearer tokens; one it
sends all the same is checked and binds as above. FiPA §9.5 asks for
sender-constrained tokens, so this is a deviation: `client.first_party_changed`
records it with the client's written reason, and each boot of the server logs a
warning naming the client. **While `DPOP_ENABLED` is off, no client is
DPoP-bound**, and each boot names every `native_backend` client.

A sign-in is bound at round 0 or not at all. A proof that comes with the
`auth_session` of a sign-in started without one is `400 invalid_session`, and so
is a bound sign-in once `DPOP_ENABLED` is off: the app starts a new one.

DPoP proves that the same key goes on. It does not prove which app runs: a public
client is still refused.

## A sign-in, round by round

**Round 0** is a request with no `auth_session`. It carries the authorization
request, which QAuth checks as `/oauth/authorize` does, and keeps for the rest
of the sign-in:

| Parameter                                 | Handling                                                                                                                                                                                      |
| ----------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `response_type`                           | `code`, required: anything else, or none, is `400 unsupported_response_type`                                                                                                                  |
| `code_challenge`, `code_challenge_method` | required, `S256`, unless the client's operator set `pkce_required: false`; one without the other is `400 invalid_request`                                                                     |
| `scope`, `resource`, `nonce`              | as at `/oauth/authorize`; a scope the client may not have is dropped, an agent-mode scope is `400 invalid_scope`, a resource the client may not be issued a token for is `400 invalid_target` |
| `state`                                   | accepted and bounded, never sent back: the endpoint never redirects                                                                                                                           |
| `login_hint`                              | the user's email address, at most 254 bytes, normalised; anything else is `400 invalid_request`                                                                                               |
| `max_age`, `prompt=login`                 | every sign-in here is a fresh one, so both are met; a registration or a reset under either is sent to the browser                                                                             |
| `prompt`                                  | `create` starts a registration; `consent` is sent to the browser; `none` alone is `400 login_required`; any other value, or `none` beside another, is `400 invalid_request`                   |
| `acr_values`                              | `400 unmet_authentication_requirements`                                                                                                                                                       |
| `redirect_uri`                            | one the client registered, for the browser leg; it binds the code (see below)                                                                                                                 |
| `interaction_types_supported`             | the steps the app can show, as comma-separated step URNs: at most 1024 bytes and 16 entries; a URN QAuth does not know is ignored; without it, every request is sent to the browser           |

A scope the step-up rules call dangerous (an admin scope, `write:…`) needs the
user's own consent, which only a browser can give: such a request is sent to
the browser too. Every other scope is granted on the operator's word that the
client is first party, recorded as `consent.administrative`.

**The next step** is a `403`:

```json
{
  "error": "insufficient_authorization",
  "iss": "https://auth.example.com",
  "auth_session": "Q2hhbGxlbmdlLWhhbmRsZS1mb3ItdGhlLW5leHQtcm91bmQ",
  "interaction_type_required": "urn:qauth:ia:password:v1-rc.0",
  "qauth_interaction_types_offered": [
    "urn:qauth:ia:password:v1-rc.0",
    "urn:qauth:ia:password_reset:v1-rc.0"
  ],
  "qauth_interaction_params": {
    "urn:qauth:ia:password:v1-rc.0": {},
    "urn:qauth:ia:password_reset:v1-rc.0": {}
  }
}
```

`interaction_type_required` is always a step the app listed, and
`qauth_interaction_types_offered` every step it may answer next, the required
one first. `qauth_interaction_params` holds what each offered step's screen
needs, `{}` when it needs nothing. Which step serves which transport is in the
[Interaction API reference](/reference/interaction-api/).

**The answer** to a step is the next request: the client's authentication, the
`auth_session`, `qauth_interaction_type` naming the step (required when several
were offered) and the step's own fields (`password`, `otp`, `new_password`,
`login_hint`). A field of another step is ignored; a step that was not offered,
or an answer that is malformed, is `400 invalid_request` and ends the sign-in.

**A rejected answer** is the same `403` for the same step, with a new
`auth_session` and `qauth_interaction_error`, one of a closed set:

| `qauth_interaction_error` | Meaning                                                                   |
| ------------------------- | ------------------------------------------------------------------------- |
| `invalid_credentials`     | a password, a code or a passkey was refused, whatever the account's state |
| `code_expired`            | the email code expired; the step asks for a new one                       |
| `password_rejected`       | a new password the realm's policy refuses, with the policy's `reasons`    |
| `captcha_failed`          | the bot challenge's answer was refused                                    |

No answer says why a step is asked, how many tries remain, whether an address
has an account, or which factors it holds: the first step is the same, in body
and in time, for an account, an unknown address and a disabled account.

**Eager answers.** Round 0 may answer the step it expects: `login_hint`,
`qauth_interaction_type` set to the password step and `password` sign a
password-only account in with one request, and a second redeems the code. An
eager answer to a step the app did not list, or that QAuth would not ask next,
is ignored: never checked, never counted.

```http
POST /oauth/authorize-challenge HTTP/1.1
Content-Type: application/x-www-form-urlencoded

response_type=code&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM
&code_challenge_method=S256&scope=openid%20profile&login_hint=alice%40example.com
&interaction_types_supported=urn%3Aqauth%3Aia%3Apassword%3Av1-rc.0%2Curn%3Aqauth%3Aia%3Aemail_code%3Av1-rc.0
&qauth_interaction_type=urn%3Aqauth%3Aia%3Apassword%3Av1-rc.0&password=…
&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer
&client_assertion=eyJ…
```

```json
{
  "authorization_code": "uY29tL2F1dGhvcml6YXRpb24tY29kZQ",
  "iss": "https://auth.example.com"
}
```

**Registration and reset.** `prompt=create` starts a registration, if the realm
allows sign-up and the client's `flows` list `register`. A reset starts with
`qauth_interaction_type` set to `urn:qauth:ia:password_reset:v1-rc.0` (and the
address as `login_hint`), if the client's `flows` list `reset`; a sign-in may
also switch to it, where its `403` offers the reset step. Either ends in a code
for the account, with no `amr` and no `auth_time`. A registration on an address
that already has an account signs the user in to it instead, and that code is
issued only to a client whose `flows` list `login`.

**The browser** takes over (`403 redirect_to_web`) for a request that lists no
step, a dangerous scope, `prompt=consent`, a registration or a reset under
`max_age` or `prompt=login`, and a step the app did not list (among them a recovery
code and the realm's [profile details](/integrate/hosted-ui/#the-profile-details),
which only the hosted pages take). It also takes over once a registration or a
reset is done where the realm's policy or the client's
[own sign-in policy](/operate/clients/#a-clients-own-sign-in-policy) requires MFA:
the account or the new password stands, and the user signs in with it there. The
app then starts the redirect flow; the sign-in here is over. A throttled round is
never sent to the browser: it is `429`, with `Retry-After`.

## The `auth_session` handle

The rounds of one sign-in are linked by an `auth_session` handle: 43 base64url
characters (32 random bytes) that an answer carries and the next request sends
back in its form body, never in the URL or a header. Every handle follows these
rules:

- **One round.** A handle is good for the one request that presents it. Its
  answer carries a new one, so a handle presented twice is spent. Of two
  requests sent at once with the same handle, only the first is processed.
- **One client.** A handle answers only for the client it was issued to. Another
  client that presents it gets `400 invalid_session`, and the owner's sign-in
  goes on.
- **One DPoP key.** A handle of a sign-in whose round 0 proved a DPoP key answers
  only with a proof of that key: `400 invalid_dpop_proof` otherwise, and the
  sign-in goes on.
- **A replay ends the sign-in.** A spent handle presented again by its own client
  while the sign-in is in progress ends it: the round in flight issues no code,
  and the user starts over. After the sign-in completed or expired, a spent
  handle is just `400 invalid_session`. So send one round at a time per user
  session, and never retry a round with the same handle: after a network
  failure, start a new sign-in.
- **A fixed lifetime.** A sign-in lives `FIRST_PARTY_AUTH_SESSION_TTL` seconds
  (10 minutes by default) from its first request, however many rounds it takes.
- **Budgets.** At most 10 rounds, and at most 3 wrong answers to one step (5 to
  an email code): the next is `400 invalid_session`, and the sign-in ends.
- **One account.** Once a factor names the account, the sign-in stays its own:
  an answer that names another ends it.
- **Ended by a reset.** A password reset ends every sign-in in progress for the
  account.
- **Never sent with the code**, nor with the token response.

QAuth keeps only a hash of each handle, and never logs or records the handle.
An end user who connects from another address in the middle of a sign-in is
recorded, and the sign-in goes on. A refusal of a round that took its handle
ends the sign-in; a throttle answers with a new handle. What is refused before
the handle is taken (client authentication, the first-party gate, the end
user's address, a frozen or unsupported parameter, the DPoP proof) leaves the
sign-in live.

## The answer

Every answer is JSON, carries `iss` (the realm's issuer, as discovery
publishes it; on the code's `200` too), `Cache-Control: no-store`, sets no
cookie and sends no `error_description`.

| Situation                                                                                                                                                                                         | HTTP | `error`                                                                                        |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---- | ---------------------------------------------------------------------------------------------- |
| Code issued                                                                                                                                                                                       | 200  | none: `authorization_code`                                                                     |
| Next step, or a rejected answer                                                                                                                                                                   | 403  | `insufficient_authorization`                                                                   |
| Continue in a browser                                                                                                                                                                             | 403  | `redirect_to_web`                                                                              |
| Browser origin, unbindable header or parameter, not a form, repeated or frozen parameter, malformed input or `auth_session`, PKCE missing where required, an answer not offered, missing IP claim | 400  | `invalid_request`                                                                              |
| `auth_session` unknown, expired, spent, replayed, another client's, over budget, or its sign-in ended                                                                                             | 400  | `invalid_session`                                                                              |
| DPoP proof missing, not valid, or of another key than the sign-in's                                                                                                                               | 400  | `invalid_dpop_proof`                                                                           |
| DPoP proof without a current nonce                                                                                                                                                                | 400  | `use_dpop_nonce`, with `DPoP-Nonce`                                                            |
| Client authentication failed                                                                                                                                                                      | 401  | `invalid_client`                                                                               |
| Not first party, wrong profile, no `code` response type, flow not allowed, registration or reset no longer allowed                                                                                | 400  | `unauthorized_client`                                                                          |
| An agent-mode scope; `response_type` not `code`                                                                                                                                                   | 400  | `invalid_scope`; `unsupported_response_type`                                                   |
| A resource the client may not be issued a token for                                                                                                                                               | 400  | `invalid_target`                                                                               |
| `acr_values` present                                                                                                                                                                              | 400  | `unmet_authentication_requirements`                                                            |
| `prompt=none`                                                                                                                                                                                     | 400  | `login_required`                                                                               |
| Throttled                                                                                                                                                                                         | 429  | `temporarily_unavailable`, with `Retry-After`; a new `auth_session` when the sign-in may go on |
| A store the round needs is unavailable, or a client secret check was shed                                                                                                                         | 503  | `temporarily_unavailable`, with `Retry-After`                                                  |
| An unexpected failure                                                                                                                                                                             | 500  | `server_error`                                                                                 |

While `FIRST_PARTY_LOGIN_ENABLED` is on, discovery lists the endpoint as
`authorization_challenge_endpoint`; off, the route does not exist (`404`) and
discovery says nothing of it.

## Redeeming its code

A finished sign-in ends in a code, which the backend redeems at
[`/oauth/token`](/integrate/oauth-flow/#3-exchange-the-code-for-tokens) with
`grant_type=authorization_code`, its client authenticated as on every request:

- **It lives 60 seconds**, and is redeemed once. A code of the redirect flow
  keeps its five minutes.
- **`redirect_uri`** is left out. When the challenge request carried one, the
  token request may send that same value instead. Any other value is
  `400 invalid_grant`, and the code stays unspent.
- **`code_verifier`** is the verifier of the challenge request's
  `code_challenge`. For a client whose operator set `pkce_required: false`,
  the code carries no challenge and is bound to the client alone: the token
  request sends no `code_verifier`, and one sent is `400 invalid_grant`. Each
  boot of the server logs a warning naming every such client, and once the
  operator sets `pkce_required` back to `true`, a code minted without PKCE is
  refused.
- **The DPoP proof** is one of the key the challenge requests proved, with a
  nonce ([above](#dpop-the-default)). A missing one, or one of another key, is
  `400 invalid_dpop_proof`, and the code stays unspent.
- **The tokens** carry the sign-in's `amr` (`["pwd"]` for a password) and
  `auth_time`, in the ID token and the JWT access token, and keep them across
  refreshes. The tokens of a registration or a password reset carry neither.
- **A refresh token** needs a session the user can end (ADR-017 Decision 9).
  No browser holds one here, so every code is issued under a session that
  only signs the user out: a sign-in's records its `amr` and `auth_time`, a
  registration's or a reset's records neither. When the request's `scope`
  holds `openid`, the ID token names it in `sid`. The exchange carries a
  refresh token, for a client whose
  `grant_types` list `refresh_token`, that refreshes until that session ends:
  the realm's browser session lifetime at most. The session ends when the
  user ends it in the account console or signs out everywhere, at a later reset
  or a disable, or when the app signs out.

## Signing out

The backend revokes its refresh token at `/oauth/revoke`, authenticated as on
every request, which ends the token's refresh family. That also ends the
session the sign-in left, once no other live refresh token is linked to it, and
every other client recorded on the session is told by back-channel logout.

An app that holds no refresh token sends the person's ID token to
[RP-initiated logout](/integrate/oauth-flow/#rp-initiated-logout) as
`id_token_hint`, with its `client_id`. No browser holds that session, so the
hint alone ends it at once, with its refresh family. An
[agent's tree](/integrate/agent-authorization/#when-the-approval-ends) goes on. Two cases leave the session
of such an app standing until its end, or until the person ends it in the
account console or signs out everywhere:

- A sign-in without `openid` in its `scope` gets no ID token, so it has no
  hint to send.
- With hybrid signing on (`HYBRID_SIGNING_ENABLED`), an ID token past its
  `exp` names no session any more: its post-quantum signatures are not kept
  that long. Send the hint while the ID token is still valid.

## Settings

| Variable                              | Default | Meaning                                                                                                                                                            |
| ------------------------------------- | ------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `FIRST_PARTY_LOGIN_ENABLED`           | `false` | Serve the endpoint and list it in discovery. The server logs the experimental item's warning at boot while it is on.                                               |
| `FIRST_PARTY_BACKEND_PEERS`           | empty   | The first-party backends' egress addresses, IP addresses and CIDR ranges, which get their own per-minute cap at this endpoint, `/oauth/token` and `/oauth/revoke`. |
| `FIRST_PARTY_BACKEND_PEER_RATE_LIMIT` | unset   | The requests per minute one listed address may make to each of those three routes. Set together with the list.                                                     |
| `FIRST_PARTY_AUTH_SESSION_TTL`        | `600`   | How long one sign-in's `auth_session` lives, in seconds, from its first request: 60 to 900.                                                                        |
| `DPOP_ENABLED`                        | `false` | Bind the sign-in, the code and the access tokens of a `native_backend` client to its DPoP key, unless its operator switched that off.                              |

Every user of a native app reaches QAuth from its backend's few addresses, so a
per-address cap sized for one caller would throttle the whole app. A request
from a listed address (its client address as `TRUST_PROXY` resolves it; no
other forwarded header) counts in a bucket of its own under the backend cap;
every other address keeps the route's own cap, the token endpoint's. The list
acts only while `FIRST_PARTY_LOGIN_ENABLED` is on.

## What it records

Each answer is an event ([Reading events](/integrate/reading-events/)):

- `authorize_challenge.request_rejected` — refused before or after the gate on
  the request's own terms, with the `reason` (`browser_origin`,
  `unsupported_header`, `unsupported_media_type`, `repeated_parameter`,
  `body_too_large`, `malformed_body`, `invalid_parameter`,
  `client_authentication_failed`,
  `end_user_ip_missing`, `end_user_ip_malformed`, `end_user_ip_not_public`,
  `session_store_unavailable`, `frozen_parameter`, `unsupported_parameter`,
  `dpop_nonce_required` (a client that needs a nonce, no attack by itself),
  `dpop_missing_proof`, `dpop_proof_refused`, `dpop_key_mismatch`,
  `answer_not_offered`,
  `interaction_type_missing`, `invalid_answer`, `sign_in_unavailable`, or the
  authorization request's own: `unsupported_response_type`, `pkce_missing`,
  `pkce_incomplete`, `pkce_method_unsupported`, `redirect_uri_not_registered`,
  `redirect_uri_not_permitted`, `login_hint_invalid`, `acr_values`,
  `prompt_unsupported`, `prompt_none`, `create_without_openid`,
  `agent_scope_mode_exceeded`, `resource_outside_client_audience`,
  `resource_not_approved`, `audience_algorithm_conflict`,
  `reserved_audience_not_listed`);
- `authorize_challenge.client_rejected` — refused by the first-party gate, with
  the `reason` (`cimd_client` for a CIMD client, which names no client;
  `code_response_type_missing` for a client without the `code` response type;
  `registration_not_allowed` and `reset_not_allowed` for a flow the realm or
  the client no longer allows), the client's profile and the flow;
- `authorize_challenge.redirected_to_web` — sent on to a browser, with the
  flow and the `reason` (`no_interaction_types`, `prompt_consent`,
  `consent_required`, `fresh_sign_in`, `step_not_offered`,
  `step_not_available`);
- `authorize_challenge.session_rejected` — an `auth_session` refused with
  `invalid_session`, with the `reason` (`unknown`, `client_mismatch`, `replay`,
  `ended`, `rounds_exhausted`, `failures_exhausted`, `subject_mismatch`,
  `transaction_ended`, `dpop_not_bound`, `dpop_disabled`) and the sign-in's
  `transactionId`, an id QAuth gives the sign-in: never the handle. A `replay`
  is the one to alert on;
- `authorize_challenge.end_user_ip_changed` — a round came from another end-user
  address than the round before, with the `previousIp`.

Once the end user's address is read, the envelope's `request.ip` is that
address and `ipSource` is `asserted`; before, it is the address the request came
from and `ipSource` is `peer`. `peerIp` always holds the address the request
came from. A code is recorded as `consent.administrative` (with `path`
`/oauth/authorize-challenge`) and `authorization.completed`, each step as the
sign-in engine's own events. The `qauth_first_party_steps_total` counter counts
the answers by `step` and `outcome` ([Observability](/operate/observability/)).
