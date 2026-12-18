---
title: First-party login (FiPA)
description: The experimental authorization challenge endpoint, POST /oauth/authorize-challenge, for a native app's backend — who may call it, the checks every request passes, a sign-in round by round, what each answer means and the settings that govern it.
sidebar:
  order: 11
lastVerified: '2026-12-17'
experimental: true
---

> **Experimental, and not yet usable outside the test suites.** The endpoint is
> item `fipa-challenge-endpoint` of the
> [experimental-feature registry](/reference/experimental-features/#fipa-challenge-endpoint):
> it may change in a minor release without a deprecation window, and the server
> logs a warning at boot while it is on. Until its end-to-end suite passes
> (#666), the server refuses to boot with `FIRST_PARTY_LOGIN_ENABLED=true`
> unless `NODE_ENV` is `test`.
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

1. **The request itself.** No browser headers, no `DPoP` or
   `OAuth-Client-Attestation` header (the endpoint cannot bind either yet, so no
   client believes its code is bound when it is not) and an
   `application/x-www-form-urlencoded` body, all checked before the body is
   read; then no parameter repeated. A failure is `400 invalid_request`. The
   body is at most 16 KiB, `413` beyond, and `client_assertion` at most 8192
   characters; each of these refusals is recorded too.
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
   `request_uri`: the endpoint does not bind codes to a DPoP key yet, nor
   read a request object, so no client believes it does. A request that
   presents an `auth_session` may not carry a parameter of the authorization
   request (below) either. Both are `400 invalid_request`, and the sign-in
   goes on with the same handle.
6. **The `auth_session`**, when the request presents one: see below.
7. **The round itself**: the sign-in engine's limits first, then the
   authorization request's checks, then the step. A throttled round is `429`,
   whatever the request asks for.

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
{ "authorization_code": "uY29tL2F1dGhvcml6YXRpb24tY29kZQ", "iss": "https://auth.example.com" }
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
`max_age` or `prompt=login`, and a step the app did not list (a recovery code,
which only the hosted pages redeem, among them). The app then starts the
redirect flow; the sign-in here is over. A throttled round is never sent to the
browser: it is `429`, with `Retry-After`.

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
user's address, a frozen or unsupported parameter) leaves the sign-in live.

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
| Client authentication failed                                                                                                                                                                      | 401  | `invalid_client`                                                                               |
| Not first party, wrong profile, no `code` response type, flow not allowed, registration or reset no longer allowed                                                                                | 400  | `unauthorized_client`                                                                          |
| An agent-mode scope; `response_type` not `code`                                                                                                                                                   | 400  | `invalid_scope`; `unsupported_response_type`                                                   |
| A resource the client may not be issued a token for                                                                                                                                               | 400  | `invalid_target`                                                                               |
| `acr_values` present                                                                                                                                                                              | 400  | `unmet_authentication_requirements`                                                            |
| `prompt=none`                                                                                                                                                                                     | 400  | `login_required`                                                                               |
| Throttled                                                                                                                                                                                         | 429  | `temporarily_unavailable`, with `Retry-After`; a new `auth_session` when the sign-in may go on |
| A store the round needs is unavailable, or a client secret check was shed                                                                                                                         | 503  | `temporarily_unavailable`, with `Retry-After`                                                  |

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
  user ends it on the account page or signs out everywhere, at a later reset
  or a disable, or when the app signs out.

## Signing out

The backend revokes its refresh token at `/oauth/revoke`, authenticated as on
every request, which ends the token's refresh family. To end the session the
sign-in left as well, it sends the person's ID token to
[RP-initiated logout](/integrate/oauth-flow/#rp-initiated-logout) as
`id_token_hint`, with its `client_id`. No browser holds that session, so the
hint alone ends it at once, with its refresh family, and every other client
recorded on it is told by back-channel logout. Two cases leave the session
standing until its end, or until the person ends it on the account page or
signs out everywhere:

- A sign-in without `openid` in its `scope` gets no ID token, so it has no
  hint to send. Its refresh family still ends at `/oauth/revoke`.
- With hybrid signing on (`HYBRID_SIGNING_ENABLED`), an ID token past its
  `exp` names no session any more: its post-quantum signatures are not kept
  that long. Send the hint while the ID token is still valid.

## Settings

| Variable                              | Default | Meaning                                                                                                                                                            |
| ------------------------------------- | ------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `FIRST_PARTY_LOGIN_ENABLED`           | `false` | Serve the endpoint and list it in discovery. Refused at boot unless `NODE_ENV` is `test`, for now.                                                                 |
| `FIRST_PARTY_BACKEND_PEERS`           | empty   | The first-party backends' egress addresses, IP addresses and CIDR ranges, which get their own per-minute cap at this endpoint, `/oauth/token` and `/oauth/revoke`. |
| `FIRST_PARTY_BACKEND_PEER_RATE_LIMIT` | unset   | The requests per minute one listed address may make to each of those three routes. Set together with the list.                                                     |
| `FIRST_PARTY_AUTH_SESSION_TTL`        | `600`   | How long one sign-in's `auth_session` lives, in seconds, from its first request: 60 to 900.                                                                        |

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
  `answer_not_offered`,
  `interaction_type_missing`, `invalid_answer`, `sign_in_unavailable`, or the
  authorization request's own: `unsupported_response_type`, `pkce_missing`,
  `pkce_incomplete`, `pkce_method_unsupported`, `redirect_uri_not_registered`,
  `redirect_uri_not_permitted`, `login_hint_invalid`, `acr_values`,
  `prompt_unsupported`, `prompt_none`, `create_without_openid`,
  `agent_scope_mode_exceeded`, `resource_outside_client_audience`,
  `audience_algorithm_conflict`, `reserved_audience_not_listed`);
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
  `transaction_ended`) and the sign-in's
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
