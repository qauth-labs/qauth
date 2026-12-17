---
title: First-party login (FiPA)
description: The experimental authorization challenge endpoint, POST /oauth/authorize-challenge, for a native app's backend — who may call it, the checks every request passes, what it answers today and the settings that govern it.
sidebar:
  order: 11
lastVerified: '2026-12-17'
experimental: true
---

> **Experimental, and not yet usable outside the test suites.** The endpoint is
> item `fipa-challenge-endpoint` of the
> [experimental-feature registry](/reference/experimental-features/#fipa-challenge-endpoint):
> it may change in a minor release without a deprecation window, and the server
> logs a warning at boot while it is on. Until it drives the sign-in engine and
> its end-to-end suite passes, the server refuses to boot with
> `FIRST_PARTY_LOGIN_ENABLED=true` unless `NODE_ENV` is `test`.
> [ADR-017](/reference/records/adr/017-first-party-login/) has the whole design.

OAuth 2.0 for First-Party Applications, an IETF draft ("FiPA"), lets a native
app (iOS, Android, desktop) sign its users in with its own screens rather than a
browser window. The app never talks to QAuth: its backend calls
`POST /oauth/authorize-challenge` server to server, once per step of a sign-in,
and QAuth answers with the next step, a code, or `redirect_to_web` when the
sign-in must continue in a browser.

What is built today is the endpoint's front door: who may call it, the checks
every request passes, and the answer. Every request that passes is answered
`redirect_to_web`, so the app continues on the [redirect flow](/integrate/oauth-flow/)
in the system browser. The steps themselves (identifier, password, email code,
new password, reset) follow in #665.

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
5. **The `auth_session`**, when the request presents one: see below.

## The `auth_session` handle

The rounds of one sign-in are linked by an `auth_session` handle: 43 base64url
characters (32 random bytes) that an answer carries and the next request sends
back in its form body, never in the URL or a header. Today no answer carries
one yet; the steps that hand it out follow in #665. What is built is the rule
every handle follows:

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
- **Ended by a reset.** A password reset ends every sign-in in progress for the
  account.
- **Never sent with the code**, nor with the token response.

QAuth keeps only a hash of each handle, and never logs or records the handle.
An end user who connects from another address in the middle of a sign-in is
recorded, and the sign-in goes on. Today a request that presents a handle QAuth
still holds ends its sign-in and is answered `redirect_to_web`, as every other
request is.

## The answer

Every answer is JSON, carries `iss` (the realm's issuer, as discovery
publishes it), `Cache-Control: no-store`, sets no cookie and sends no
`error_description`. Today a request that passes every check gets:

```http
HTTP/1.1 403 Forbidden
Content-Type: application/json
Cache-Control: no-store

{ "error": "redirect_to_web", "iss": "https://auth.example.com" }
```

| Situation                                                                                                                | HTTP | `error`                   |
| ------------------------------------------------------------------------------------------------------------------------ | ---- | ------------------------- |
| Continue in a browser                                                                                                    | 403  | `redirect_to_web`         |
| Browser origin, unbindable header, not a form, repeated parameter, malformed `auth_session`, missing or refused IP claim | 400  | `invalid_request`         |
| `auth_session` unknown, expired, spent, replayed, another client's, or over budget                                       | 400  | `invalid_session`         |
| Client authentication failed                                                                                             | 401  | `invalid_client`          |
| A client secret check shed while the password hashing queue is full, or the `auth_session` store unavailable             | 503  | `temporarily_unavailable` |
| Not first party, wrong profile, flow not allowed                                                                         | 400  | `unauthorized_client`     |
| Throttled                                                                                                                | 429  | `temporarily_unavailable` |

While `FIRST_PARTY_LOGIN_ENABLED` is on, discovery lists the endpoint as
`authorization_challenge_endpoint`; off, the route does not exist (`404`) and
discovery says nothing of it.

## Redeeming its code

Once the steps land (#665), a finished sign-in ends in a code, which the
backend redeems at [`/oauth/token`](/integrate/oauth-flow/#3-exchange-the-code-for-tokens)
with `grant_type=authorization_code`, its client authenticated as on every
request. The token endpoint already takes it:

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
  `session_store_unavailable`);
- `authorize_challenge.client_rejected` — refused by the first-party gate, with
  the `reason` (`cimd_client` for a CIMD client, which names no client), the
  client's profile and the flow;
- `authorize_challenge.redirected_to_web` — sent on to a browser;
- `authorize_challenge.session_rejected` — an `auth_session` refused with
  `invalid_session`, with the `reason` (`unknown`, `client_mismatch`, `replay`,
  `ended`, `rounds_exhausted`, `failures_exhausted`, `subject_mismatch`) and the sign-in's
  `transactionId`, an id QAuth gives the sign-in: never the handle. A `replay`
  is the one to alert on;
- `authorize_challenge.end_user_ip_changed` — a round came from another end-user
  address than the round before, with the `previousIp`.

Once the end user's address is read, the envelope's `request.ip` is that
address and `ipSource` is `asserted`; before, it is the address the request came
from and `ipSource` is `peer`. `peerIp` always holds the address the request
came from. The `qauth_first_party_steps_total` counter counts the answers by
`step` and `outcome` ([Observability](/operate/observability/)).
