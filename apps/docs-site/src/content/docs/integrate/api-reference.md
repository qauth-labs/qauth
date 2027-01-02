---
title: API Reference
description: Hand-written reference for every path in QAuth's committed OpenAPI spec.
sidebar:
  order: 4
lastVerified: '2026-12-24'
---

Hand-written reference for QAuth's HTTP endpoints. The **authoritative, always-current**
contract is the interactive OpenAPI / Swagger UI served at /docs on any running
instance — this page is a stable, linkable companion. The same contract is also
published as a static file: [`openapi.json`](https://docs.qauth.dev/openapi.json).

For step-by-step flows with copy-paste `curl`, see the [OAuth 2.1 Flow](/integrate/oauth-flow/)
guide; for working client code, see [Code Examples](/integrate/code-examples/); for the
login/consent/resume screens an end user sees, see [Hosted UI](/integrate/hosted-ui/).

**Conventions**

- Base URL / issuer: `http://localhost:3000` (your `JWT_ISSUER`).
- Client-management, account and hosted-UI bodies are **JSON**
  (`application/json`) with **camelCase** fields. OAuth wire endpoints (the OAuth 2.1
  section below) use **`application/x-www-form-urlencoded`** with **snake_case** per the RFCs.
- Access tokens are **EdDSA (Ed25519)** JWTs; verify against
  `GET /.well-known/jwks.json`.
- Path parameters are written in OpenAPI's `{param}` style below (matching
  `openapi.json`), not the `:param` style the Fastify route files use internally.

## Error model

QAuth answers an error in one of two formats (ADR-019 Decision 7). Branch on the machine-readable
member and the HTTP status, never on the wording, which may change.

**Problem documents.** Every route that is not an OAuth protocol endpoint (client
management, the account and developer APIs, consents, the hosted UI, the well-known documents and any path no route serves)
answers with an RFC 9457 problem details document, sent as `application/problem+json`:

```json
{
  "type": "https://docs.qauth.dev/reference/problem-types/#validation-error",
  "title": "Validation error",
  "status": 400,
  "detail": "The request is not valid.",
  "instance": "/developer/v1-rc.1/clients",
  "code": "validation_error",
  "trace_id": "7d1c2e9a-5b8f-4f3e-9c6a-1e2d3f4a5b6c",
  "errors": [
    {
      "pointer": "/client_name",
      "message": "Invalid input: expected string, received undefined"
    }
  ]
}
```

- `code` is the stable, machine-readable name of the error. The list of codes, with each one's
  `type`, status and title, is on [Problem types](/reference/problem-types/).
- `trace_id` is the id the server logged the request under, the `X-Request-Id` the response also
  carries (the header `REQUEST_ID_HEADER` names), on every answer, the 404 of a path no route
  serves and a request the server could not read included. Quote it when you report a failure.
- `errors` names each field a validation failure rejected: `pointer` is an RFC 6901 JSON Pointer
  into the body or the parameters, and `message` says what is wrong with it. The validator's own
  issue objects also carry the schema path, the rule keyword and a parameter bag, and those
  describe how QAuth is built rather than what it accepts, so they are not returned. At most 20
  entries are returned, and a `pointer` or a `message` longer than 500 characters is cut there. An
  array longer than its limit is one entry for the array as a whole; its elements are not checked. A
  weak password's feedback arrives as entries whose pointer names the password field.
- A 5xx carries no `detail`. A 401 or 403 from a route that takes a bearer token also carries a
  `WWW-Authenticate` challenge (RFC 6750 §3): `error="invalid_token"` for a token that was
  presented and refused (`invalid_access_token`, `access_token_expired`), and no error code for a
  request that presented none (`unauthorized`).

**OAuth error bodies.** The OAuth protocol endpoints answer with the body their specification
defines, `application/json` with only `error` and, where there is something to say,
`error_description`: the authorization, token, introspection, revocation, dynamic registration and
userinfo endpoints and the wallet-facing OID4VP endpoints.

```json
{
  "error": "invalid_client",
  "error_description": "the client's metadata document could not be used"
}
```

`error` is the registered code (RFC 6749 §5.2, RFC 7591 §3.2.2, RFC 6750 §3.1); the codes are
listed in [OAuth 2.1 Flow → Errors](/integrate/oauth-flow/#errors). `error_description` is omitted
where describing the failure would be an enumeration oracle: client authentication failures answer
with the bare `invalid_client`. The `Retry-After` and `WWW-Authenticate` headers are sent as before.

| Status | Meaning                                                                                                                                                                                   |
| ------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `400`  | Malformed request / validation error                                                                                                                                                      |
| `401`  | Missing, malformed, or invalid bearer token / session                                                                                                                                     |
| `403`  | Authenticated but not permitted (e.g. insufficient scope)                                                                                                                                 |
| `404`  | Resource not found                                                                                                                                                                        |
| `409`  | Conflict (e.g. a resource that must be unique)                                                                                                                                            |
| `429`  | Rate limited                                                                                                                                                                              |
| `503`  | Too busy to check a client secret now, or a CIMD client's metadata document cannot be fetched now and no valid copy is kept; `Retry-After` says when to retry (`temporarily_unavailable`) |

---

## System

Unauthenticated operational endpoints.

### `GET /`

Root endpoint. Returns a fixed greeting to verify the server is running.

**`200 OK`**: `{ "message": "Hello API" }`

### `GET /health`

Liveness probe. Answers on any host, checks no dependency, and names the
service roles the process runs.

**`200 OK`**:

```json
{
  "status": "ok",
  "timestamp": "2026-07-27T00:00:00.000Z",
  "roles": ["web", "api", "admin", "signer", "delivery"]
}
```

### `GET /ready`

Readiness probe. Answers on any host and runs the checks the process's roles
need: `database` and `config_digest` on every role, `redis` on `web`, `api` and
`admin`, `kek` on `signer` and `outbox` on `delivery`. A process that calls the
signer service also has `signer_certificate` while
`INTERNAL_TLS_DENIED_CERTIFICATES` is set.

**`200 OK`** (every check passed):

```json
{
  "status": "ok",
  "roles": ["api"],
  "checks": { "database": { "status": "ok" }, "redis": { "status": "ok" } }
}
```

**`503 Service Unavailable`**: a problem document with the code
`service_unavailable`, whose `detail` names the failed checks and whose
extension members `roles` and `checks` carry what the `200` answer carries,
each failed check as `{ "status": "fail", "reason": "error" }` or
`"reason": "timeout"`.

Both are rate-limited per client address. The Prometheus metrics are not on
this port: they are served on the internal listener (see
[Observability](/operate/observability/#who-can-read-the-metrics)).

---

## Sign-up, sign-in and sign-out

QAuth has no route that takes a password and returns tokens, and none that
registers an account from a JSON body
([ADR-017](/reference/records/adr/017-first-party-login/) Decision 12). A
person types a password on the hosted pages, and your app gets a code:

| To                               | Do                                                                                                                                                                                                                                                                                                            |
| -------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Sign a person in                 | Send the browser to [`/oauth/authorize`](/integrate/oauth-flow/), the code flow with PKCE, and redeem the code at `POST /oauth/token`.                                                                                                                                                                        |
| Sign a person up                 | Send the same request with [`prompt=create`](/integrate/oauth-flow/#registration-promptcreate). It works while the realm's `accounts.allowSignUp` is on (off by default) and the client's operator-set [`hosted_flows`](/operate/docker/#clients-that-may-start-a-registration-hosted_flows) name `register`. |
| Verify an email address          | Nothing to call. The hosted pages mail an 8-digit code during the sign-up, and during the sign-in of an account that still has to be verified. "Send a new code" on the page mails another.                                                                                                                   |
| Get tokens for a script          | Use the operator's CLI client ([Tokens for scripts and CI](#tokens-for-scripts-and-ci)), or a service account for a job with no person.                                                                                                                                                                       |
| Sign a person out of your app    | Send the browser to the end-session endpoint, [`/oauth/end-session`](/integrate/oauth-flow/#rp-initiated-logout), and revoke your refresh token at `POST /oauth/revoke`.                                                                                                                                      |
| Sign a person out everywhere     | The person does it in the account console, or an app does it for them with [`POST /account/v1-rc.1/sessions/end-all`](#post-accountv1-rc1sessionsend-all).                                                                                                                                                    |
| Sign in from a native app's form | The experimental authorization challenge endpoint, off by default ([First-party login](/integrate/first-party-login/)).                                                                                                                                                                                       |

The JSON routes that did this before are gone; the
[upgrade guide](/operate/upgrades/#the-password-routes-under-auth-are-gone)
names what replaces each one.

### `GET /auth/security-log`

Where the link of a [security notice](/operate/security-notices/#the-link-to-the-security-log) leads.
It redirects to the security log of the realm's account console, at the address the realm policy
`accounts.consoleUrl` names. It reads no cookie, sets none, and takes nothing from the request.

**`303 See Other`** with `Location: <accounts.consoleUrl>/security-log`. **`404 Not Found`**, an HTML
page, for a realm that names no console.

### `GET /auth/agents`

Where the link of the [notice of a new agent grant](/operate/security-notices/#a-new-agent-grant)
leads. It redirects to the page of the realm's account console that lists the agents with access to
the account, as `GET /auth/security-log` does to the security log: it reads no cookie, sets none, and
takes nothing from the request.

**`303 See Other`** with `Location: <accounts.consoleUrl>/connected-apps`. The page may change in a
later release; the link stays. **`404 Not Found`**, an HTML page, for a realm that names no console.

### `GET /auth/pass`

The page a mailed pass link opens: `<issuer>/auth/pass?pass=<43-char base64url>`,
where `<issuer>` is the issuer of the account's realm. The send-ceiling notice
and the password-disabled notice carry it. The pass is single use, bound to the
address it was mailed to and valid 24 hours. It takes one reset or registration
start on the hosted pages past every per-address send cap; the code that start
mails is still required.

Opening the link does not spend the pass: it starts an interaction in this
browser, with a flow cookie of its own, that holds the pass's hash, and answers
`303` to the interaction's ceremony page, whose path names the interaction id
and nothing else. Only the start the interaction carries spends the pass, so a
mail gateway's link scanner or a browser prefetch spends nothing. A reset starts at the `password_reset` step, which
the reference ceremony app shows as "Reset your password", one address field (#645); a
registration at the `identifier` step. The interaction runs that start on the
hosted pages for no client: a reset while the hosted pages are on, a
registration while the realm also offers sign-up. It mails only the address
the pass is bound to: any other address is answered alike and mailed nothing.
Every code of the start, a new code included, goes past the per-address send
caps while the pass lives; a send never spends it. When the start finishes,
the password is reset or the account registered, the pass is spent, nobody
is signed in, and the browser goes on to a sign-in with the address filled in,
which ends on [`/interaction/v1-rc.0/account/status`](#hosted-ui). A registration whose address an account holds by then
creates nothing: once the code proves the mailbox, it goes on to that
sign-in too. A cancel goes to the same page and spends nothing.

The same path opens an account's set-up or reset link: the link an admin mails
with `users.create` or `users.links.send`, or copies with `users.links.copy`
(ADR-019 Decision 7, #1388). A `pass` the send caps do not hold is read as a
link token. One that may still set its account up starts an interaction at the
`account_setup` step in this browser; one of an account that holds a password
starts a reset, at the `new_password` step with the purpose `reset`. Either
answers `303` to its ceremony page, which names the interaction id and
nothing else. Opening it spends nothing either: storing the account's first
password or passkey, or its new password, spends it, once.

**Query**: `pass` — the mailed pass, or the set-up token. A missing, malformed,
unknown, used or expired pass or token, one of another realm, and a set-up
token whose account is disabled, a mailed set-up token whose account holds a
credential, and a mailed reset token whose account holds a passkey or an
authenticator app, get one `400` HTML page and no interaction. Every answer
carries `Cache-Control: no-store` and `Referrer-Policy: no-referrer`, and the
request log censors the `pass` value.

### `POST /auth/admin-enrolment`

The start of an admin's one-time enrolment (ADR-019 Decision 7, #621). The
break-glass CLI's `enrol-admin` prints `<issuer>/ui/admin-enrolment#token=<43-char base64url>`;
the ceremony app's page at that path reads the token from the fragment and,
when the person presses its button, posts it here as a form with the one
member `token`, from the realm origin. A post from another site gets `403`.

A token that may still be redeemed starts an interaction in this browser at
the Interaction API's `admin_enrolment` step, with a flow cookie of its own,
and answers `303` to the interaction's ceremony page. Starting spends nothing:
the step's answer stores the account's first passkey and spends the token in
one transaction. A missing, damaged, unknown, used or expired token gets one
`400` HTML page and no interaction, and so does every post while passkey
sign-in (`WEBAUTHN_ENABLED`) is off. A realm that names its ceremony app's
error page (`ceremonyApp.errorPage`) gets `303` to it instead, with
`code=admin_enrolment_refused`. Every answer carries `Cache-Control: no-store`
and `Referrer-Policy: no-referrer`; the token is never echoed or logged.

### `GET /auth/admin-enrolment/status`

The page an admin enrolment ends on, when the realm names no ceremony error
page. **Query**: `result` — `enrolled` (the passkey is stored), `cancelled`
(nothing is stored; the URL works until it expires) or `refused` (the URL
enrolled nothing). Any other value, or none, reads as `refused`. A realm that
names its ceremony app's error page gets `303` to it instead, with
`code=admin_enrolment_finished` and `enrolled=true|false`, or
`code=admin_enrolment_refused`.

### `GET /approvals/{realmId}/{approvalId}`

The `approvalUrl` of an approval for a security operation (ADR-019 Decision 7,
#617), on the origin of the requester's realm. Opened in a browser that holds
a session of that realm, by an account that may give the approval now, it
starts an interaction at the Interaction API's `approval` step, with a flow
cookie of its own, and answers `303` to the interaction's ceremony page. The
step's challenge is bound to the approval's `op_hash`; its personal data is
the operation as the stored approval shows it, with the requester's note
apart as a quote.

A browser with no session gets a `400` HTML page that asks it to sign in.
Every other start gets one `400` HTML page and no interaction, the same for
each: an id that is not a UUID, an approval that is unknown, of another
realm, no longer pending or expired, one this account may not decide (the
requester gives at most their own first approval), an account that holds no
passkey of its realm to approve with, and every link while the server has no
approval factor: a server with passkeys off (`WEBAUTHN_ENABLED=false`) has
none. A realm that names its ceremony app's error page
(`ceremonyApp.errorPage`) gets `303` to it instead, with
`code=approval_refused` and `signed_in=true|false`. Every answer carries
`Cache-Control: no-store` and `Referrer-Policy: no-referrer`.

### `GET /approvals/status`

The page an approval ends on, when the realm names no ceremony error page.
**Query**: `result` — `approved` (the approval is given; the operation runs
once it holds every approval it needs), `denied` (the approval is declined for
good), `cancelled` (nothing is decided; the link works until the approval
expires) or `refused` (nothing is decided). Any other value, or none, reads as
`refused`. A realm that names its ceremony app's error page gets `303` to it
instead, with `code=approval_finished` and `result`, or
`code=approval_refused`.

### `GET /device`

The `verification_uri` of the device authorization grant (RFC 8628 §3.3,
#660), on the realm's primary host. A browser that holds a session of the
realm gets `303` to the ceremony page of a new interaction at the Interaction
API's `device_code` step, with a flow cookie of its own. **Query**:
`user_code`, optional, as `verification_uri_complete` carries it: when it
names a pending device authorization, the interaction starts at the
`device_confirm` step instead, which is always asked; when it names nothing,
at `device_code` with `invalid_user_code`; past a hard stop of the code entry,
at an empty `device_code` step. Codes that come with the link have their own
hard stops, so visits to links never stop a person who types a code. A browser with no session gets
`303` to the ceremony page of a sign-in that carries the code, and the code
entry starts once the sign-in finishes. The redirect carries the interaction
id alone, never the user code, and every answer carries
`Cache-Control: no-store` and `Referrer-Policy: no-referrer`. `429` when the
authorization endpoint's budget for the address is spent; the code entry's
own hard stops answer on the Interaction API (see the
[device authorization grant](/integrate/oauth-flow/#device-authorization-grant-rfc-8628)).

### `GET /device/status`

The page a device code entry ends on, when the realm names no ceremony error
page. **Query**: `result` — `approved` (the device signs in at its next poll;
the page tells the person to return to it), `denied` (the device gets
`access_denied`), `cancelled` (nothing is decided; the code works until it
expires), `expired` (the code expired or was used) or `refused` (the client
may no longer be approved). Any other value, or none, reads as `expired`. A
realm that names its ceremony app's error page gets `303` to it instead, with
`code=device_finished` and `result`.

---

## OAuth 2.1

Full request/response detail and a worked end-to-end walkthrough live in the
[OAuth 2.1 Flow](/integrate/oauth-flow/) guide. Contract summary:

| Endpoint                                                                                    | Method    | Body type    | Purpose                                                                                                                                            |
| ------------------------------------------------------------------------------------------- | --------- | ------------ | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| [`/oauth/authorize`](/integrate/oauth-flow/#2-redirect-the-user-to-oauthauthorize)          | GET, POST | query / form | Start `authorization_code` + PKCE. POST mirrors GET with form-encoded params (OIDC Core §3.1.2.1) — browser-navigated either way, not an API call. |
| [`/oauth/token`](/integrate/oauth-flow/#3-exchange-the-code-for-tokens)                     | POST      | form         | `authorization_code` / `refresh_token` / `client_credentials` / `token-exchange` (RFC 8693) / `device_code` (RFC 8628)                             |
| [`/oauth/device_authorization`](/integrate/oauth-flow/#device-authorization-grant-rfc-8628) | POST      | form         | Start the device authorization grant (RFC 8628): a device code, a user code and the verification URI                                               |
| [`/oauth/introspect`](/integrate/oauth-flow/#token-introspection-rfc-7662)                  | POST      | form         | Token introspection (RFC 7662) — confidential clients only                                                                                         |
| [`/oauth/userinfo`](/integrate/oauth-flow/#userinfo-oidc)                                   | GET, POST | —            | OIDC UserInfo (Bearer header, or POST with a form-encoded `access_token`, RFC 6750 §2.2)                                                           |
| [`/oauth/register`](/integrate/oauth-flow/#dynamic-client-registration-rfc-7591)            | POST      | JSON         | Dynamic Client Registration (RFC 7591, open mode)                                                                                                  |
| `/oauth/revoke`                                                                             | POST      | form         | Token revocation (RFC 7009)                                                                                                                        |
| [`/oauth/end-session`](/integrate/oauth-flow/#rp-initiated-logout)                          | GET, POST | query / form | RP-initiated logout (OpenID Connect RP-Initiated Logout 1.0) — browser-navigated, not an API call                                                  |
| [`/oauth/authorize-challenge`](/integrate/first-party-login/)                               | POST      | form         | Experimental, off by default: the FiPA authorization challenge endpoint for an operator-flagged `native_backend` client, server to server          |

Key contract facts:

- `response_type` is `code` only; `code_challenge_method` is `S256` only (PKCE required).
- Tokens carry `iss`, `aud` (RFC 8707 resource binding), `exp`, `iat`, and `scope`.
- `client_credentials` tokens set `sub = client_id` and issue **no** refresh token.
- Scopes are **deny-by-default** (client allowlist; DCR clients capped to the
  realm's allowlist, which `DEFAULT_DYNAMIC_REGISTRATION_SCOPES` seeds). The
  `qauth:` scope namespace is QAuth's own, the admin API's scopes among them: no
  realm allowlist holds one, so dynamic registration drops one, a CIMD
  document's is ignored, and discovery does not list them
  ([admin permissions](/reference/admin-permissions/)).
- The `urn:ietf:params:oauth:grant-type:token-exchange` grant (RFC 8693, ADR-007 §2)
  lets an **agent** client delegate on behalf of a user: `sub` stays the user and
  an `act` claim names the agent (nested for chained delegation). Agent-only and
  default-deny; scope/audience are preserved or narrowed, never widened. While
  `AUTHORITY_TREE_ENABLED` is on, the tokens of an agent's approval have `act` too, an
  exchange adds only [another agent](/integrate/agent-authorization/#the-act-claim-shape),
  and the parameter `spawn_assertion`, one compact JWT of
  at most 8192 characters, lets an agent start another under a DPoP key of that one's
  own, and one it may not start is `400 actor_unauthorized`
  ([Start another agent](/integrate/agent-authorization/#start-another-agent)). An agent
  type that narrows its own token names what the new one may do in
  `authorization_details` (RFC 9396), and one that starts another names it in the
  assertion. Where nothing is named the new token has none, and what it may not have is
  `400 invalid_authorization_details`
  ([Name what each new token may do](/integrate/agent-authorization/#name-what-each-new-token-may-do)). See the
  [Token Exchange](/integrate/oauth-flow/#token-exchange--agent-on-behalf-of-delegation-rfc-8693)
  section and the [Agent Authorization guide](/integrate/agent-authorization/).
- DPoP (RFC 9449), when the operator sets `DPOP_ENABLED=true`: a token request
  that carries a `DPoP` proof gets an access token bound to the proof's key
  (`cnf.jkt` in the token, `token_type: "DPoP"` in the response), whatever the
  grant. Send `dpop_jkt` on the authorization request to bind the code to the
  key too. A public client's refresh token is bound to the key and needs a
  proof under it on every refresh; a confidential client's is not. A client
  marked `dpop_bound_access_tokens` must send a
  proof on every token request, or gets `400 invalid_dpop_proof`: the default of
  a first-party `native_backend` client, and what the operator sets for any
  other. While `AUTHORITY_TREE_ENABLED` is on, an agent type owes one too, whatever
  it is marked. The proof of a `native_backend` client and of such an agent type
  also carries a nonce of the server:
  without a current one the answer is `400 use_dpop_nonce`, with the nonce to use
  in `DPoP-Nonce`
  ([First-party login](/integrate/first-party-login/#dpop-the-default),
  [Agent types](/integrate/agent-authorization/#the-key-an-agent-types-tokens-are-bound-to)).
  Discovery
  then lists the accepted proof algorithms in `dpop_signing_alg_values_supported`.
  A resource server built on `@qauth-labs/resource-guard` accepts a bound token
  once its `dpop` option is `accept` or `required` (#667): the token comes under
  the `DPoP` scheme with a fresh proof of its key. With `dpop` left at `off`, it
  refuses every bound token, and a client that calls it sends no proof, so its
  tokens stay unbound. Four kinds of token are always bound, so such a resource
  server needs `dpop` on to take them: the tokens of a client marked
  `dpop_bound_access_tokens`, those of an agent type while `AUTHORITY_TREE_ENABLED`
  is on, a token exchanged from a DPoP-bound subject token, and an access token
  issued for a `cnf`-bound ID-JAG. For a resource server that cannot turn `dpop`
  on, the operator lets agent types
  [ask for a bearer token](/integrate/agent-authorization/#a-token-for-a-resource-that-takes-only-bearer).
- Dynamic Client Registration (`POST /oauth/register`) accepts the optional
  QAuth extension field `is_agent` (boolean, default `false`) marking the client
  as an AI agent; it is echoed back in the response. The flag is self-asserted
  and untrusted — see [Agent Authorization](/integrate/agent-authorization/#1-agent-client-type-is_agent).

### Token response (`POST /oauth/token`, `200 OK`)

```json
{
  "access_token": "eyJ…",
  "access_token_pqc_signature": "g0e4CKA…", // hybrid signing only: the access token's ML-DSA signature, base64url (ADR-022 §3)
  "refresh_token": "a1b2…", // omitted for client_credentials, token-exchange, a client whose grant_types leave out refresh_token, and a code no stored consent covers (its scopes at each resource)
  "id_token": "eyJ…", // authorization_code grant only, when `openid` was granted
  "expires_in": 900,
  "token_type": "Bearer",
  "scope": "openid profile email", // present when scopes granted
  "issued_token_type": "urn:ietf:params:oauth:token-type:access_token" // token-exchange only (RFC 8693 §2.2.1)
}
```

`access_token_pqc_signature` is present exactly when the access token is
hybrid (`HYBRID_SIGNING_ENABLED`, on by default since 0.2.11), on every grant: the access
token's detached ML-DSA signature over its JWS Signing Input, base64url without
padding, the same one the [reference endpoint](#get-pqcsignature) serves. A
client that does not know it ignores it (RFC 6749 §5.1), and may pass it to a
resource server in the `PQC-Signature` request header
([PQC verifier guide](/operate/pqc-verifier-guide/#the-pqc-signature-request-header)).
The ID token is classical and carries no such member.

`id_token` is a separate, client-audienced (`aud` = your `client_id`) EdDSA JWT
asserting the sign-in event: `sub`, `nonce` (when sent), `auth_time` (when a
sign-in backs the code), `amr` (when that sign-in recorded its methods),
`qauth_upstream` (the upstream provider whose proof that sign-in completed
with, #1176), `sid` (the browser session, when one backs the code), `name` (only under the
`profile` scope, and only when set on the user), and `email` /
`email_verified` (only under the `email` scope, same trust-ordered resolution
as the [UserInfo response](#userinfo-response-getpost-oauthuserinfo-200-ok)
below). The ID token and UserInfo release the same profile and email claims
for the same grant. Only the `authorization_code` grant issues one;
`refresh_token` does not reissue it. See
[ID token claims](/integrate/oauth-flow/#id-token-claims-oidc) for the full
list.

### Introspection response (`POST /oauth/introspect`, `200 OK`)

```json
{
  "active": true,
  "sub": "...",
  "client_id": "...",
  "scope": "mcp:read",
  "aud": "http://localhost:8088",
  "iss": "http://localhost:3000",
  "exp": 1750000000,
  "iat": 1749999100,
  "token_type": "Bearer"
}
```

An inactive/expired/unknown/wrong-audience token returns `{ "active": false }`,
and so does a user's token once that user is disabled or deleted. A DPoP-bound
token is reported with `"token_type": "DPoP"` and `"cnf": { "jkt": "…" }`, the
thumbprint of its key (RFC 9449 §6.2): the resource server checks the request's
DPoP proof against it. `@qauth-labs/resource-guard` does so in introspection mode
with `dpop: 'accept'` or `'required'`, and refuses the token if the answer's key
is not the one the token itself names; with `dpop: 'off'` it refuses such a token
with `401 invalid_token`. The answer carries no `act`, except for a token of an
Authority Tree: the guard reads a delegated token's chain from the token itself.

**A token of an Authority Tree.** While `AUTHORITY_TREE_ENABLED` is on (it is
off by default), the answer about an active token that carries
[`tree_id`](/integrate/agent-authorization/#the-tree_id-claim) has more members:

```json
{
  "active": true,
  "sub": "...",
  "client_id": "reviewer",
  "jti": "7a8d…",
  "tree_id": "6f1c…",
  "token_use": "access",
  "act": {
    "iss": "http://localhost:3000",
    "sub": "reviewer",
    "sub_profile": "ai_agent",
    "act": {
      "iss": "http://localhost:3000",
      "sub": "lead",
      "sub_profile": "ai_agent"
    }
  },
  "qauth_delegation": {
    "node_id": "c2b0…",
    "parent_jti": "91e4…",
    "depth": 1,
    "revoked": false,
    "chain": [{ "jti": "91e4…", "client_id": "lead", "issued_at": 1749999000 }]
  }
}
```

| Member                        | Type    | Meaning                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| ----------------------------- | ------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `jti`, `tree_id`, `token_use` | string  | The token's own claims.                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `act`                         | object  | The token's own `act` (RFC 8693 §4.1), the newest actor outermost ([its shape](/integrate/agent-authorization/#the-act-claim-shape)). Absent when the token has none, as the first token of a tree from before QAuth named its agent.                                                                                                                                                                                                      |
| `authorization_details`       | array   | What the agent may do and where ([its members](/integrate/agent-authorization/#say-what-the-agent-is-going-to-do)), with `caused_by`, the `jti` of the token that started it, where another agent did. Absent when the approval or the exchange that gave the token named nothing.                                                                                                                                                         |
| `qauth_delegation`            | object  | Where the token stands in its tree. Ignore a member you do not know: more will be added.                                                                                                                                                                                                                                                                                                                                                   |
| ↳ `node_id`                   | string  | The node the token belongs to: the holder of its key, or the token by itself when it was made under none. A token narrowed under the same key stays in its node, and so does a refresh of the tree's first token.                                                                                                                                                                                                                          |
| ↳ `parent_jti`                | string  | The `jti` of the token this one was made from, which is the last of `chain`. Absent for the first token of a tree and for a refresh of it.                                                                                                                                                                                                                                                                                                 |
| ↳ `depth`                     | number  | How many nodes are above the token's: 0 for the first node.                                                                                                                                                                                                                                                                                                                                                                                |
| ↳ `revoked`                   | boolean | Always `false`: a revoked token is not active.                                                                                                                                                                                                                                                                                                                                                                                             |
| ↳ `agent`                     | object  | The agent of the person's own that the tree is for ([how a request names it](/integrate/agent-authorization/#name-the-persons-own-agent)), as `{ id, handle }`: the same for every token of the tree. Absent when the request named none. The owner can change the handle, so keep the `id`.                                                                                                                                               |
| ↳ `chain`                     | array   | The tokens this one comes from, root first and without the token itself, each as `{ jti, client_id, issued_at }`. `issued_at` is in seconds. An agent of the same tree that [proves itself](/integrate/agent-authorization/#see-the-key-and-the-scopes-of-each-token-above-yours) also gets `jkt`, the thumbprint of the key the token was asked for with, and `scope`, each where the token has one. Empty when there is no `parent_jti`. |

`chain` and `act` are for audit and display, never for an access decision.
[Token checks](/operate/token-checks/#what-the-answer-says-of-an-agents-token)
says how to read them. Such a token is answered `{ "active": false }` also when
QAuth's ledger has it revoked, or has no record of it.

While the switch is on, an agent that sends `Authorization: DPoP` or a `DPoP` header asks
as one agent of a tree, and no longer as its type. When it does not prove itself, the
answer is `401` with a `DPoP` challenge: `invalid_token` for its access token, or
`invalid_dpop_proof` for its proof. An agent without a mode is answered `401`
`invalid_client`, with no challenge. From a client that is no agent the two headers are
ignored.

### UserInfo response (`GET|POST /oauth/userinfo`, `200 OK`)

```json
{ "sub": "...", "email": "dev@example.com", "email_verified": true }
```

`email`/`email_verified` are conditional: released only under the `email`
scope and only when a **verified** email attribute exists (ADR-002 trust
order `wallet > oidc_* > self_reported`). Otherwise both keys are **absent**
(never `null`). When present, `email_verified` is always `true`. The `POST`
form accepts the access token either as a Bearer header or as a form-encoded
`access_token` field (RFC 6750 §2.2). A token whose user has been disabled
since it was issued gets `401`. So does a token that is not addressed to
UserInfo: its `aud` must contain the token's own `client_id` (the default when
the grant named no `resource`) or the `userinfo_endpoint` URL from discovery.
See [UserInfo](/integrate/oauth-flow/#userinfo-oidc).

A DPoP-bound token is accepted only as `Authorization: DPoP <token>` with a
`DPoP` proof for the request whose `ath` is the token's hash (RFC 9449 §7.1).
Sent as a Bearer token, in the header or the form body, it gets `401`
(RFC 9449 §7.2).

### `POST /oauth/revoke`

RFC 7009 token revocation. A confidential client authenticates by
the method it registered (`client_secret_basic`, `client_secret_post` or
`private_key_jwt`, the same as introspection and the token endpoint). A public
client (`none`) sends its `client_id` alone.

**Request** (form-urlencoded): `token` (required), `token_type_hint`
(`access_token` | `refresh_token`, optional/advisory), plus client credentials
if not sent via HTTP Basic: `client_id` and `client_secret`, or
`client_assertion_type` and `client_assertion`.

**`200 OK`**, empty body — **always**, per RFC 7009 §2.2. A refresh token
revokes its whole rotation family, and the last live one of a native app's
sign-in ends that sign-in's logout-only session; an access token is denylisted by `jti` for
its remaining lifetime. With the Authority Tree on, one that carries `tree_id` ends its
agent with
[every agent below it](/integrate/agent-authorization/#end-an-agent-and-everything-it-started). A token the caller doesn't own, or an unknown/invalid
token, is a silent no-op (not an error), so the endpoint cannot be used to
probe whether a token exists. The only non-`200` outcomes are a client
authentication failure (`invalid_client`) and `503` with `Retry-After` when the
server is too busy to check the client secret, or cannot write its denylist for the
ended tokens of a tree (`temporarily_unavailable`; RFC 7009 §2.2.1: take the token to
exist still, and retry after the delay).

### `GET|POST /oauth/end-session`

OpenID Connect RP-Initiated Logout 1.0. A browser route: the app sends the
browser here. **Parameters** (query, or form-encoded body): `id_token_hint`,
`client_id`, `post_logout_redirect_uri`, `state`, `ui_locales` and
`logout_hint`, each optional and given at most once.

- A valid `id_token_hint` (expired accepted) that names the account of the
  browser session and, by its `sid`, that session ends it: **`303`** to the
  registered `post_logout_redirect_uri` with `state`, or **`200`** with a
  signed-out page, and the session cookie cleared.
- Any other signed-in browser gets the `logout_confirm` step: **`303`** to the
  ceremony page.
  Nothing ends until the person answers.
- A browser with no session: **`303`** to the registered URI, or **`200`**.
- A client the operator did not set up (open dynamic registration, CIMD, the
  developer API) gets no automatic redirect in either case: **`200`** with the
  signed-out page, which links to the registered URI with `state`.
- **`400`** HTML information page, never a redirect: `client_id` is not the
  hint's audience, a `post_logout_redirect_uri` comes with no client named, or
  the client does not register it exactly, or the client is disabled.
- A `POST` without the session cookie (the cookie is `SameSite=Lax`, so a
  cross-site form post leaves it out): **`303`** to the same endpoint as a
  `GET` with the same parameters.
- **`400`** `validation_error` for a repeated or over-long parameter; **`429`**
  over the authorization endpoint's rate limit.

No refresh token is revoked. `GET /oauth/end-session/status` takes no
parameter and says whether this browser is still signed in.

---

## Discovery

Unauthenticated and cacheable. The discovery documents carry
`Cache-Control: public, max-age=3600`; the JWKS carries `public, max-age=300`,
so an HTTP cache keeps a key set for at most five minutes. A JWKS client
library keeps its own cache: set it to five minutes at most
([Caching the JWKS](/integrate/oauth-flow/#caching-the-jwks)).

| Endpoint                                      | Returns                                                    |
| --------------------------------------------- | ---------------------------------------------------------- |
| `GET /.well-known/oauth-authorization-server` | OAuth 2.0 AS metadata (RFC 8414)                           |
| `GET /.well-known/openid-configuration`       | OIDC Discovery 1.0 (superset of the above)                 |
| `GET /.well-known/jwks.json`                  | JWKS — the realm's published token signing keys (RFC 7517) |

All three are the documents of the realm the request's host names
([ADR-019](/reference/records/adr/019-deployment-topology-and-trust-boundaries/),
Decision 1):

- `issuer` is the realm's issuer, and every endpoint URL, `jwks_uri` included,
  is built on it.
- The JWKS lists the realm's published keys, each under its own `kid`: its
  active keys, a next key from its publication, before it signs, and a retired
  key while it stays published (after a rotation, until its retention ends).
  No other realm's key is in it.
- `id_token_signing_alg_values_supported` follows the realm's active keys:
  `["RS256","EdDSA"]` when it has an active RS256 key, else `["EdDSA"]`.
- `client_id_metadata_document_supported` follows the realm's CIMD policy
  (`registration.cimd.enabled`,
  [#534](https://github.com/qauth-labs/qauth/issues/534)): a realm that has
  CIMD off omits it.
- The settings that add the other members belong to the deployment, and every
  realm advertises them alike: `DPOP_ENABLED`, `ID_JAG_ENABLED` once
  `ID_JAG_TRUSTED_ISSUERS` names an issuer, and `HYBRID_SIGNING_ENABLED`, which
  adds `pqc_signature_endpoint` ([below](#get-pqcsignature)) and, to the AS
  metadata and the OpenID Connect discovery document,
  `pqc_ver_values_supported`: the `pqc_ver` values of the server's hybrid
  tokens, `["urn:qauth:jws:parallel-hybrid:v1-rc.0"]`
  ([PQC verifier guide](/operate/pqc-verifier-guide/)).

Every node that serves these documents (a process holding the `api` role, see
[Service roles](/operate/service-roles/)) answers the same bytes for the same
realm, whether or not it holds the signer, given the same settings. After a key
changes, a node may serve its previous key list for up to a minute, its key
refresh interval. A host that names no realm gets `421` for all three, with no
fallback to the default realm.

An endpoint host (`DEFAULT_REALM_ENDPOINT_HOSTS`) gets its realm's documents
unchanged: `issuer` and every URL name the realm's issuer, never the endpoint
host, and no document lists endpoint hosts. RFC 8414 §3.3 and OpenID Connect
Discovery §4.3 ask a client to check that `issuer` is the issuer whose
well-known URL it fetched, which an endpoint host's URL is not. A server-side
caller that reaches QAuth through an endpoint host must therefore configure the
realm's issuer explicitly, check `issuer` and the tokens' `iss` against it, and
use the endpoint host only as the address it connects to. A client library that
takes the expected issuer from the URL it fetched refuses these documents.

Prefer discovering endpoint URLs from these documents over hard-coding paths.
The AS metadata advertises `resource_indicators_supported: true`,
`authorization_response_iss_parameter_supported: true` (RFC 9207 — `/oauth/authorize`
returns `iss` on both success and error redirects, so the flag is not
configurable), and, when the realm's CIMD policy is on,
`client_id_metadata_document_supported: true` (CIMD).

### `GET /pqc/signature`

The detached ML-DSA signature of a hybrid access token, by reference
([ADR-022](/reference/records/adr/022-pqc-signature-delivery/) §2). A hybrid
token is an ordinary EdDSA JWS; its post-quantum signature covers the same JWS
Signing Input but travels apart from it. A verifier that holds the token asks
for the signature here, with no credentials:

```http
GET /pqc/signature?digest=GKuaIw90Vsx6pCpjL95bdDd4mT59U9Hkb_GsBqwaoMY HTTP/1.1
Host: auth.example.com
```

- **`digest`** is the SHA-256 digest of the token's JWS Signing Input (the
  ASCII bytes `BASE64URL(header).BASE64URL(payload)`, the token up to its last
  `.`), base64url without padding: 43 characters. A missing or malformed
  `digest` answers `400`.
- **`200`** with `application/json`: `pqc_signature`, the signature in
  base64url, and `pqc_alg`, the token's `pqc_alg` (`ML-DSA-65` or
  `ML-DSA-87`), the members introspection returns. Verify it over the signing
  input with the realm's `AKP` key whose `kid` is the token's `pqc_kid` and
  whose `alg` is its `pqc_alg`
  ([PQC verifier guide](/operate/pqc-verifier-guide/)).
  `Cache-Control: public, max-age=<seconds until the token expires>, immutable`:
  a cache may keep it until then and no longer.
- **`404`** when the realm keeps no signature for the digest: the token was not
  signed hybrid in this realm, it has expired, or it was signed before the
  upgrade that added this endpoint. Errors are problem documents and carry
  `Cache-Control: no-store`; a `503` means the signature store cannot be read,
  never that the signature is missing.
- **It is not a status endpoint.** A revoked token's signature stays available
  until the token expires; whether a token is active is what introspection
  reports.

The endpoint answers on the realm's issuer and its endpoint hosts, under the
per-address rate limit of the server's other public endpoints. The AS metadata,
the OpenID Connect discovery document and the SSF configuration name it as
`pqc_signature_endpoint` while `HYBRID_SIGNING_ENABLED` is on. It answers with
hybrid signing off too: a token signed while it was on keeps its signature
until it expires.

### Passkey association files

Experimental. Two more well-known files tell Apple and Android
platforms which native apps share the realm host's passkeys and passwords. They
are served only while the passkey RP ID is the realm host (`WEBAUTHN_RP_ID`
unset or equal to it), and only for a platform the operator listed apps for;
otherwise the path answers `404`. Both carry `Content-Type: application/json`
and `Cache-Control: public, max-age=3600`.

| Endpoint                                      | Returns                                                                                       |
| --------------------------------------------- | --------------------------------------------------------------------------------------------- |
| `GET /.well-known/apple-app-site-association` | `webcredentials.apps` from `WEBAUTHN_APPLE_APP_IDS`                                           |
| `GET /.well-known/assetlinks.json`            | One `delegate_permission/common.get_login_creds` statement per app in `WEBAUTHN_ANDROID_APPS` |

### Shared Signals Framework transmitter

Experimental, off by default. With `SSF_TRANSMITTER_ENABLED=true`, a realm whose
`ssf_transmitter_enabled` is on is an
[OpenID Shared Signals Framework 1.0](https://openid.net/specs/openid-sharedsignals-framework-1_0-final.html)
transmitter: receivers create a stream and get its Security Event Tokens
(RFC 8417) by push (RFC 8935) or by poll (RFC 8936). With the switch off none of these routes exists;
for a realm whose own switch is off they answer the `404` of a route that does
not exist, before the request is validated.
[SSF transmitter](/operate/ssf-transmitter/) covers setting one up.

| Endpoint                               | Purpose                                                                     |
| -------------------------------------- | --------------------------------------------------------------------------- |
| `GET /.well-known/ssf-configuration`   | Transmitter metadata (SSF 1.0 §7). Unauthenticated.                         |
| `GET /ssf/jwks.json`                   | The keys that verify the realm's SETs (its `jwks_uri`). Unauthenticated.    |
| `POST /ssf/stream`                     | Create the receiver's stream: `201`, or `409` when it has one in the realm. |
| `GET /ssf/stream`                      | Read it with `?stream_id=`, or list the receiver's streams without.         |
| `PATCH /ssf/stream`, `PUT /ssf/stream` | Update or replace the receiver-supplied members.                            |
| `DELETE /ssf/stream`                   | Delete it with `?stream_id=`: `204`.                                        |
| `GET /ssf/status`, `POST /ssf/status`  | Read or set `enabled`, `paused` or `disabled`, with `delivery_status`.      |
| `POST /ssf/subjects/add`               | Add an RFC 9493 subject: `200`; `403` for an unrelated user.                |
| `POST /ssf/subjects/remove`            | Remove one: `204`.                                                          |
| `POST /ssf/verify`                     | Ask for a verification event: `204`; `429` within 10 seconds of the last.   |
| `POST /ssf/poll/{stream_id}`           | Acknowledge and fetch a poll stream's SETs; waits up to 20 seconds for one. |

The SET keys are published only at `/ssf/jwks.json`, never in the realm JWKS at
`/.well-known/jwks.json`, so a resource server that skips the `typ` check cannot
take a SET for an access token. Every stream management route takes the
receiver's own access token (`client_credentials`) carrying the `ssf:stream`
scope, with the realm's issuer in `aud` and no other realm's issuer. The client must still hold `ssf:stream`. A receiver reaches only
its own stream; another `stream_id`, or a stream deleted meanwhile, answers
`404`. The verification interval is per receiver. A paused stream holds its
events without spending attempts and sends them within 30 seconds of being
enabled. In `delivery_status`, an endpoint refused or not reached reads
`destination_unreachable`. A request without `delivery` means poll, whose address QAuth
sets and returns as `endpoint_url` (see
[Poll for events](/operate/ssf-transmitter/#poll-for-events)). `default_subjects` is `NONE`:
a stream receives events only about the subjects its receiver added, and its
verification events. `events_supported` lists the CAEP, RISC and QAuth-defined
events QAuth's security events are sent as; [SSF events](/reference/ssf-events/)
gives the mapping. A receiver may add a user only when the user holds an active
consent for the receiver's client or a live refresh token it was issued, or a live
refresh token whose audience names the receiver as a resource server; the subject
ends once that relation has ended and the events about the user have reached the
stream (see [SSF transmitter](/operate/ssf-transmitter/#register-a-receiver)).

Errors are problem documents (see [Error model](#error-model)): SSF 1.0 gives
stream management statuses but defines no error body, so these routes are not
OAuth protocol endpoints. `400` is `validation_error` for a body or query the
schema refuses and `bad_request` for a request the protocol refuses, with the
reason in `detail` (`endpoint_url is refused`, a transmitter-supplied member that
does not match, an address of its own for a poll stream); `401` is `unauthorized` for a request with no
token, with a bare `WWW-Authenticate: Bearer` challenge, and `invalid_access_token`
or `access_token_expired` for a token that was refused, with
`error="invalid_token"` in the challenge; `403` is
`forbidden` with `error="insufficient_scope", scope="ssf:stream"` in the
challenge for a token without the scope, and `forbidden` with a bare challenge
for a user the receiver may not add, an unknown user id included; `404` is `not_found`, for a stream the receiver does not have and, as
for any path no route serves, for a realm that does not run the transmitter;
`409` is `conflict`; and `429` is `too_many_requests` with `Retry-After`.

### Interaction API

`GET /interaction/v1-rc.0/openapi.json` returns the OpenAPI 3.1 document of the Interaction API,
the API sign-in pages use to reach the engine, with `Cache-Control: public, max-age=3600`. It is
the same document the docs site publishes; the [Interaction API](/reference/interaction-api/) page
describes its operations, steps and versioning rules.

| Endpoint                                              | Method | Purpose                                                                                                                                                                          |
| ----------------------------------------------------- | ------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/interaction/v1-rc.0/{interactionId}`                | GET    | Read the current step and its CSRF value. The interaction id alone is enough; no personal data.                                                                                  |
| `/interaction/v1-rc.0/{interactionId}/personal`       | GET    | Read the current step's personal data. Needs the flow cookie; refused from another origin.                                                                                       |
| `/interaction/v1-rc.0/{interactionId}/answer`         | POST   | Answer the current step, as JSON or as a plain HTML form post. A form post gets `303 See Other`.                                                                                 |
| `/interaction/v1-rc.0/{interactionId}/cancel`         | POST   | Cancel the interaction: the client gets `access_denied`.                                                                                                                         |
| `/interaction/v1-rc.0/{interactionId}/locale`         | POST   | Choose the language of the interaction's pages: the step read returns it as `chosenLocale`. Answers no step.                                                                     |
| `/interaction/v1-rc.0/{interactionId}/recovery-codes` | GET    | Download a new recovery-code set as a text file, for a page without JavaScript. Needs the flow cookie; refused from another origin.                                              |
| `/interaction/v1-rc.0/{interactionId}/qr-code`        | GET    | The QR code of the TOTP set-up, or of a wallet's presentation request, as an SVG image, for a page without JavaScript. Needs the flow cookie; refused from another origin.       |
| `/interaction/v1-rc.0/{interactionId}/totp-key`       | GET    | The TOTP set-up's key as plain text, for manual entry without JavaScript. Needs the flow cookie; refused from another origin.                                                    |
| `/interaction/v1-rc.0/{interactionId}/device-details` | GET    | Where a device's request came from (approximate location, network, user agent) as plain text, for a page without JavaScript. Needs the flow cookie; refused from another origin. |
| `/interaction/v1-rc.0/{interactionId}/wallet-status`  | GET    | How a wallet's presentation stands: `pending`, `ready` to answer the step, or `moved` on to another. It completes nothing. Needs the flow cookie; refused from another origin.   |

A new recovery-code set's codes are shown once (#650): the first personal read or download with
the flow cookie takes them, and a later one gets `410` `already_shown`. A `HEAD` takes nothing.

The language choice (#1365) is the ceremony pages' language picker: one BCP 47 tag in `locale`, in
the form `uiLocales` items have (else `400` `bad_request`), checked as a cancel is. It answers no
step, so the step, its CSRF value and the interaction's expiry stay as they were; a choice made
again replaces it. Every later step read of the interaction, and of the interaction that continues
the same sign-in once it finishes (its consent), returns it as `chosenLocale`, and a page shows
itself in it when it has that language, before the browser's `Accept-Language`. The body's form is
checked before the flow cookie, as a cancel's members are. A new interaction starts without one,
and so does the sign-in a user switch starts again; it is no setting of the account.

An answer and a cancel need the realm origin (`Sec-Fetch-Site: same-origin`, or an `Origin` of the
realm), the flow cookie and the CSRF value of the step read, checked in that order; the sign-in
engine runs only once all three pass. A request from another origin and a wrong CSRF value get one
generic `403` `forbidden`, audited as `request.csrf_rejected` with `form: interaction`. A CSRF value
answers its step view once: a processed answer, a refused one included, gives the step a new value,
while an answer refused before it is processed (a `400`, a `429`, a `503`) leaves it as it was. A
body is JSON or `application/x-www-form-urlencoded` (else `415`), at most 16 KiB, or 64 KiB for an
answer to `webauthn_create` or `admin_enrolment` (else `413`); a form field may not be repeated (`400` `invalid_answer`).
A form post gets `303` to the ceremony app's page of the interaction (under the realm's
sign-in pages), or to the final redirect; a JSON answer gets the next step or the redirect as JSON. The redirect is
taken from the interaction and the realm, never from the request. When a sign-in finishes, its
authorization request goes on (#628): it is checked and decided again for the new session, and the
client gets its code, or the next interaction starts; a cancel checks the request again before the
client gets `error=access_denied`. Every answer is `Cache-Control: no-store`, sends no CORS header, and every
error is a problem document without `detail` or `instance`; a throttled sign-in is `429` with
`Retry-After`. Rate limits count per address and route: an answer that carries a credential (a
password, a one-time or recovery code, a passkey response, a device's user code) counts against the
sign-in form's limit (`LOGIN_RATE_LIMIT` per `LOGIN_RATE_WINDOW`), as one sign-in form post does;
any other answer and the cancel count against the authorization endpoint's (`AUTHORIZE_RATE_LIMIT`
per `AUTHORIZE_RATE_WINDOW`), as do the personal read and the step read. The ceremony app's server
reads the step for every browser, so a step read from one of its addresses that the operator lists
in `CEREMONY_APP_PEERS` counts per interaction instead, under `CEREMONY_APP_PEER_RATE_LIMIT` reads
a minute. With the list empty, as by default, every person signing in through that server shares
its one address bucket.

---

## Hosted UI

The pages a person meets in the browser leg of `authorization_code` are the
ceremony app's, on the [Interaction API](#interaction-api): see
[Hosted UI](/integrate/hosted-ui/). These browser routes are the auth server's
own:

| Endpoint                                               | Method | Purpose                                                                                                                                                                                                                                                                                                                                                                                                               |
| ------------------------------------------------------ | ------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/interaction/v1-rc.0/upstream/{type}/start`           | GET    | `?interaction=<id>`: start the upstream provider the interaction chose, then the waiting page that sends the browser on                                                                                                                                                                                                                                                                                               |
| `/interaction/v1-rc.0/client/{clientId}/logo/{digest}` | GET    | The logo an admin gave a client, a PNG, at the path the admin API names. `digest` is the image's SHA-256, so the answer is cached for good; `404` for one the client no longer has. No sign-in or consent screen shows it                                                                                                                                                                                             |
| `/interaction/v1-rc.0/brand/logo/{digest}`             | GET    | A logo of the realm's brand, light or dark, a PNG, as a step read's `brand.logo` names it. `digest` is the image's SHA-256, so the answer is cached for good and a changed logo has a new path; `404` for one the realm does not have. Reads no cookie                                                                                                                                                                |
| `/interaction/v1-rc.0/agent/{agentId}/avatar/{digest}` | GET    | **Experimental**: the picture of the [agent a grant is for](/integrate/agent-authorization/#name-the-persons-own-agent), a PNG, as the consent step's `agent.tree.principal` names it. `digest` is the image's SHA-256. Only the person's browser keeps it, for a day, since the agent may be private. `404` for a picture the agent does not have. Reads no cookie. Served only while `AUTHORITY_TREE_ENABLED` is on |
| `/interaction/v1-rc.0/upstream/{type}/icon/{digest}`   | GET    | The icon of an upstream provider's button, a PNG, as the `upstream` step names it. `digest` is the image's SHA-256, so the answer is cached for good; `404` for one the provider no longer has. Reads no cookie                                                                                                                                                                                                       |
| `/interaction/v1-rc.0/authorization-error/{errorId}`   | GET    | The page an interaction ends on when its authorization request ends in an error and no operator provisioned the client: the error, and a link that carries it to the redirect URI. The server sends the browser here; the address works for ten minutes                                                                                                                                                               |
| `/interaction/v1-rc.0/account/status`                  | GET    | The page a sign-in, or a wallet link, that no app started ends on. `?result=` is `signed_in`, `closed`, `cancelled` or `refused`; any other value reads as `closed`. A realm that names its ceremony app's error page gets `303` to it, with `code=account_finished`                                                                                                                                                  |

A person manages their account in the account console, on the
[account API](#account-api-account-family-v1-rc1).

The wallet routes below are registered **only** when
`WALLET_FEDERATION_ENABLED` is on; with the flag off (the default) both paths 404.
The pages themselves are steps of the
[Interaction API](/reference/interaction-api/#wallet), drawn by the ceremony app
(#620); see [Wallet sign-in](/integrate/wallet-login/) for the flow.

| Endpoint                                   | Method | Purpose                                                                                                                                                                                                                                                                                                                                                                            |
| ------------------------------------------ | ------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/interaction/v1-rc.0/wallet/return`       | GET    | The same-device return leg: `?response_code=` carries the single-use Response Code the wallet received from `POST /oid4vp/response`. Spent first, then bound to the browser and the interaction that started the flow; every refusal renders one identical page (#405). For a link it shows the credential the wallet sent and asks the person to confirm it.                      |
| `/interaction/v1-rc.0/wallet/link/confirm` | POST   | The answer to that page, posted as a form from the realm's own origin: `token`, which the page carries, and `decision`, `link` or `cancel`. A completed link gets a page that says so (`200`); one that was cancelled or refused sends the browser to its page (`303`). Every other request gets the return leg's refusal page.                                                    |
| `/interaction/v1-rc.0/wallet/link`         | GET    | Starts linking a wallet credential to the signed-in account (issue #238) and sends the browser to its page (`303`). A signed-out browser signs in first and comes back. Linking is same-device only. An app that needs the browser back sends an authorization request with [`qauth_action=link_wallet`](/integrate/oauth-flow/#linking-a-wallet-qauth_actionlink_wallet) instead. |

---

## Developer API (`developer` family, v1-rc.1)

A developer's OAuth clients and their static API keys (#524), and the developer's resource servers.
The developer's own consents are the [account API's](#get-accountv1-rc1consents) (#1512). The paths
follow the [API conventions](/reference/api-conventions/): JSON members in `camelCase`, except
registered OAuth client metadata, which keeps its RFC 7591 name (`client_id`, `client_name`,
`redirect_uris`, `grant_types`, `response_types`, `token_endpoint_auth_method`, `client_secret`);
times as RFC 3339 strings; lists as `{ "items": [...], "nextCursor": ... }` with `limit` (1 to 200,
default 50) and `cursor`; an `ETag` on every read of a client, and `If-Match` on its update; errors as
problem documents.

**Authentication.** `Authorization: Bearer <access_token>` (or `DPoP` while DPoP is on), where the
token's only audience is `urn:qauth:aud:developer:v1-rc.1`, it carries no `act` claim, and its subject
is an enabled user of the realm. A token for another family, or with no family audience, is refused with
`401` `invalid_access_token`, before the request is validated.

**Scopes.** A list or a read needs `qauth:developer:read`; a create, update, delete, secret
regeneration, and API key mint or revocation needs `qauth:developer:write`
(#933). The two are independent. A token without the scope an operation needs is refused with `403`
`forbidden` and `WWW-Authenticate: Bearer realm="OAuth", error="insufficient_scope", scope="…"`,
before the request is validated. The developer portal's token carries both, and so does the token
of the operator's CLI client for scripts ([below](#tokens-for-scripts-and-ci)). Another client gets
them only when an operator lists the developer audience in its `audience` and the scopes in its
`scopes` ([API conventions](/reference/api-conventions/#issuing-a-family-audience)).

### Tokens for scripts and CI

A script gets its developer token the way a command-line tool signs a person in (#656, ADR-017
Decision 12): the code flow with PKCE at `/oauth/authorize`, through a public client the operator
lists for it, with a **loopback** redirect URI. The client is public
(`token_endpoint_auth_method` `none`), so the script holds no secret, and it registers
`http://127.0.0.1/callback` with no port: QAuth accepts any port on a loopback redirect
([Redirect URI matching](/integrate/oauth-flow/#redirect-uri-matching)), so the script listens on
whatever port the system gives it.

1. Start a listener on `127.0.0.1`, port `0`, and make a PKCE verifier, its `S256` challenge and a
   `state`.
2. Open `GET /oauth/authorize` in the person's browser with `response_type=code`, the CLI client's
   `client_id`, `redirect_uri=http://127.0.0.1:<port>/callback`,
   `scope=openid qauth:developer:read qauth:developer:write`,
   `resource=urn:qauth:aud:developer:v1-rc.1`, the challenge and the `state`. The `resource` is
   required: a client's default audience never names one of QAuth's own APIs, so without it the
   token's `aud` is the client id and the APIs below refuse it. The person signs in and sees the
   consent screen. The client is not first party, and the screen shows at every sign-in, even after
   the person allowed it before: the client is public and its redirect is a loopback, so any program
   on the machine could name them, and a remembered decision never gives such a request a
   management token by itself (draft-ietf-oauth-v2-1@17 §7.3.1). `prompt=none` is answered with
   `consent_required`.
3. The browser comes back to the listener with `code` and `state`. Check the `state`, then redeem
   the code at `POST /oauth/token` with `grant_type=authorization_code`, the same `redirect_uri`,
   `client_id` and `code_verifier`, and no secret.
4. Send the access token as `Authorization: Bearer` to the developer API, the deprecated
   `/api/clients/`, and a [dynamic registration](#client-management-apiclients)
   you want attributed to you.

[Code Examples](/integrate/code-examples/#1-a-script-sign-in-through-the-cli-client--call-the-developer-api)
has the whole script. The operator lists the client in the seed manifest with the developer API's
audience and `management_api_access`
([Docker](/operate/docker/#a-client-for-scripts-management-tokens-management_api_access)). The
audience is what the developer API reads: it takes the token of any client an operator lists it on.
The flag is what the deprecated routes and the registration's attribution (`assertManagementToken`)
read: without it they refuse the client's tokens. Every other check stays there: the token's only
audience is the developer API's, it carries no `act` (a delegated token of token exchange is
refused), its user is enabled, and the client is enabled and not suspended.

**In CI.** The management API acts for a person, and this flow needs that person at a browser. A
job with no one at a browser cannot run it, and QAuth has no password grant to stand in for it.
Automation that manages a realm's clients signs in as a service account of the admin API
([`@qauth-labs/admin`, A CI job](/sdks/admin/#a-ci-job)). When the operator also gives the CLI
client the `refresh_token` grant, a script can keep its refresh token between runs. It rotates at
every use, so the script stores the new one each time
([Refresh Token](/integrate/oauth-flow/#refresh-token-rotation)).

**Ownership.** Every route reads only the caller's own clients. A client that does not exist, that
another developer owns, or that belongs to another realm is `404` `not_found`, never `403`.

**Document.** `GET /developer/v1-rc.1/openapi.json` returns the developer API's own OpenAPI 3.1
document, unauthenticated, with `Cache-Control: public, max-age=3600`: the operations below that
the server serves, with the API's contract version as `info.version`
([Admin API](/reference/admin-api/#the-documents) lists the three family documents).

### `GET /developer/v1-rc.1/clients`

List the caller's clients, newest first.

**Query**: `limit`, `cursor`.

**`200 OK`**

```json
{
  "items": [
    {
      "id": "0b9f7d4e-5c1a-4f7e-9d2b-3a6c8e1f0a42",
      "client_id": "3f1c…",
      "client_name": "My App",
      "description": null,
      "redirect_uris": ["https://app.example.com/cb"],
      "scopes": ["openid"],
      "grant_types": ["authorization_code", "refresh_token"],
      "response_types": ["code"],
      "token_endpoint_auth_method": "client_secret_basic",
      "enabled": true,
      "suspended": false,
      "requirePkce": true,
      "environment": "production",
      "staticApiKeysAllowed": false,
      "createdAt": "2026-10-31T09:30:00.000Z",
      "updatedAt": "2026-10-31T09:30:00.000Z",
      "lastUsedAt": null
    }
  ],
  "nextCursor": null
}
```

`scopes` is a list, as the client stores it. `environment`, `staticApiKeysAllowed` and `suspended`
are read-only. Errors: `400` (`validation_error` for a `limit` above 200, `invalid_cursor` for a cursor
this list did not issue), `401`, `403`.

### `POST /developer/v1-rc.1/clients`

Create a client. The body is a closed object: `client_name` (required), `description`,
`redirect_uris`, `scopes`, `grant_types`, `response_types`, `token_endpoint_auth_method`. Left out,
they take the defaults of dynamic registration: `authorization_code` and `refresh_token`, the `code`
response type, and a public client (`none`, PKCE).

**`201 Created`**, with `ETag` and `Location`: the client, and `client_secret` for a confidential
client, in this answer only. Errors: `400` (`validation_error`, `invalid_redirect_uri`,
`invalid_client_metadata` for a scope the realm does not allow), `401`, `403` (the scope, or the per-developer
client limit), `429`.

### `GET /developer/v1-rc.1/clients/{clientId}`

One client, with its `ETag`. `{clientId}` is the client's `id`, not its `client_id`. The `ETag` covers
every member but `lastUsedAt`, which changes whenever the client is used and no update writes.
Errors: `400`, `401`, `403`, `404`.

### `PATCH /developer/v1-rc.1/clients/{clientId}`

Change a client with a JSON Merge Patch (RFC 7396), sent as `application/merge-patch+json`, naming
the version it changes in `If-Match`. Members: `client_name`, `description`, `redirect_uris`,
`scopes`, `grant_types`, `response_types`, `token_endpoint_auth_method`, `enabled`. A member left out
keeps its value; a list is replaced whole; `null` gives a member the value a create gives it when it
is left out (`description` none, the lists empty, the grant and response types and the auth method
their defaults, `enabled` true). `enabled` does not lift an operator's suspension.

The merged client must pass the rules a create checks, and a refusal answers as there: `400`
`invalid_redirect_uri` (a user-facing grant left without a redirect URI) or `invalid_client_metadata`
(grant and response types that do not fit, a scope the realm does not allow). `client_credentials`
cannot be added to a client that holds a scope or an audience an administrator gave it: an
administrator adds the grant, with the scopes it covers.

A client moved onto a secret method, or off one, keeps none of its secrets. Add one
(`POST …/secrets`) after a move onto a secret method; a move between `client_secret_basic` and
`client_secret_post` keeps them.

**`200 OK`**: the client and its new `ETag`. Errors: `400` (`validation_error`, also for a member the
patch may not name, such as `client_id`; the create rules above), `401`, `403`, `404`, `412` (`precondition_failed`: the client
changed since that `ETag`; read it again), `415` (a body that is not a merge patch), `422`
(`unprocessable_content`: `client_name` set to `null`), `428` (`precondition_required`: no
`If-Match`).

### `DELETE /developer/v1-rc.1/clients/{clientId}`

Delete a client. **`204 No Content`**. Errors: `400`, `401`, `403`, `404`.

### `POST /developer/v1-rc.1/clients/{clientId}/regenerate-secret`

**Deprecated** (`Deprecation: @1797206400`; use the secrets below). Replace a confidential client's
`client_secret`: the new one is added and the client's other secrets are retired in the same
transaction, so only the new one works, as this route always did. With a body of
`{ "retireOlder": false }` the new secret is added beside the one the client holds, which keeps
working (#606). **`200 OK`**: the client and `client_secret`, in this answer only. Errors: `400` (a
public client has no secret), `401`, `403`, `404`, `409` (the client holds two secrets, and the body
keeps them), `429`.

### `GET /developer/v1-rc.1/clients/{clientId}/secrets`

A confidential client's secrets, one or two, newest first (#606): each with its `id`, `label`,
`createdAt` and `lastUsedAt` (when it last authenticated the client, to the minute; `null` when never).
Never a value or a hash. **Query**: `limit`, `cursor`. **`200 OK`**: `{ "items": [...], "nextCursor": ... }`.
Errors: `400`, `401`, `403`, `404`.

### `POST /developer/v1-rc.1/clients/{clientId}/secrets`

Add a secret: `{ "label": "Production, December" }`, or `{}` for `Secret` and the day. Either secret
authenticates the client until one is retired, so the app moves to the new one with no downtime.
**`201 Created`** (`Cache-Control: no-store`): the secret's fields and `client_secret`, in this
answer only. Errors: `400` (a client that takes no secret), `401`, `403`, `404`, `409` (the client
holds two secrets: retire one first), `429`.

### `DELETE /developer/v1-rc.1/clients/{clientId}/secrets/{secretId}`

Retire a secret: from then on it answers `invalid_client` at the token, introspection and revocation
endpoints. **`204 No Content`**. Errors: `400`, `401`, `403`, `404` (no such secret of this client),
`409` (the client's only secret: add another first).

### `GET /developer/v1-rc.1/clients/{clientId}/refresh-families`

A client's live refresh families, newest first (#625): each with its `familyId`, its `user`
(`{ "id", "displayName" }`: the user's id and the first and last name an admin or an import gave them, `null` when they have
none or have not shared their profile with the client, that is, their consent to it does not hold
`profile`), `scopes`,
`createdAt`, `lastUsedAt` (the client's last refresh; `null` before the first) and `expiresAt`.
Never a token's value or hash, nor an address. **Query**: `limit`, `cursor`. **`200 OK`**
(`Cache-Control: no-store`): `{ "items": [...], "nextCursor": ... }`. Errors: `400`, `401`, `403`, `404`.

### `DELETE /developer/v1-rc.1/clients/{clientId}/refresh-families/{familyId}`

Revoke one refresh family: every token of it answers `invalid_grant` from then on; an access token
already issued from it runs out within its lifetime. **`204 No Content`**. Errors: `400`, `401`, `403`, `404` (no such live family of this client).

### `GET /developer/v1-rc.1/clients/{clientId}/sessions`

The browser sessions that signed a user in to the client, newest first: each with
its `sessionId`, its `user`, `signedInAt`, `firstSeenAt` (when the session first served this client)
and `expiresAt`. Never where it was used from, nor the other clients it served. **Query**: `limit`,
`cursor`. **`200 OK`** (`Cache-Control: no-store`): `{ "items": [...], "nextCursor": ... }`. Errors:
`400`, `401`, `403`, `404`.

### `DELETE /developer/v1-rc.1/clients/{clientId}/sessions/{sessionId}`

End the client's part of one session: the session no longer serves the client, the client's refresh
families of that sign-in are revoked, and a client with a `backchannel_logout_uri` is sent a logout
token. The user stays signed in to other clients. **`204 No Content`**. Errors: `400`, `401`, `403`,
`404` (the session no longer serves this client).

### `POST /developer/v1-rc.1/clients/{clientId}/sessions/revoke-all`

Revoke all of the client's access: `{ "confirm": "<the client's client_id>" }`. Every refresh token
of the client is revoked and its part of every session ends, so every user must sign in to it again.
**`200 OK`**: `{ "revokedRefreshTokens": n, "endedSessions": n }`. Errors: `400` (the confirmation
is not the client's `client_id`: nothing was revoked), `401`, `403`, `404`.

### `GET /developer/v1-rc.1/clients/{clientId}/api-keys`

A client's static API keys, newest first, masked (`prefix`, `last4`), revoked ones included
(`revokedAt` set). `clientId` in each key is the client's `id`. **Query**: `limit`, `cursor`.
**`200 OK`**: `{ "items": [...], "nextCursor": ... }`. Errors: `400`, `401`, `403`, `404`.

### `POST /developer/v1-rc.1/clients/{clientId}/api-keys`

Mint a key: `{ "name": "ci" }`. Only while the client's effective environment is `development`
(ADR-008 §6). A client holds at most 100 keys that work. **`201 Created`**: the key's fields and the
plaintext `key`, in this answer only. Errors: `400`, `401`, `403` (the scope, not a development
client: use `client_credentials`, or 100 keys that work: revoke one), `404`, `429`.

### `DELETE /developer/v1-rc.1/clients/{clientId}/api-keys/{keyId}`

Revoke a key, idempotently: **`200 OK`** with the key, `revokedAt` set. Errors: `400`, `401`, `403`, `404`.

### `POST /developer/v1-rc.1/cimd/validate`

Validate the Client ID Metadata Document (CIMD) at a URL against the caller's realm before a client
presents the URL as its `client_id` (#604). It runs every rule authorization applies: the URL's
form, the realm's CIMD policy (its switch, trust policy, allow list and deny list, and the
identifiers it reserves), the fetch, and the document's members. A read: `qauth:developer:read`.

**Body**: `{ "url": "https://app.example.com/oauth/client.json" }`.

**`200 OK`**, with `Cache-Control: no-store`:

```json
{
  "verdict": "refused",
  "findings": [
    {
      "code": "redirect_uri_http_not_loopback",
      "severity": "error",
      "field": "redirect_uris[0]",
      "message": "The redirect URI uses plain http to a host that is not a loopback address.",
      "hint": "Use https, or plain http only to 127.0.0.1, [::1] or localhost (RFC 8252 §7.3)."
    }
  ]
}
```

`verdict` is what authorization would make of the document at the URL now, under the realm's CIMD
policy: `accepted` (the client resolves from it; a suspension an operator set still stands),
`refused` (it answers `invalid_client`), or `unavailable` (it cannot read the document now, and
answers `503` unless it still holds a valid copy it fetched earlier). Each
finding has a stable `code`, a `severity` (`error` refuses the client or makes it unavailable;
`warning`, QAuth ignores something the document asks for; `info`, QAuth ignores something by
design), the member it is about as `field` (`url` for the URL, `null` for the document or the fetch
as a whole), a `message` and a `hint`.

The document is fetched as authorization fetches it: through the egress client, never from a
private, loopback, link-local or otherwise non-public address, not even for a development client,
with the deployment's timeout and size limit, and no redirect followed. The answer never holds
the document, a value from it, or its answer's headers; nothing is stored, and authorization's
document cache is neither read nor written. Each call is counted per address
(`CIMD_VALIDATE_RATE_LIMIT`) and per developer (`CIMD_VALIDATE_USER_RATE_LIMIT`) over
`CIMD_VALIDATE_RATE_WINDOW` seconds. Errors: `400`, `401`, `403`, `429`.

---

### Search and the token inspector

The developer portal's search box and token inspector (#607). Both read only the caller's own
clients: any other client, and any token issued to one, is answered as if it did not exist
(ADR-012). Reads: `qauth:developer:read`.

### `GET /developer/v1-rc.1/search`

Search the caller's clients by name or `client_id` (`q`, 1 to 256 characters; `limit`, 1 to 20, 5 by
default). A `q` that is a UUID also finds a live session of the realm that signed in to one of the
caller's clients, by its `sid`, and a `q` that is a token id finds a revoked access token one of
their clients was issued, by its `jti`. A `q` that reads as a JWT is refused with `400`: a token is never put in a URL. **`200 OK`**,
with `Cache-Control: no-store`:

```json
{
  "clients": [
    {
      "id": "018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e6f",
      "client_id": "billing-app",
      "name": "Billing",
      "enabled": true
    }
  ],
  "sessions": [],
  "tokens": []
}
```

A session is `{ "sid", "state", "expiresAt", "clientIds" }`, the caller's clients it signed in to; a
token is `{ "jti", "client_id", "revoked": true }`, since only a revoked access token is held by its
`jti`, on the denylist until it would have expired. More groups may be added; a client ignores one
it does not know. Errors: `400`, `401`, `403`.

### `POST /developer/v1-rc.1/tokens/inspect`

Read a pasted JWT the realm issued to one of the caller's clients. **Body**: `{ "token": "eyJ…" }`, at
most 16 KiB. **`200 OK`**, with `Cache-Control: no-store`: its type (`access_token`, `id_token`,
`logout_token`, `id_jag` or `unknown`), the realm key whose signature verified (`kid`, `algorithm`,
`purpose`, and its `state`: `active`, `next`, `retired` or `compromised`), `subject`, `client_id`,
`audience`, `scopes`, `jti`, `sid`, `treeId`, `issuedAt`, `expiresAt`, `expired`, and `revocation`:
whether the token itself was revoked (`token`, `null` for a token nothing revokes by itself), whether
someone revoked the session its `sid` names (`session`; a session that ran out is not revoked), and
whether the realm no longer verifies tokens with its key (`key`: compromised, retired past its
window, or next; a key retired in a rotation verifies until its window ends). An expired token is
still read.

The signature is verified against the realm's own keys and the issuer must be the realm's. A token
the realm did not issue, another realm's, a forgery, text that is no JWT, and a token of a client
the caller does not own all get the same `404`, after the same minimum time, so the answer tells
nothing of any of them. The token is never logged, stored or answered. Each caller may inspect
`TOKEN_INSPECT_RATE_LIMIT` tokens (30) per `TOKEN_INSPECT_RATE_WINDOW` seconds (60). Errors: `400`,
`401`, `403`, `404`, `429`.

### `GET /developer/v1-rc.1/realm`

The realm the caller works in, which the developer portal's flow test console reads (#715). Reads:
`qauth:developer:read`. **`200 OK`**, with `Cache-Control: no-store`:

```json
{
  "name": "acme-sandbox",
  "issuer": "https://sandbox.acme.example.com",
  "environmentCeiling": "staging",
  "sandbox": true,
  "pairedRealm": { "name": "acme", "issuer": "https://acme.example.com" },
  "flowTestEnvironments": ["development", "staging", "production"]
}
```

`environmentCeiling` is the realm's ADR-008 ceiling: a client runs as the stricter of its own
environment and it, which a client's `environment` already gives. `sandbox` says whether the realm is
the paired sandbox of a live realm (ADR-019 Decision 11), and `pairedRealm` names the other realm of
the pair by its name and issuer: the sandbox of a live realm, or the live realm of a sandbox; `null`
when the realm has no pair. `flowTestEnvironments` lists the effective environments whose clients
the portal's flow test console runs here: `development` and `staging` in a live realm, and
`production` too in a sandbox, whose tokens name its own issuer and so pass at no resource server of
the live realm. The portal refuses a flow test of a client whose `environment` is not in it. Errors:
`401`, `403`.

---

### Resource servers

A developer registers the MCP server (or any API) their tokens are for as a resource server of the
realm (#605): a protected resource (RFC 8707, RFC 9728) with a name and the scopes it defines, each
with its consent text by locale. Its scopes are open to every client of the realm. A developer sees
and changes only their own: another developer's, and one an operator registered, is the same `404`
as one that does not exist (ADR-012). Reads need `qauth:developer:read`, writes
`qauth:developer:write`.

While the realm asks for an administrator's approval (the `resourceServers.approvalRequired` realm
policy, on by default), a new resource server is `pending`, and its scopes are not granted for it
until an administrator approves it with the admin API: a request whose `resource` names it is
answered as one that names a resource no one registered. With the policy off, it is `approved` at
once. An administrator may also reject it (`rejected`) or turn it off (`disabled`); the developer is
told by mail when it is approved or rejected. A request that names a disabled one, or one that was
approved before and waits again, is refused with `invalid_target`, at the authorization endpoint and
at the token endpoint alike.

The representation:

```json
{
  "id": "018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e81",
  "resource": "https://mcp.example.com/mcp",
  "name": "Notes MCP server",
  "scopes": [
    {
      "scope": "notes:read",
      "text": { "en": "Read your notes" },
      "sensitive": false
    }
  ],
  "status": "pending",
  "createdAt": "2026-12-19T10:00:00.000Z",
  "updatedAt": "2026-12-19T10:00:00.000Z"
}
```

### `GET /developer/v1-rc.1/resource-servers`

The caller's resource servers, newest first, one page at a time (`limit`, `cursor`). **`200 OK`**:
`{ "items": [...], "nextCursor": "..." | null }`. Errors: `400`, `401`, `403`.

### `POST /developer/v1-rc.1/resource-servers`

Register a resource server. **Body**: `resource`, `name` and `scopes`. `resource` is an `https` URL
with no fragment and no trailing slash (write `https://mcp.example.com`, as
`@qauth-labs/resource-guard` serves it), unique in the realm; a development realm also takes an
`http` URL of a loopback host (`localhost`, `127.0.0.1`, `::1`). It may not be the realm's issuer or
an endpoint under it, nor an audience the realm's tokens name already: one of the `audience` values,
the ID-JAG targets or the `client_id` of a client the caller does not own. No scope may be one of QAuth's own (`openid`, `profile`, `email`,
`offline_access`, `agent:*`, `qauth:*`), nor one the realm already holds for someone else: in its
scope catalog, defined by a resource server the caller does not own, or listed by a client the
caller does not own. A resource server's scopes are granted only for it once it is approved, so
such a scope would be taken from the clients that hold it. **`201 Created`**, with the
representation, its `ETag` and `Location`. Errors: `400`, `401`, `403` (a developer registers at
most 20 resource servers, and a realm holds at most 1,000 pending ones), `409` (the realm already registered the indicator, or names it as a
client's audience, ID-JAG target or `client_id`), `422` (an indicator that is not `https`, has a
fragment or a trailing slash, or is the realm's own, a scope already in use, each named by the pointer of its scope, or a resource server
an approver could not be shown in full).

### `GET /developer/v1-rc.1/resource-servers/{resourceServerId}`

One of the caller's resource servers, with its `ETag`. Errors: `400`, `401`, `403`, `404`.

### `PATCH /developer/v1-rc.1/resource-servers/{resourceServerId}`

Change its `name` or its `scopes` (which replace the stored ones whole) with a JSON Merge Patch
(`application/merge-patch+json`); `If-Match` names its current `ETag` (`428` without it, `412` when
it changed since). The indicator never changes. While the realm asks for approval, a change that
grants more (a scope added, a consent text changed, a sensitive flag cleared) returns an approved
resource server to `pending`, and a change of a pending or rejected one submits it again; a change
that only removes scopes, flags one sensitive or renames it keeps it approved. **`200 OK`** with the
representation. Errors: `400`, `401`, `403` (an administrator disabled it), `404`, `412`, `415`,
`422` (a scope it adds that the realm already holds for someone else, as for a registration, or a
resource server an approver could not be shown in full), `428`.

### `DELETE /developer/v1-rc.1/resource-servers/{resourceServerId}`

Delete it: no token names it any longer. Tokens already issued keep what they carry until they
expire. **`204 No Content`**. Errors: `400`, `401`, `403` (an administrator disabled it), `404`.

## Account API (`account` family, v1-rc.1)

An end user's own account (#524), for the account console's backend. A token whose only audience
is `urn:qauth:aud:account:v1-rc.1`, sent as a Bearer or DPoP token; a token for the developer API is
refused here with `401`, and the reverse. A read needs `qauth:account:read` and a change
`qauth:account:write` (#933), or `403` `forbidden` with the `insufficient_scope` challenge. The
conventions are those of the developer API above. `GET /account/v1-rc.1/openapi.json` returns the
account API's own document, as the developer API's does: the operations below that the server
serves. The whole contract, with the operations still to come, is on
[Account API](/reference/account-api/).

### `GET /account/v1-rc.1/consents`

The user's connected apps: their active consents, by when each was first given, newest first (a new
grant to the same client keeps its place, so a page never skips one).

`client` says who the client is by the same display rules as the consent screen (ADR-019 Decision 6,
#915): `kind`, then for a `cimd` or `admin_registered` client the `verifiedDomain` the server checked,
then `declaredName`, the name the client gave itself with control and bidirectional characters
removed and capped at 64 characters, and `newClient` for a client that is new to the realm: one that
registered itself, or a `cimd` one the realm first stored, less than `DYNAMIC_CLIENT_BADGE_DAYS` days
ago. Do not write that a new app registered itself: a `cimd` one did not. Name a client by `client`,
and show `declaredName` only labelled as declared, never in place of the verified domain. A `cimd`
client's `client_id` is the whole URL of its metadata document, which the consent screen shows on a
host the realm's allowlist does not accept (#917): two apps on one host differ only there.
`client_name` is the raw declared name, kept for existing callers.

**`200 OK`**

```json
{
  "items": [
    {
      "id": "0b9f7d4e-5c1a-4f7e-9d2b-3a6c8e1f0a42",
      "client_id": "https://agent.example.com/client.json",
      "client_name": "My Agent",
      "scopes": ["openid"],
      "grantedAt": "2026-10-31T09:30:00.000Z",
      "client": {
        "kind": "cimd",
        "verifiedDomain": {
          "host": "agent.example.com",
          "registrableDomain": "example.com",
          "sharedHosting": false
        },
        "declaredName": "My Agent",
        "newClient": false
      }
    }
  ],
  "nextCursor": null
}
```

An app without a `verifiedDomain` is shown as unverified. Errors: `400`, `401`, `403`.

### `DELETE /account/v1-rc.1/consents/{consentId}`

Revoke one of the user's consents: the refresh tokens and the unredeemed authorization codes the
user holds for that app are revoked with it, and access tokens already issued stay valid until they
expire. With the Authority Tree on, those of an agent that was given a refresh token do not: its
[whole tree ends](/integrate/agent-authorization/#when-the-approval-ends). A consent of another user
is the same `404` as one that does not exist. A `503` with `Retry-After` may come once the consent and
the tree have ended, when Redis could not be told of the ended tokens: the server does that by itself
then, and the same request again is `404`. **`204 No Content`**. Errors: `400`, `401`, `403`, `404`,
`503`.

### `GET /account/v1-rc.1/linked-accounts`

The upstream accounts linked to the user (#670), newest first, a page at a time: each with its
`id`, its `provider` type, the provider's `providerName` while the realm has it on, a `label` and
`createdAt`. The `label` is what the person knows the account by at the provider: the email address
it gave when the account was linked, else the user name, else the name. It is display text, not
verified and never updated, and it is left out for an account linked before the server kept it.
Never the identity's subject at the provider. Linking one is no operation here: it is
an authorization request with
[`qauth_link`](/integrate/oauth-flow/#linking-an-upstream-account), which asks the person to sign
in again. Errors: `400`, `401`, `403`.

### `DELETE /account/v1-rc.1/linked-accounts/{linkedAccountId}`

Unlink one of the user's upstream accounts: the account no longer signs in through that provider,
and the owner gets an email notice. The browser sessions, the unredeemed codes and the refresh
tokens of sign-ins through it end, and so does every sign-in in progress; the session the token
names in `sid` stays signed in. Needs a fresh sign-in with the account's strongest factor and
refuses an act-chain token, as every change to the ways into the account does. The account's last
way to sign in is `409` `last_credential`; one of another user is the same `404` as one that does
not exist. **`204 No Content`**. Errors: `400`, `401`, `403`, `404`, `409`.

### `GET /account/v1-rc.1/wallets`

The wallets the user can sign in with (#1507), newest first, a page at a time: each with its `id`,
the `credentialType` it presented and that credential's `issuer`, both left out when they cannot be
shown as text, and `linkedAt`, when it was linked or last linked again. Never a claim of the
credential. By default an account keeps one wallet: a credential linked later takes its place and
keeps its `id`. It answers while wallet sign-in is off too, so a link can always be seen and removed.
Linking one is no operation here: it is an authorization request with
[`qauth_action=link_wallet`](/integrate/oauth-flow/#linking-a-wallet-qauth_actionlink_wallet).
Takes an act-chain token. Errors: `400`, `401`, `403`.

### `DELETE /account/v1-rc.1/wallets/{walletId}`

Unlink one of the user's wallets: it no longer signs the account in. A session does not say which
wallet opened it, so the account's other browser sessions, its unredeemed codes, its refresh tokens,
the calling app's included, and every sign-in in progress end; the session the token names in `sid`
stays signed in. The rules are those of a linked
account above: a fresh sign-in with the account's strongest factor, no act-chain token, `409`
`last_credential` for the last way to sign in, and the same `404` for another user's wallet as for
one that does not exist. The security log records it, and the owner gets an email notice.
**`204 No Content`**. Errors: `400`, `401`, `403`, `404`, `409`.

### `GET /account/v1-rc.1/sign-in-methods`

The user's sign-in methods at a glance (#1107): whether a password is set and when it was last
set (`changedAt`, `null` without one and for a password set before the server recorded the
time), the realm's length rule for a new password (`minLength` and `maxLength`, in characters,
#685), the number of passkeys and whether the realm offers them (`available`: whether an app can
add one with `qauth_action=setup_passkey`), whether an authenticator app (TOTP)
is on, the recovery codes left, the linked upstream accounts and wallets (`linkedAccounts.count`
counts both together, `wallets.count` the wallets alone), the providers the realm offers to link
(`linkedAccounts.providers`, at most 16), whether it offers wallet sign-in (`wallets.available`),
whether the account has a contact address, and `freshAuthenticationFactor`, the `amr` value a fresh sign-in
must hold before a change to the account (`pop`, `otp` or `pwd`). Takes an act-chain token. Sent
with `Cache-Control: no-store`. Errors: `400`, `401`, `403`.

### `POST /account/v1-rc.1/password/change`

Change the user's password, with the current one: a JSON body of `currentPassword` and
`newPassword`. Needs a fresh sign-in with the account's strongest factor and refuses an act-chain
token. A wrong current password is `400` `invalid_current_password` and counts on the account's
failure ladder as a failed sign-in does, so repeated ones get `429` with `Retry-After`. A new
password the realm's password policy or breach list refuses is `422` `weak_password`, whose
`reasons` say why. An account without a password is `404`: setting a first password is no
operation here. Afterwards the account's other browser sessions, its refresh tokens and its
unredeemed authorization codes end, the session the token names in `sid` stays signed in,
`user.password_changed` is recorded and the owner gets the "password changed" notice. Access
tokens already issued stay valid until they expire. **`204 No Content`**. Errors: `400`, `401`, `403`, `404`, `422`, `429`, `503`.

### `GET /account/v1-rc.1/passkeys`

The user's passkeys (#1108), newest first, a page at a time: each with its `id`, its `nickname`
(`Passkey` for one the person never named), `backedUp` (whether it syncs, such as through a
password manager), `createdAt` and `lastUsedAt` (`null` when it never signed in). Adding one is no
operation here: it is an authorization request with
[`qauth_action=setup_passkey`](/integrate/oauth-flow/#adding-a-passkey-qauth_actionsetup_passkey),
which the hosted pages run on the realm's origin. Takes an act-chain token. Errors: `400`, `401`,
`403`.

### `GET /account/v1-rc.1/passkeys/{passkeyId}`

One of the user's passkeys, as the list shows it, with its `ETag`. One of another user is the same
`404` as one that does not exist. Takes an act-chain token. Errors: `400`, `401`, `403`, `404`.

### `PATCH /account/v1-rc.1/passkeys/{passkeyId}`

Rename one of the user's passkeys: a JSON Merge Patch (`application/merge-patch+json`) of
`nickname`, at most 64 characters with no markup bracket or control character, sent with
`If-Match`, the `ETag` of the last read. A stale value is `412` `precondition_failed`, a missing one
`428` `precondition_required`. A name is no credential, so it needs no fresh sign-in, but it
refuses an act-chain token. Answers the renamed passkey and its new `ETag`. Errors: `400`, `401`,
`403`, `404`, `412`, `415`, `428`.

### `DELETE /account/v1-rc.1/passkeys/{passkeyId}`

Remove one of the user's passkeys. Needs a fresh sign-in with
the account's strongest factor, or one that used a recovery code in place of a lost passkey, and
refuses an act-chain token. A passkey still new, bound after a sign-in that proved only the
password (ADR-017 Decision 8), is removed after a fresh sign-in with the password alone, and its
removal also ends the sessions, codes and refresh tokens its sign-in opened and deletes the
account's recovery codes. The account's last way to sign in is `409` `last_credential`, and the
last second factor the realm requires of the account `409` `second_factor_required`. The owner gets
the "passkey removed" notice. **`204 No Content`**. Errors: `400`, `401`, `403`, `404`, `409`.

### `POST /account/v1-rc.1/totp/enrollment`

Start an authenticator-app enrolment (#1109): a new 160-bit secret, answered once as `secret`
(base32) and `otpauthUri`, with `algorithm` `SHA1`, `digits` `6`, `period` `30` and `expiresAt`, ten
minutes ahead. Nothing is bound until it is confirmed; a new start replaces an unconfirmed
enrolment. `emailCode` is always `not_required`. Needs a fresh sign-in with the account's strongest
factor, or one that used a recovery code in place of a lost one, and refuses an act-chain token. An
account that has an authenticator app is `409` `conflict`, unless the sign-in used a recovery code
in place of it: that enrolment replaces the app once confirmed. An unclaimed account and one with
no address are `409` `conflict` too. **`201 Created`**. Errors: `400`, `401`, `403`, `409`, `503`.

### `POST /account/v1-rc.1/totp/enrollment/confirm`

Bind the started enrolment with the first code the app shows, `{"code":"492039"}`. A wrong code is
`400` `invalid_code` and leaves the enrolment for another; none started, lapsed or already confirmed
is `404`. Answers `enabledAt`, and `recoveryCodes` (ten codes and `issuedAt`, shown once) when the
app is the account's first second factor. An app bound after a sign-in that proved only the password
is new for the realm's window (ADR-017 Decision 8), and is named on the session of the token's
`sid`: a token that names none, such as a refreshed one, gets the challenge with `max_age="0"`
instead. The owner gets the "authenticator app added"
notice. Same fresh sign-in and act-chain rule as the start. Errors: `400`, `401`, `403`, `404`, `503`.

### `DELETE /account/v1-rc.1/totp`

Remove the user's authenticator app. Needs a fresh sign-in with
the account's strongest factor, or one that used a recovery code in place of a lost app, and refuses
an act-chain token; an app still new is removed after a fresh sign-in with the password alone, which
also ends what its sign-in opened. The last second factor the realm requires is `409`
`second_factor_required`. The owner gets the "authenticator app removed" notice. **`204 No
Content`**. Errors: `400`, `401`, `403`, `404`, `409`, `503`.

### `GET /account/v1-rc.1/recovery-codes`

How many of the user's recovery codes are left (`remaining`) and when the set was issued
(`issuedAt`, `null` without one). Never the codes. Takes an act-chain token. Errors: `400`, `401`,
`403`.

### `POST /account/v1-rc.1/recovery-codes/regenerate`

Issue a new set of ten recovery codes, answered once as `codes` and `issuedAt`; every code of the old
set stops working. Needs a fresh sign-in with the account's strongest factor and refuses an act-chain
token. An account with no second factor or passkey is `409` `conflict`. The owner gets the "recovery
codes regenerated" notice. Errors: `400`, `401`, `403`, `409`.

### `GET /account/v1-rc.1/sessions`

The user's live browser sessions (#1110), most recently used first, a page at a time: each with its
`id`, `current` (`true` on the session the token names in `sid`; a refreshed token names none, so
no session is marked), `createdAt`, `lastSeenAt` and `device.label`, read from the browser's user
agent, such as `Firefox on Linux` (`Unknown device` when it names nothing known). Never the
session's address or cookie. A session that has ended, expired or sat idle past the realm's limit is
not listed. Takes an act-chain token. Errors: `400`, `401`, `403`.

### `DELETE /account/v1-rc.1/sessions/{sessionId}`

End one of the user's sessions: its cookie stops working, its
unredeemed authorization codes and the refresh-token families its sign-in opened end, every app it
signed in to with a back-channel logout URI gets a logout token, and `user.signed_out` is recorded
with its `sid`. Access tokens already issued stay valid until they expire. While
`AUTHORITY_TREE_ENABLED` is on, the sessions of agents the person allowed in it go on:
[`POST /account/v1-rc.1/agent-sessions/{treeId}/revoke`](#post-accountv1-rc1agent-sessionstreeidrevoke)
ends one. One whose client no longer declares that it is an agent ends with it, and every one of them
does when an admin acting for the person makes the call. Ending a session only
takes access away, so it needs no fresh sign-in and takes an act-chain token. A session of another
user, or one that has ended, is the same `404` as one that does not exist. **`204 No Content`**.
Errors: `400`, `401`, `403`, `404`.

### `POST /account/v1-rc.1/sessions/end-all`

Sign out everywhere: every session of the user ends, each app a session signed in to with a
back-channel logout URI gets a logout token, and every unredeemed authorization code and
refresh-token family of the user is revoked. The body is optional: `{"keepCurrent":true}` keeps the
session the token names in `sid`, whose refresh tokens are revoked all the same; no body, or
`keepCurrent` `false`, ends that session too, and so does a token that names none, such as a
refreshed one. While `AUTHORITY_TREE_ENABLED` is on, the sessions of agents the person allowed go
on, with the two exceptions above. Needs no fresh sign-in and takes
an act-chain token. **`204 No Content`**. Errors: `400`, `401`, `403`.

### `GET /account/v1-rc.1/security-log`

The user's security log (#689), newest first, a page at a time: their sign-ins, new devices, wrong
second factors after a right password, ended sessions and security changes, read from the event
store through the contract's allowlist of event types, as far back as the realm keeps its user
events (`user_event_retention_days`, 90 days by default). Each entry has its `id`, `kind`,
`occurredAt`, `initiator` (`user`, `admin`, `policy` or `system`), `delegated` and `reportable`;
one the person caused also has the `device.label` and the approximate `location` its request gave,
never the address, and an entry names the app it concerns (`client`) and, for a credential's
change, its `credentialType`. `kind` filters by one kind. Takes an act-chain token. Errors: `400`,
`401`, `403`.

### `POST /account/v1-rc.1/security-log/{entryId}/report`

"This wasn't me" on a sign-in the list marks `reportable`: the browser session it started ends with
the refresh-token families its sign-in opened, those of agents the person allowed in it too (found
by the sign-in's time, even once QAuth no longer holds the session), the account's next sign-in on the sign-in engine's
pages asks for a new password (the `update_password` required action), and
`user.sign_in_reported` is recorded. The sign-in of the session the token came through (its `sid`,
or for a refreshed token its `auth_time`) and one reported already are `409` `conflict`; an entry
that is not the user's, or past the log's window, is `404`. Needs no fresh sign-in and refuses an
act-chain token. **`204 No Content`**. Errors: `400`, `401`, `403`, `404`, `409`.

### `GET /account/v1-rc.1/profile`

The user's profile (#698): `fields`, one entry for each field of the realm's
[user profile schema](/reference/realm-policies/#userprofile), in its order, and `groups`, the groups the user
belongs to by name, each its `id` and `name` (the first 200), which only an admin changes. A field
has its `name`, `label`, `help`, `type` (`text`, `date` or `choice`), `required`, and the rules a
form checks before it sends: `minLength`, `maxLength`, `format` (`email` or `url`), `min` and `max`
for a date, `options` for a choice; a rule the realm does not set is left out. `value` is `null`
while the field is empty. `editable` says whether the user may change it: a field an admin edits is
not, and neither is one whose value the server verified (`verified`, such as a wallet credential's
claim under the field's name), which shows the verified value. The field `name` shows what apps are
told as the `name` claim, never a credential's. Never an identifier, the contact
address or a claim the server sets itself. The `ETag` covers the fields, not the groups. Takes an
act-chain token. Errors: `401`, `403`.

### `PATCH /account/v1-rc.1/profile`

Change the user's own fields: a JSON Merge Patch
(`application/merge-patch+json`) of `fields`, by field name, where `null` empties a field and one
left out keeps its value. `If-Match` must name the profile's `ETag`: `428` without it, `412` when
the fields, or their schema, changed since. The realm's schema checks every value before any is
written; a refusal is `422` `unprocessable_content`, whose `errors` name each refused field, in a
`pointer` under `fields`, with its `reason`: `unknown` for a name the schema does not hold, such as `email`
or `sub`, `read_only` for a field an admin edits or the server verified, `required` for a required
field emptied, and `too_short`, `too_long`, `invalid_format` or `not_allowed` for a value the field
does not take. A name that cannot be a field's, such as `email_verified`, is `400`. A value is
stored as `self_reported`, never verified: it signs nobody in, matches no account, and reaches a
token only through a mapper the realm attaches, but for the field `name`, which is the
[`name` claim](/integrate/oauth-flow/#the-name-claim). A change records
[`user.profile_changed`](/reference/events/#userprofile_changed-v1-rc0), which names the fields and
no value. Answers the profile after the change. Needs no fresh sign-in and takes an act-chain token. Errors: `400`, `401`, `403`, `412`,
`415`, `422`, `428`.

### `GET /account/v1-rc.1/addresses`

The user's addresses (#690): `signInAddress`, the address the account's password signs in with
(`null` for an account without a password, such as a passkey-only one); `contactAddress`, which is
the sign-in address, or for an account without a password the address of the set-up or reset link an
admin sent it, else the contact address a mailed code proved (`null` for none), as the admin API
reads it too; and `signInAddressChange`, `blocked` when the realm keeps
sign-in address changes for an admin (`accounts.allowIdentifierChange` off), `allowed` otherwise.
A contact address is no identifier: nothing signs in with it. Takes an act-chain token. Errors:
`401`, `403`.

### `POST /account/v1-rc.1/address-change`

Start changing an address: a JSON body of `use` and `address`. An account with a password changes
the address it signs in with (`use: sign_in`); one without adds or changes its contact address
(`use: contact`). An 8-digit code goes to the new address, normalised to lower case, through the
capped sender, valid ten minutes; nothing changes until it is confirmed, and a new start replaces
one not yet confirmed. The answer is the same `202` `{ use, expiresAt }`, in body and timing,
whether or not the new address is another account's sign-in address: that account's owner gets the
"account already exists" notice, at most once a day, and no code goes out, so the change cannot be confirmed. The other
`use`, and the address the account has already, are `409` `conflict`; a sign-in address change in
a realm that keeps it for an admin is `403` `disabled_by_realm`. The send caps count the account in
place of an end-user IP: past ten starts an hour, as past the per-address ceiling of 30 a day, the
answer is `429` with `Retry-After`; past three in fifteen minutes to one address, the code is
quietly not sent, and the start counts all the same.
Needs a fresh sign-in with the account's strongest factor and refuses an act-chain token.
**`202 Accepted`**. Errors: `400`, `401`, `403`, `409`, `429`, `503`.

### `POST /account/v1-rc.1/address-change/confirm`

Complete the started change with the mailed code: a JSON body of `code`. A new sign-in address
replaces the old one, verified on the password and on the account's email attribute, in one
transaction that also ends any set-up or reset link, the account's unredeemed authorization codes
and its refresh tokens, and records `user.identifier_changed`; then the sign-ins in progress and
every other browser session end, the session the token names in `sid` staying. A contact address is
written verified and ends no session; the account's set-up or reset link, which went to the old
address, stops with it. The old address, if any, gets the "address changed" notice, which no realm
switches off. Answers the addresses after the change. A wrong code is `400` `invalid_code`, and the
fifth ends the change; no started change, or one that lapsed or ended, or whose contact address an
admin changed since the start, is `404`; a realm that blocked sign-in address changes since the
start is `403` `disabled_by_realm`, and an address another account's password took since the start
`409` `conflict`. Needs a fresh sign-in with the account's strongest factor and refuses an act-chain
token. Errors: `400`, `401`, `403`, `404`, `409`, `503`.

### `GET /account/v1-rc.1/agents`

The agents the user owns (#1664), active and inactive, newest first, a page at a time (`limit`,
`cursor`). **Experimental**: this operation and the six below are served only while the operator has
`AUTHORITY_TREE_ENABLED` on (it is off by default), and are a path that does not exist otherwise.

An agent is a record of the realm with an owner: its `id`; its `handle`, unique in the realm;
`handleFixed`, `true` from its first binding to a platform identity on, after which the handle stays;
`displayName`, `description` and `profileVisibility` (`public`, or `private` for the owner alone);
`active`; its `rootCeiling`, the most a tree that starts in it may ever ask for, as `scopes` and `rights` by
adapter, at most 16 KiB as JSON; `liveSessions`, how many [agent sessions](#get-accountv1-rc1agent-sessions)
that root in it are live now; `createdAt` and `updatedAt`. All seven operations refuse an act-chain token, and a token that
carries [`tree_id`](/integrate/agent-authorization/#the-tree_id-claim) is refused on every operation
of this API with `401`. Past the limit of calls per address or per person, each answers `429`.
Errors: `400`, `401`, `403`, `429`.

### `POST /account/v1-rc.1/agents`

Create an agent the user owns: a JSON body of `handle` and `displayName`, and optionally
`description`, `profileVisibility` (`public` when left out) and a first `rootCeiling` (empty when left
out, which allows nothing; no operation raises it afterwards). Only a [verified account](/integrate/agent-authorization/#an-agents-owner-is-a-verified-account)
may: another is `403` `forbidden`, and its refusal is the event
[`user.agent_ownership_refused`](/reference/events/#useragent_ownership_refused-v1-rc0). A person owns
at most 100 agents, the inactive ones included; one more is `403` `forbidden` too. The handle of
another agent of the realm, also of one that is gone, is `409` `conflict`. Records
[`user.agent_created`](/reference/events/#useragent_created-v1-rc0). Needs a fresh sign-in with the
account's strongest factor. An account whose only ways in are linked accounts and wallets has none a
sign-in could prove, so it is `401` however recent the sign-in, until its person adds a passkey. At
most 20 an hour for each person. **`201 Created`** with the agent and its
`ETag`. Errors: `400`, `401`, `403`, `409`, `429`, `503`.

### `GET /account/v1-rc.1/agents/{agentId}`

One agent of the user, with its `ETag`, which covers everything but `liveSessions`: a session that
starts or ends stands in the way of no change. Another person's is `404`, as on every operation below.
Errors: `400`, `401`, `403`, `404`, `429`.

### `PATCH /account/v1-rc.1/agents/{agentId}`

Change `handle`, `displayName`, `description`, `profileVisibility` or `rootCeiling` with a JSON Merge
Patch (`application/merge-patch+json`); `If-Match` must name the agent's `ETag`: `428` without it,
`412` when the agent changed since. The root ceiling only shrinks: one that holds a scope, an
adapter, a location or an action the stored one does not is `422` `unprocessable_content`, and
nothing is stored. A new handle is `409` `conflict` when it is taken, and for an agent whose handle
is fixed. The old handle is free for others at once. A change records [`user.agent_changed`](/reference/events/#useragent_changed-v1-rc0), which
names the members and no value. Needs no fresh sign-in. Answers the agent after the change. Errors:
`400`, `401`, `403`, `404`, `409`, `412`, `415`, `422`, `428`, `429`.

### `POST /account/v1-rc.1/agents/{agentId}/deactivate`

Make the agent inactive: no new tree may start in it, and its live sessions end, as
[the end of every session](#post-accountv1-rc1agentsagentidrevoke) below ends them. Its handle stays
taken, also once the agent is gone with the account
([why](/operate/accounts/#the-handle-of-an-agent-that-is-gone)). Records [`user.agent_deactivated`](/reference/events/#useragent_deactivated-v1-rc0), and
[`user.agent_authority_ended`](/reference/events/#useragent_authority_ended-v1-rc0) when something
ended with it; an agent that is inactive already stays as it is. Needs no fresh sign-in. Answers the
agent. A `503` with `Retry-After` means that it is inactive and its sessions have ended, and that only
QAuth's cache could not be told. Errors: `400`, `401`, `403`, `404`, `429`, `503`.

### `POST /account/v1-rc.1/agents/{agentId}/reactivate`

Make an inactive agent active again. The sessions that ended when it was deactivated stay ended.
Records [`user.agent_reactivated`](/reference/events/#useragent_reactivated-v1-rc0); an active one
stays as it is. Needs no fresh sign-in. Answers the agent. Errors: `400`, `401`, `403`, `404`, `429`.

### `POST /account/v1-rc.1/agents/{agentId}/revoke`

End every live session of the agent at once (#1704): every node of every
[Authority Tree](/integrate/agent-authorization/#the-tree_id-claim) that roots in it, and each tree's
refresh token. Their tokens are inactive at introspection at once, and none of them gets a new one. An
authorization code for the agent that nobody has redeemed is spent. The agent itself stays as it is:
it starts a new session once the user approves it again. To keep it from that too, deactivate it. The
sessions of the user's other agents, and those that root in none, go on.

Answers `endedSessions`, how many ended, which may count one that had only just expired; `endedNodes`, how many nodes of them, counted as in
[the end of one session](#post-accountv1-rc1agent-sessionstreeidrevoke); and `lastTokenExpiresAt`,
until when a resource server that [verifies tokens itself](/operate/token-checks/) may still take
one, or `null` when none was still valid. Records
[`user.agent_authority_ended`](/reference/events/#useragent_authority_ended-v1-rc0), once for the
call, when something ended. Needs no fresh sign-in, since a stop must not wait. At most 30 a minute for
each person.

An agent with no live session is `200` with counts of 0. **A `503` with `Retry-After` means that the
sessions have ended** and that only QAuth's cache could not be told: QAuth repairs that by itself,
and the same call sent again answers 0. Errors: `400`, `401`, `403`, `404`, `429`, `503`.

### `GET /account/v1-rc.1/agent-sessions`

The sessions of agents that act for the user, or did (#1713): the live ones first, then the newest
first, a page at a time (`limit`, `cursor`). A session is an
[Authority Tree](/integrate/agent-authorization/#the-tree_id-claim): it starts when the user approves
an agent, and holds every agent that one starts. **Experimental**: this operation and the five below
are served only while the operator has `AUTHORITY_TREE_ENABLED` on (it is off by default), and are a
path that does not exist otherwise.

Each session has its `treeId`, the `tree_id` of its tokens; its `agentType`, the client its first
token was issued to, as `client_id` and as `client`, who that is by the rules of a connected app; the
user's `agent` it is rooted in, or `null`; `sessionRef`, the id the program gave its own session, as
the program wrote it; `state`, `live`, `expired` or `ended`; `liveNodes`, how many of its nodes hold a
token that works; `startedAt` and `endedAt`; and `refreshFamily`, whose `endsAt` is when the session
gets no new token any more, or `null` when nothing sets such an end: the realm does with
`sso_max_lifespan`, and a public client that runs in a browser keeps the end of its first refresh
token. `refreshFamily` itself is `null` when no refresh token keeps the session going.

All six refuse an act-chain token, an admin's included, with `403` `delegated_token_refused`, and a
token that carries `tree_id` with `401`. They count with the other calls of the sign-in, but for the
[end of every session](#post-accountv1-rc1agent-sessionsrevoke-all). Errors: `400`, `401`, `403`,
`429`.

### `GET /account/v1-rc.1/agent-sessions/{treeId}`

One session of the user as `session`, with its `nodes`, by depth and then by start, 200 a page unless
`limit` says less; `nodeCount` is how many there are in all, and `nextCursor` gives the next page. A
node is an agent, or a process of one, that holds its tokens under a key of its own. Each has its
`parentNodeId`, `agentType`, `keyThumbprint`, `depth`, `state`, `scopes`, `authorizationDetails`,
`startedAt` and `endedAt`; `endedBy` and `endReason` when it was ended; its 20 newest `tokens`, each
with `jti`, `kind`, `audience`, `issuedAt` and `expiresAt`; and `tokenCount`, how many it has. An
ID-JAG has a node to itself, which `liveNodes` does not count.

When [the approval ended](/integrate/agent-authorization/#when-the-approval-ends) and the session with
it, `endedBy` is `system`, also where the user withdrew the consent, and `endReason` says what it was:
`consent_revoked`, `password_changed`, `replay_detected` and so on. Where somebody else withdrew the
consent for the user, `endedBy` names them: `admin`, or `client` for an agent of the user's. An admin
who ended every session of the agent is `admin` with `admin_revocation`, and the user who deactivated
the agent is `user` with `agent_deactivated`.

This is the one answer that says the keys, the scopes and the rights of the agents above and below
one another. They are for the user, so a caller writes them to no log: the schema marks them
`x-qauth-not-for-logs`. Another user's session is `404`. Errors: `400`, `401`, `403`, `404`, `429`.

### `GET /account/v1-rc.1/agent-sessions/{treeId}/nodes/{nodeId}/tokens`

Every token of one node, newest first, 20 a page unless `limit` says otherwise. Another user's
session, and a node the session does not have, is `404`. A token stays listed for
`AGENT_LEDGER_RETENTION_DAYS`, 90 by default, after it expired. Errors: `400`, `401`, `403`, `404`,
`429`.

### `POST /account/v1-rc.1/agent-sessions/{treeId}/revoke`

End a session: every node of it, and its refresh token. Its tokens are inactive at introspection at
once, and none of its agents gets a new one. Answers `endedNodes`, how many nodes ended, those whose last token had expired among them, and
`lastTokenExpiresAt`, until when a resource server that
[verifies tokens itself](/operate/token-checks/) may still take one; `null` when none of them was
still valid. Records
[`user.agent_session_ended`](/reference/events/#useragent_session_ended-v1-rc0). Needs no fresh
sign-in.

Another user's session, one that does not exist and one that has ended are answered alike: `200` with
`endedNodes` 0. **A `503` with `Retry-After` means that it has ended** and that only QAuth's cache
could not be told: QAuth repairs that by itself, and the same call sent again answers 0. Errors:
`400`, `401`, `403`, `429`, `503`.

### `POST /account/v1-rc.1/agent-sessions/revoke-all`

The emergency stop, for a user who no longer trusts their agents (#1727): end every live session of
the user at once, and every refresh token that an agent holds in no session, as one that was approved
on a device does. It has no body. Answers `endedSessions`, how many sessions ended, and `endedNodes`
and `lastTokenExpiresAt` for all of them, as the end of one session does. Records one
[`user.agent_sessions_ended`](/reference/events/#useragent_sessions_ended-v1-rc0) when anything
ended.

**Nothing an agent was given before starts a session afterwards.** At the token endpoint its
authorization code and its device code are `invalid_grant`, and the exchange of an access token from
before that is in no session is `invalid_request`. The user approves the agent anew, and an ordinary
app's next access token can be exchanged again. What is given within two seconds of the call may
count as from before it. The app's own tokens and the user's browser sessions go on.

An access token that an agent holds in no session has no record to end it by: it works until it
expires, and is not counted.

It must not wait, so it needs no fresh sign-in, and **no rate limit counts or refuses the user's
call**. Only one without a token that it takes counts. Calls of one user that come together share one
end and its answer. **Only `200` says that it is done.** After a `503` with `Retry-After`, send the
same call again until it answers `200`: QAuth's cache could not be read, and nothing has ended, or it
could not be told, and everything has, and then the next answer is 0. Errors: `401`, `403`, `429`,
`503`.

### `POST /account/v1-rc.1/agent-tokens/{jti}/revoke`

End the node that holds the token `jti`, whichever of its tokens that is, with every node below it.
The rest of the session goes on. A token of the root ends the whole session. Answers, records and
fails as the end of a session does. Errors: `400`, `401`, `403`, `429`, `503`.

### `GET /account/v1-rc.1/notification-preferences`

The [security notices](/operate/security-notices/) the account gets (#693). `delivery` is `email`, or
`security_log` for an account with no contact address, which is mailed nothing. `notices` lists every
notice the server sends, in a fixed order, each with its `notice` name, whether it is `mandatory`, and
whether the account receives it now (`enabled`). Only one that is not mandatory can be off, and only
the realm switches it (`notices.*`): there is no operation that changes them. A later release may add a
notice, so ignore a name you do not know. Takes an act-chain token. Errors: `401`, `403`.

### `GET /account/v1-rc.1/text-overrides`

The realm's own texts for messages of QAuth's account console (#1599), from its
[`localization` policy](/reference/realm-policies/): `overrides`, by locale, then by message key
(`account.` and `ui.`), empty when the realm wrote none. Display data of the realm, the same for
every account of it. The texts are ICU MessageFormat, as the
[step read's](/reference/interaction-api/#text-overrides) are; a text the display rule refuses is
left out, and so is one for a line that says who runs a connected app, whether that was verified or
what it may do, or that asks to confirm a security change. An app with messages of its own has no use for it. Takes an act-chain token. Errors: `401`, `403`.

### `GET /account/v1-rc.1/deletion`

What deleting the account would remove (#692): how many live `sessions`, active `consents` and
sign-in methods (`credentials`: the password, each passkey, the authenticator app, the recovery
codes as one, each linked account or wallet), the developer `clients` and working `apiKeys`
the account owns, and its [`agents`](#get-accountv1-rc1agents), with how many of them are active
(`activeAgents`). `allowed` says whether the person can delete it: `false` when the realm keeps
deletions for an admin (`accounts.allowSelfDeletion` off), and for an account only an admin
deletes: one that holds an admin role, owns the client of a service account, or signs in only
through a linked account or wallet, which proves no factor. It is `false` too while `activeAgents` is
above 0: the person deactivates each first. The counts are a preview: the deletion removes what the account holds when it runs.
Takes an act-chain token. Errors: `401`, `403`.

### `POST /account/v1-rc.1/deletion`

Delete the account, at once and for good: a JSON body of `confirmation`, the constant
`delete-account`, which an app sends only after the person typed the confirmation it asked for.
Any other value is `400`. In one transaction every session ends, each queuing a back-channel
logout for every app it signed in to, and the account goes with every row keyed to it:
credentials, consents, refresh tokens, codes and attributes, the clients and API keys it owns
as a developer, and its agents, each recorded as
[`user.agent_deleted`](/reference/events/#useragent_deleted-v1-rc0). Audit records and events keep its id. The mail that says the account was deleted
goes to its contact address, if it has one. A realm that keeps deletions for an admin answers
`403` `disabled_by_realm`; an account that holds an admin role, or owns the client of a service
account, is `409` `conflict`. One with an active [agent](#get-accountv1-rc1agents) is `409`
`active_agents` until the person has [deactivated](#post-accountv1-rc1agentsagentiddeactivate) each.
The token names no account afterwards, so its next use is `401`.
Needs a fresh sign-in with the account's strongest factor and refuses an act-chain token. The
browser session the token names in `sid` must still be live: a token whose session has ended, or a
refreshed one, which names none, gets the step-up challenge with `max_age="0"`.
**`204 No Content`**. Errors: `400`, `401`, `403`, `409`, `503`.

---

## Authority Tree API (v1-rc.0)

What an agent does to its own [Authority Tree](/integrate/agent-authorization/#end-an-agent-by-its-name).
**Experimental**: both operations are served only while the operator has `AUTHORITY_TREE_ENABLED` on
(it is off by default), and are paths that do not exist otherwise. Their caller is an agent of the
tree. The person it belongs to has the account API, whose tokens are refused here.

Each request carries an access token of the agent as `Authorization: DPoP`, a `DPoP` proof for this
URL under the key of that token, with its `ath` (RFC 9449 §7.1), and in a form-urlencoded body a
client assertion of the agent's type: `client_assertion_type` and `client_assertion`.

**`200 OK`**, empty body, whether or not something ended: an id that is unknown, malformed or not
below the caller ends nothing. **`401`** is `invalid_client` for the assertion, and a client secret;
`unauthorized`, `invalid_access_token` or `access_token_expired` for the token, one sent as `Bearer`
or of an agent that has ended included; and `invalid_dpop_proof` for the proof. **`429`** comes past
60 calls of the operation a minute from one address, or 30 from the agents of one type in one tree,
and ends nothing. **`503`** has `Retry-After`: nothing has ended, or all of it has and the denylist
could not be written. Errors: `400`, `401`, `429`, `503`.

### `POST /agent/v1-rc.0/tokens/{jti}/revoke`

End the agent that has or had the access token `jti`, with every agent below it, when that is the
caller or one below it. For the agent the person approved that is the whole tree. Name the newest
token you know of: one that expired longer ago than `AGENT_LEDGER_RETENTION_DAYS` names nothing.

### `POST /agent/v1-rc.0/sessions/{tree_id}/revoke`

End the whole tree with its refresh token, when the caller is the agent the person approved. A
refresh is then `invalid_grant`.

---

## Client management (`/api/clients/`)

:::caution[Deprecated]
Deprecated since #524, with the same `Deprecation` header: use the
[Developer API](#developer-api-developer-family-v1-rc1), which serves the same clients and API keys
in the API conventions' representation. These routes accept only the developer portal's token and
that of a client the operator listed for scripts ([Tokens for scripts and CI](#tokens-for-scripts-and-ci),
#656), whose audience is `urn:qauth:aud:developer:v1-rc.1` since #524. The shapes below stay as they are until
the paths are removed. Each route needs the developer scope of the operation it aliases (#933):
`qauth:developer:read` for a `GET`, `qauth:developer:write` for any other method, or `403`
`forbidden` with the `insufficient_scope` challenge. The portal's token carries both.
:::

Developer-portal API for managing a developer's own OAuth clients. **JSON**,
**camelCase**, and authenticated with a developer **`Authorization: Bearer`**
access token: the developer portal's, or one from the operator's CLI client
([Tokens for scripts and CI](#tokens-for-scripts-and-ci)). Results are scoped to
the token subject's `developer_id`; the client secret is **never** returned.

:::note[Dynamically registered clients and ownership]
A client registered **anonymously** through [`POST /oauth/register`](/integrate/oauth-flow/#dynamic-client-registration-rfc-7591)
or materialised from a CIMD document has no developer to attribute to, so its
`developer_id` is `NULL` and it will **not** appear here for anyone. That is
deliberate: inventing an owner would hand an anonymous caller's client to
whoever the server guessed. Manage such a client out of band, or register it
with attribution instead.

**To get a manageable client from dynamic registration, send your developer
access token with the registration request** (#374):

```bash
curl -s -X POST https://auth.example.com/oauth/register \
  -H 'Content-Type: application/json' \
  -H "Authorization: Bearer $ACCESS_TOKEN" \
  -d '{ "client_name": "My App", "redirect_uris": ["https://app.example.com/cb"] }'
```

The client is then owned by that token's subject and behaves like any client
created through `POST /api/clients/`, including the per-developer limit on the
number of clients (`MAX_CLIENTS_PER_DEVELOPER`, `403` once reached). The token
needs `qauth:developer:write`, as `POST /api/clients/` does (#933), or the
registration answers `403` `access_denied`. A token
that does not verify is rejected
rather than silently ignored — otherwise you would get an unowned client while
believing you owned it, which is the failure this note exists to prevent.
:::

### `GET /api/clients/`

List the authenticated developer's OAuth clients.

**Headers**: `Authorization: Bearer <access_token>` (required).

**`200 OK`**

```json
{
  "clients": [
    {
      "id": "0190f7…",
      "clientId": "0190f7a0-…-uuid",
      "name": "My App",
      "description": null,
      "redirectUris": ["http://localhost:5173/callback"],
      "scopes": ["openid", "profile"],
      "grantTypes": ["authorization_code", "refresh_token"],
      "responseTypes": ["code"],
      "tokenEndpointAuthMethod": "none",
      "enabled": true,
      "suspended": false,
      "requirePkce": true,
      "createdAt": 1750000000000,
      "updatedAt": 1750000000000,
      "lastUsedAt": null
    }
  ]
}
```

A developer with no clients gets `{ "clients": [] }`. Errors: `401` (missing/invalid bearer).

`enabled` is the owner's switch. `suspended` is read-only: `true` when the
operator has suspended the client, which is then refused wherever a disabled
client is (`unauthorized_client` at `/oauth/authorize`, `invalid_client` at the
token, introspection and revocation endpoints), whatever `enabled` says. Only
the operator lifts a suspension.

> **Ownership & 404 semantics.** Every per-client route is scoped to the token
> subject's `developer_id`. A client that exists but is owned by another
> developer is reported as **`404 Not Found`** (not `403`) so the API never
> confirms the existence of clients the caller does not own.

### `POST /api/clients/`

Create an OAuth client owned by the authenticated developer. The server
generates the `clientId` (UUID) and, for confidential clients, a 32-byte
`clientSecret`. **The plaintext `clientSecret` is returned in this response
only** — only its argon2id hash is stored, so it is unrecoverable afterwards.

**Headers**: `Authorization: Bearer <access_token>` (required).

**Body** (all besides `name` optional):

| Field                     | Type     | Default                                  | Notes                                                                                                                                                                                                                                                                                                                        |
| ------------------------- | -------- | ---------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `name`                    | string   | —                                        | Required, 1–255 chars.                                                                                                                                                                                                                                                                                                       |
| `description`             | string   | `null`                                   |                                                                                                                                                                                                                                                                                                                              |
| `redirectUris`            | string[] | `[]`                                     | At most 20. Each validated (OAuth 2.1 §10.3 — `https`, loopback `http`, an RFC 8252 private-use scheme such as `com.example.app:`, or a scheme without a period listed in `REDIRECT_URI_CUSTOM_SCHEMES`; any other scheme is refused). **Required (≥1) for user-involving grants** (`authorization_code` / `refresh_token`). |
| `scopes`                  | string[] | `[]`                                     | At most 100. Capped to the realm's allowed-scopes policy (same allowlist as dynamic registration); a scope outside it is rejected.                                                                                                                                                                                           |
| `grantTypes`              | string[] | `["authorization_code","refresh_token"]` | At most 8. `authorization_code` / `refresh_token` / `client_credentials`.                                                                                                                                                                                                                                                    |
| `responseTypes`           | string[] | `["code"]`                               | At most 4. OAuth 2.1 only supports `code`.                                                                                                                                                                                                                                                                                   |
| `tokenEndpointAuthMethod` | string   | `"none"`                                 | `none` (public) / `client_secret_post` / `client_secret_basic` / `private_key_jwt`.                                                                                                                                                                                                                                          |

**Rate limit**: per-IP, shared budget with `POST /oauth/register`
(`REGISTER_CLIENT_RATE_LIMIT` / `REGISTER_CLIENT_RATE_WINDOW`) — create runs an
argon2id hash on every call, so the cap is mandatory (`429` on exceed).

**`201 Created`** (`Cache-Control: no-store`)

```json
{
  "id": "0190f7…",
  "clientId": "0190f7a0-…-uuid",
  "name": "My App",
  "description": null,
  "redirectUris": ["https://app.example.com/cb"],
  "scopes": ["openid"],
  "grantTypes": ["authorization_code", "refresh_token"],
  "responseTypes": ["code"],
  "tokenEndpointAuthMethod": "client_secret_post",
  "enabled": true,
  "suspended": false,
  "requirePkce": true,
  "createdAt": 1750000000000,
  "updatedAt": 1750000000000,
  "lastUsedAt": null,
  "clientSecret": "a1b2c3…(64 hex chars, shown once)"
}
```

Public clients (`tokenEndpointAuthMethod: "none"`) get **no** `clientSecret`.
A repeated scope is stored once. A client created here is not
operator-provisioned: an authorization error that `/oauth/authorize` would send
before the user sees any QAuth page (for example `login_required` for
`prompt=none`), or that a request ends in after the user signed in, is shown on an issuer page with a link to the redirect URI, not
redirected automatically (see [Errors](/integrate/oauth-flow/#errors)). A developer may own at most
`MAX_CLIENTS_PER_DEVELOPER` clients (default 100), counting the ones registered
with attribution through `POST /oauth/register`.
Errors: `400` (invalid `redirectUri`, inconsistent grant/response types, missing
`redirectUris` for a user-involving grant, or a scope outside the realm policy),
`401` (missing/invalid bearer, or a non-user token), `403` (the developer already
owns `MAX_CLIENTS_PER_DEVELOPER` clients), `429` (rate limited).

### `GET /api/clients/{id}`

Get one of the developer's clients. Safe fields only — never the secret.

**`200 OK`** — the same shape as a `GET /api/clients/` list item.
Errors: `401`; `404` (not found or not owned).

### `PATCH /api/clients/{id}`

Partially update a client. Any subset of: `name`, `description`,
`redirectUris`, `scopes`, `grantTypes`, `responseTypes`,
`tokenEndpointAuthMethod`, `enabled`, with the same limits as on create. `clientId`, the secret, and
`developerId` are **immutable** here (unknown/immutable keys are ignored). The
_effective_ configuration (request value or persisted value) is re-validated:
grant/response-type consistency, a redirect URI for user-involving grants, and
the realm scope cap when `scopes` is changed. `client_credentials` cannot be
added to a client that holds a scope or an audience an administrator gave it,
and a client moved onto a secret method, or off one, keeps none of its secrets:
make a new one with `POST /api/clients/{id}/regenerate-secret`.

`enabled` is the owner's switch and may be set either way. It does not lift an
operator's suspension: `suspended` cannot be written here, and a suspended
client stays refused after `"enabled": true` until the operator lifts it.

**`200 OK`** — the updated client (safe fields, no secret).
Errors: `400` (validation / inconsistent config / disallowed scope / missing
redirect for a user-involving grant), `401`, `404`.

### `DELETE /api/clients/{id}`

Delete a client. After deletion the client can no longer authenticate at the
token endpoint and cannot start new authorization flows. Note: already-issued
**access tokens are stateless JWTs** and remain valid until they expire;
short access-token lifetimes bound this window.

**`204 No Content`**. Errors: `401`; `404` (not found or not owned).

### `POST /api/clients/{id}/regenerate-secret`

Issue a new `clientSecret` and retire the client's other secrets at once, as
this route always did; a body of `{ "retireOlder": false }` keeps the current
one working beside it until it is retired (#606).
**The new plaintext secret is returned in this response only.**

**`200 OK`** (`Cache-Control: no-store`) — the client (safe fields) plus a
`clientSecret` string. Errors: `400` (public client — no secret to rotate),
`401`, `404`, `409` (two secrets held, the body keeps them), `429` (rate limited —
argon2id, same per-IP budget as create).

Clients may also be obtained outside this API: via **CIMD**, the mechanism
MCP Authorization 2026-07-28 says to prefer; via
[Dynamic Client Registration](/integrate/oauth-flow/#dynamic-client-registration-rfc-7591)
(`POST /oauth/register`), which that revision deprecates but QAuth still
supports; or via the `seed-oauth-clients` script.

---

## API keys (`/api/clients/{clientId}/api-keys`)

Static, long-lived developer API keys scoped to one of the developer's own
OAuth clients — an alternative to `client_credentials` for **development-only**
use. Same Bearer developer authentication and ownership/404 rules as client
management, above.

> **Environment-gated (ADR-008 §6).** Minting a key is permitted only while the
> client resolves to a **development** environment; a staging/production (or
> unset-environment) client is refused with `403`. Use the OAuth
> `client_credentials` grant instead for anything beyond local development.

### `POST /api/clients/{clientId}/api-keys`

Mint a static API key for the client.

**Request** (`application/json`): `{ "name": "..." }` (1–255 chars).

**`201 Created`**

```json
{
  "id": "...",
  "clientId": "...",
  "name": "local dev",
  "prefix": "...",
  "last4": "...",
  "createdAt": 1750000000000,
  "lastUsedAt": null,
  "revokedAt": null,
  "key": "...(plaintext, shown once)"
}
```

Errors: `400`, `401`, `403` (client not in a development environment, or it
holds 100 keys that work already), `404`.

### `GET /api/clients/{clientId}/api-keys`

List the client's API keys — masked fields only (`prefix` + `last4`, never the
key or its hash). Includes revoked keys (`revokedAt` set). At most 500 keys:
every key that works, and the newest revoked ones; the developer API pages
through them all.

**`200 OK`**: `{ "apiKeys": [ { "id": "...", "clientId": "...", "name": "...", "prefix": "...", "last4": "...", "createdAt": 0, "lastUsedAt": null, "revokedAt": null } ] }`

Errors: `401`, `404`.

### `DELETE /api/clients/{clientId}/api-keys/{keyId}`

Revoke one API key. Idempotent soft-delete — the row is retained with
`revokedAt` set, and a revoked key never authenticates again.

**`200 OK`** — the revoked key (masked fields, `revokedAt` set).
Errors: `401`, `404` (client or key not found / not owned).

---

## Wallet federation transport (`/oid4vp/request/{handle}`, `/oid4vp/response`)

**Flag-gated, off by default.** `POST /oid4vp/response` is registered only when
`WALLET_FEDERATION_ENABLED=true` **and** a `VerifierProfile` is configured for
the deployment; both default off, and with either missing the route does not
exist (404) or fails closed. See the [Status page](/reference/status/) for
where wallet federation stands overall.

**Even when enabled, this endpoint is transport only.** It is the OID4VP 1.0
`direct_post` Response Endpoint: it structurally parses and correlates a
wallet's Authorization Response (`vp_token` + `state`, or `error` + `state`)
against a single-use presentation request. **It performs no signature,
credential, or issuer validation, and authenticates no user.**

**Request** (form-urlencoded): `state` (required), `vp_token`, `error`,
`error_description`.

**`200 OK`** — a transport-level acknowledgement: a JSON object, sent
`Cache-Control: no-store` (OID4VP 1.0 §8.2). For a **cross-device** request
the object is empty, `{}`, and the wallet is not required to do anything
further. For a request the user started as **same-device**, and for every account-link
request (linking is same-device only), it is
`{ "redirect_uri": "https://<issuer>/interaction/v1-rc.0/wallet/return?response_code=<43 base64url chars>" }`
— an absolute URI under the issuer carrying a fresh, single-use Response Code,
which the wallet MUST redirect the user agent to (HAIP 1.0 §5.1); it is returned
on the accepted path and on a wallet-reported error alike. Either way the
acknowledgement confirms only that the response was well-formed and correlated.
It does **not** assert that any credential was verified or any user
authenticated — whoever follows the `redirect_uri` must also hold the browser
binder of the flow the code names, and the return route decides that, not this
body. Cross-device (QR) flows are unchanged by #405.

### `GET /oid4vp/request/{handle}`

**Flag-gated on the same variable, and registered only alongside the endpoint
above.** This is the JAR Request Object Endpoint (RFC 9101 §5.2.2, HAIP 1.0
§5.1): under a `VerifierProfile` that mandates signed Authorization Requests,
the wallet invocation URI carries a `request_uri` pointing here instead of the
request parameters inline, and the wallet fetches the signed request object from
it (#377).

**`200 OK`** — the compact JWS, served as `application/oauth-authz-req+jwt` with
`Cache-Control: no-store`. Its `x5c` header carries the Verifier's leaf
certificate and any intermediates, with the trust anchor excluded; `client_id`
is the base64url SHA-256 of that leaf.

**It consumes nothing and writes nothing.** The request `state` is not redeemed
here — a wallet may legitimately retry the fetch — so single use stays enforced
where it belongs, at `POST /oid4vp/response`. An unknown, expired or malformed
handle all produce the **same** bare `404`, so the endpoint is not an oracle for
which requests exist.

---

## See also

- [OAuth 2.1 Flow](/integrate/oauth-flow/) — worked flows with `curl`.
- [Hosted UI](/integrate/hosted-ui/) — the login, consent, and resume screens.
- [Agent Authorization](/integrate/agent-authorization/) — the agent-native layer
  (`is_agent`, Token Exchange, scope modes, step-up, audit).
- [Code Examples](/integrate/code-examples/) — runnable Node/TS and browser clients.
- [MCP Quickstart](/integrate/mcp-quickstart/) — protect an MCP server end-to-end.
- [`@qauth-labs/resource-guard`](https://github.com/qauth-labs/qauth/blob/main/libs/sdk/resource-guard/README.md) — the
  resource-server SDK that validates the tokens these endpoints issue.
