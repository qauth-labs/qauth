---
title: OAuth 2.1 Flow
description: QAuth's OAuth 2.1 / OIDC endpoints with copy-paste curl for every step, to implement a client by hand.
sidebar:
  order: 2
lastVerified: '2026-12-23'
---

This page documents QAuth's OAuth 2.1 / OIDC endpoints with copy-paste `curl`
for every step, so you can implement a client by hand. If your goal is to wire
QAuth to an **MCP server**, start with the [MCP Quickstart](/integrate/mcp-quickstart/) —
this page is the lower-level reference it builds on.

**Conventions used below**

- Base URL / issuer: `http://localhost:3000` (your `JWT_ISSUER`).
- Tokens are **EdDSA (Ed25519)** signed JWTs; verify them against
  `GET /.well-known/jwks.json`.
- PKCE is **required** and only `S256` is supported.
- Request bodies to `/oauth/token` and `/oauth/introspect` are
  `application/x-www-form-urlencoded` (RFC 6749 §3.2, RFC 7662 §2.1).

Standards: RFC 6749 (OAuth 2.0) · OAuth 2.1 draft · RFC 7636 (PKCE) · RFC 8707
(Resource Indicators) · RFC 7662 (Introspection) · RFC 8414 (AS Metadata) ·
OIDC Core / Discovery 1.0 · RFC 9700 (OAuth 2.0 Security BCP).

---

## Endpoints at a glance

| Endpoint                                  | Method | Purpose                                      |
| ----------------------------------------- | ------ | -------------------------------------------- |
| `/.well-known/oauth-authorization-server` | GET    | AS metadata (RFC 8414)                       |
| `/.well-known/openid-configuration`       | GET    | OIDC discovery (superset)                    |
| `/.well-known/jwks.json`                  | GET    | Public signing keys (RFC 7517)               |
| `/oauth/authorize`                        | GET    | Start `authorization_code` + PKCE (browser)  |
| `/oauth/token`                            | POST   | Exchange code / refresh / client credentials |
| `/oauth/device_authorization`             | POST   | Start the device grant (RFC 8628)            |
| `/oauth/introspect`                       | POST   | Token introspection (RFC 7662)               |
| `/oauth/userinfo`                         | GET    | OIDC UserInfo (Bearer)                       |
| `/oauth/register`                         | POST   | Dynamic Client Registration (RFC 7591, open) |
| `/oauth/revoke`                           | POST   | Token revocation (RFC 7009)                  |
| `/oauth/end-session`                      | GET    | RP-initiated logout (browser)                |

Discover these programmatically instead of hard-coding paths:

```bash
curl -s http://localhost:3000/.well-known/oauth-authorization-server | jq
```

---

## Grant types

| Grant                                             | Subject (`sub`) | Refresh token?                           | Use case                                                |
| ------------------------------------------------- | --------------- | ---------------------------------------- | ------------------------------------------------------- |
| `authorization_code` (+ PKCE)                     | the end user    | `refresh_token` grant + stored consent ¹ | Apps acting **on behalf of a user**                     |
| `refresh_token`                                   | the end user    | yes (rotated)                            | Renew an access token without re-prompting              |
| `client_credentials`                              | the `client_id` | no (RFC 6749 §4.4.3)                     | **Machine-to-machine**, no user                         |
| `urn:ietf:params:oauth:grant-type:token-exchange` | the end user    | no                                       | **Agent delegation** on behalf of a user (RFC 8693)     |
| `urn:ietf:params:oauth:grant-type:jwt-bearer`     | the end user    | no                                       | **ID-JAG** — enterprise-managed authorization (ADR-011) |
| `urn:ietf:params:oauth:grant-type:device_code`    | the end user    | `refresh_token` grant + stored consent ¹ | A **device** with no browser or keyboard (RFC 8628)     |

¹ Only to a client whose `grant_types` list `refresh_token`, and only under
a stored consent that covers the grant (see the
[token response](#3-exchange-the-code-for-tokens)).

`response_type` is `code` only. There is no implicit or password grant
(removed in OAuth 2.1).

The `jwt-bearer` grant is **off by default** (`ID_JAG_ENABLED=false`) and is
advertised in `grant_types_supported` only while it is on **and**
`ID_JAG_TRUSTED_ISSUERS` is not empty. With the flag off the token endpoint
answers `unsupported_grant_type`, and with an empty allowlist it rejects every
assertion, so advertising the grant would be a false capability claim. See [ID-JAG](#id-jag--enterprise-managed-authorization-adr-011).

---

## Authorization Code + PKCE (user context)

### 0. Prerequisites — a client

You need a registered client with the `authorization_code` grant, a registered
`redirect_uri`, and the scopes you want in its allowlist. A **public** client
(SPA / native / CLI) uses `token_endpoint_auth_method: none` and authenticates
purely with PKCE — no secret. Register one with
[Dynamic Client Registration](#dynamic-client-registration-rfc-7591):

```bash
curl -s -X POST http://localhost:3000/oauth/register \
  -H 'Content-Type: application/json' \
  -d '{
    "client_name": "My App",
    "grant_types": ["authorization_code", "refresh_token"],
    "response_types": ["code"],
    "redirect_uris": ["http://localhost:5173/callback"],
    "token_endpoint_auth_method": "none"
  }' | jq
# → { "client_id": "…", "token_endpoint_auth_method": "none", … }
```

> **Scopes are deny-by-default.** The authorize endpoint only grants scopes that
> are in the client's allowlist. DCR-registered clients are capped to the realm
> allowlist, which `DEFAULT_DYNAMIC_REGISTRATION_SCOPES` seeds when the realm is
> created; set that env var before the first boot to include any non-OIDC scopes
> (e.g. `mcp:read`) you intend to request. An existing realm keeps its own list.

### 1. Generate a PKCE verifier and challenge (RFC 7636)

```bash
# code_verifier: 43–128 chars from [A-Za-z0-9._~-]
code_verifier=$(openssl rand -base64 96 | tr -d '\n=+/' | cut -c1-64)

# code_challenge = BASE64URL(SHA256(code_verifier))
code_challenge=$(printf '%s' "$code_verifier" \
  | openssl dgst -binary -sha256 \
  | openssl base64 | tr '+/' '-_' | tr -d '=\n')

echo "verifier=$code_verifier"
echo "challenge=$code_challenge"
```

Keep `code_verifier` secret and in memory; you'll send it at the token step.

### 2. Redirect the user to `/oauth/authorize`

Open this URL **in a browser** (the user authenticates and consents at QAuth):

```
http://localhost:3000/oauth/authorize
  ?response_type=code
  &client_id=YOUR_CLIENT_ID
  &redirect_uri=http://localhost:5173/callback
  &code_challenge=CODE_CHALLENGE
  &code_challenge_method=S256
  &scope=openid%20profile%20email
  &state=RANDOM_OPAQUE_VALUE
  &resource=http://localhost:8088
```

| Parameter               | Required    | Notes                                                                                                                                                                                                                                                     |
| ----------------------- | ----------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `response_type`         | yes         | Must be `code`.                                                                                                                                                                                                                                           |
| `client_id`             | yes         | Your client. At most 2048 printable ASCII characters.                                                                                                                                                                                                     |
| `redirect_uri`          | yes         | Must match a registered URI — see below.                                                                                                                                                                                                                  |
| `code_challenge`        | yes         | From step 1.                                                                                                                                                                                                                                              |
| `code_challenge_method` | yes         | Must be `S256`.                                                                                                                                                                                                                                           |
| `scope`                 | no          | Space-separated; filtered to the client's allowlist, or for a registered resource's scope, to that resource. See below.                                                                                                                                   |
| `state`                 | recommended | Opaque CSRF value; echoed back verbatim.                                                                                                                                                                                                                  |
| `nonce`                 | OIDC        | Bound into the ID token when issued.                                                                                                                                                                                                                      |
| `resource`              | no          | RFC 8707 target(s); binds the token `aud`. Repeat for multiple, up to 10.                                                                                                                                                                                 |
| `login_hint`            | no          | At most 254 bytes in UTF-8; picks one of the accounts signed in on the browser, or pre-fills an interaction's sign-in. See below.                                                                                                                         |
| `id_token_hint`         | no          | An ID token QAuth issued to your client; picks the account it names among those signed in on the browser. See below.                                                                                                                                      |
| `ui_locales`            | no          | Space-separated BCP 47 tags, preferred first, at most 255 characters; picks the language of a registered resource's consent texts.                                                                                                                        |
| `prompt`                | no          | `none`, `login`, `consent`, `select_account`, or `create` to register. See below.                                                                                                                                                                         |
| `qauth_upstream`        | no          | An upstream provider's type; starts the sign-in there. See below.                                                                                                                                                                                         |
| `qauth_link`            | no          | An upstream provider's type; links an account of it. See below.                                                                                                                                                                                           |
| `authorization_details` | no          | What an agent type asks to do (RFC 9396), while the Authority Tree is on; ignored otherwise. See [Agent Authorization](/integrate/agent-authorization/#say-what-the-agent-is-going-to-do).                                                                |
| `qauth_binding_code`    | no          | 1 to 8 characters of `A-Z` and `0-9` that an agent type's session shows too, for the person to compare, while the Authority Tree is on; ignored otherwise. See [Agent Authorization](/integrate/agent-authorization/#what-the-person-sees-of-your-agent). |
| `agent_id`              | no          | The handle or the id of an agent of the person's own, which an agent type's grant is then for, while the Authority Tree is on; ignored otherwise. See [Agent Authorization](/integrate/agent-authorization/#name-the-persons-own-agent).                  |
| `qauth_action`          | no          | `setup_passkey` asks the person to add a passkey, `link_wallet` to link a wallet. See below.                                                                                                                                                              |

#### Several accounts on one browser

One browser may be signed in to up to five accounts of a realm at once
(ADR-019 Decision 3, #548), each with its own session, `sid` and sign-out,
all in the one session cookie. A sign-in adds its account and makes it the
one the browser acts as; signing in again to an account the browser holds
ends that account's older session, and a sixth account ends the least
recently used session (`browser_limit`). Each ended session tells its apps by
[back-channel logout](#back-channel-logout).

The authorization endpoint first decides which account a request is for:

| The request                                                      | With the browser's accounts                                             |
| ---------------------------------------------------------------- | ----------------------------------------------------------------------- |
| `prompt=select_account`                                          | the person chooses, or signs in to another account; never a silent code |
| `prompt=none`, no account                                        | `login_required`                                                        |
| `prompt=none`, one account, or a hint that names a signed-in one | that account                                                            |
| `prompt=none`, several accounts and no hint                      | `account_selection_required`                                            |
| `prompt=none`, a hint that names no signed-in account            | `login_required`                                                        |
| `prompt=login`                                                   | a new sign-in to the account the request is for; the others stay        |
| no `prompt`, several accounts                                    | the one a hint names, else the one the browser acts as                  |
| no `prompt`, a hint that names no signed-in account              | a sign-in                                                               |

`login_hint` names an account by the identifier it signed in with, such as
its email address, or by its `sub`; `id_token_hint` is an ID token QAuth
issued to your client, verified with the realm's keys and accepted expired,
and names its `sub`. When both are sent, `id_token_hint` decides. A hint only
picks among the accounts this browser is already signed in to: it never
signs anyone in, and an `id_token_hint` that does not verify, or was issued
to another client, names no signed-in account. When the person signs in to
another account than the one a valid `id_token_hint` names, your client gets
`login_required` and no code; to go on with that account, ask again without the
hint. `prompt=create` reads no hint. `max_age` applies to the
account chosen. The errors go to the `redirect_uri` with `state` and `iss`,
as any authorization error does. Under `prompt=none`, a `login_hint` whose
account needs a sign-in, a consent or another interaction gets the same
`login_required` as one that names no signed-in account, so a guess tells a
client nothing about the browser's accounts. For the same reason, a request your
client may not make (an agent scope above its cap, a QAuth API audience it does
not list) is refused before QAuth reads the browser's accounts, and a request
whose consent screen cannot be shown ends on a page of QAuth, with a link back to
your `redirect_uri`. The account a request goes on
with becomes the one the browser acts as once a code is issued for it, or the
consent page shows it: a request answered with an error leaves the browser
as it was.

`prompt=select_account` shows the account chooser, even when the browser
holds a single account. It lists the
accounts this browser is signed in to, one or several; the person picks one,
whose session the request goes on with and no password is asked, or chooses
"Use another account" to sign in to another. "Sign out of this account"
beside each one ends that account's session in this browser alone, and the
list comes back with the others. A browser with no account, or with none left,
goes straight to the sign-in. The list needs JavaScript; without it the page
offers "Use another account" alone. Discovery's `prompt_values_supported` lists
`select_account`. A ceremony app of your own must show the
[`select_account` step](/reference/interaction-api/#select_account).

#### Scopes of a registered resource

A realm may register a protected resource, such as an MCP server: its
resource indicator, the scopes it defines with their consent texts, and the
clients that may ask for them, every client of the realm or a list
([Registering a protected resource's scopes](/operate/docker/#registering-a-protected-resources-scopes)).
A scope a registered resource defines is granted only when the request names
that resource in `resource`, and then to any client the resource is open to,
a CIMD or a dynamically registered client included, whatever the client's own
`scopes` hold. The user still consents, and the consent screen shows the
resource's own text for the scope, in the first `ui_locales` tag the resource
has a text for, English otherwise; a first-party client's administrative
consent does not cover the scope unless its own allowlist holds it. Asked for
without its resource, with another resource, or by a client the resource is
not open to, the scope is dropped like any scope outside the allowlist. A
request that names several resources gets it only when each of them is
registered, defines it and is open to the client. So a token's `aud` and the
resource scopes it carries always agree. The token endpoint applies the rule
again at the code's redemption and on every refresh: a `resource` that
narrows the audience drops the scopes of the resources it leaves out, and a
resource closed to the client since drops its own. Every other scope keeps the
client's allowlist as its ceiling.

`redirect_uri` and each `resource` are absolute URIs of at most 2048
characters, written in ASCII as RFC 3986 requires: an internationalised host in
its `xn--` form, any other non-ASCII character percent-encoded. A raw Unicode
character or a space is refused: with `400` in `redirect_uri`, and with
`invalid_request` at your `redirect_uri` in a `resource`
([Errors](#errors)).

#### Routing to an upstream provider

`qauth_upstream=<type>` names one of the realm's upstream identity providers,
such as `oidc_corp` for a generic OpenID Connect provider, a hidden one
included. When the request needs a sign-in, the browser goes straight to that
provider instead of the first sign-in step; after the provider's callback the
request goes on as any sign-in does, to the consent or the code. A value that
names no provider the realm has on is ignored, as the parameter is when no
sign-in is needed (a live session that satisfies the request, or
`prompt=none`). At most 64 characters; QAuth-defined, so other authorization
servers ignore it.

The tokens say where the sign-in finished
([#1176](https://github.com/qauth-labs/qauth/issues/1176)). A sign-in completed
with an upstream provider's proof puts that provider's type in the
`qauth_upstream` claim of the ID token and the access token, with the value
this parameter takes, and every refresh of the family keeps it. Routing alone
does not decide it: a live session from another sign-in serves the request
without going to the provider, and a person who cancels at the provider can
finish with a password. To require a provider, route to it with
`qauth_upstream=<type>`, then check that the ID token's `qauth_upstream` is
that type, and refuse the sign-in when it is missing or another. Add
`max_age=0` to make the request sign in again whatever session the browser
holds, so that it starts at the provider. The provider's sign-in adds no
`amr` value, and QAuth does not pass on the provider's own `amr`: a passkey
the account gives after it adds `["pop","mfa"]` beside the claim.

#### Linking an upstream account

`qauth_link=<type>` links an account of one of the realm's upstream identity
providers to the person's QAuth account (#670), as the account console's
"Link an account" does. The browser goes to that provider first. A hosted page
then says which account there it is, in a short form (`a…@gmail.com`, or `a…`
when the provider did not verify the address), and the
person signs in to their QAuth account again, under its MFA policy, whatever
session the browser already has: a session never links an account on its own
(NIST SP 800-63C-4 §5.4). That sign-in takes the account's own factors, or
another of the realm's providers whose identity the account already holds,
never the provider being linked (#1080). The identity joins the account
that sign-in proved, and the request goes on to the consent or the code as
after any sign-in. An identity another account already holds is refused on a
QAuth page, as is a second identity of the same provider; nothing reaches your
`redirect_uri` then.

The parameter is honoured only for a client the operator flagged first-party
(ADR-017 Decision 2), and only for a provider the realm has on, hidden or not; otherwise it is
ignored. It takes precedence over `qauth_upstream`. At most 64 characters;
QAuth-defined. The account API lists the linked accounts and unlinks one
([`/account/v1-rc.1/linked-accounts`](/integrate/api-reference/#get-accountv1-rc1linked-accounts)).

#### Adding a passkey: `qauth_action=setup_passkey`

`qauth_action=setup_passkey` asks the person to add a passkey to their account
(#1108), the `setup_passkey` required action of ADR-020 §1. A passkey belongs to
the realm's host, so an account console on another host cannot create one
itself: it sends the person here instead. The person signs in again, with the
account's strongest factor, whatever session the browser already has. Then the
hosted pages ask for a passkey, which the browser creates on the realm's own
origin, and the request goes on to the consent or the code as after any
sign-in. Nobody registers in such a request.

The person may decline the passkey, and an account whose address was never
verified binds none, so the code comes back either way: read the account's
passkeys with the account API
([`/account/v1-rc.1/passkeys`](/integrate/api-reference/#get-accountv1-rc1passkeys))
to learn whether one was added. The request is refused, by a redirect to your
`redirect_uri` with `state` and `iss`, when:

| Cause                                                                                    | `error`               |
| ---------------------------------------------------------------------------------------- | --------------------- |
| the request also carries `prompt=create` or `qauth_link`                                 | `invalid_request`     |
| your client's `audience` does not list the account API (`urn:qauth:aud:account:v1-rc.1`) | `unauthorized_client` |
| passkeys are off (`WEBAUTHN_ENABLED`)                                                    | `invalid_request`     |
| `prompt=none`: a set-up always signs the person in                                       | `login_required`      |

Only an operator gives a client the account API's audience. Any other value of
the parameter is refused the same way, with `invalid_request`. QAuth-defined, so other
authorization servers ignore it. [Account API from a backend](/integrate/account-api-backend/#adding-a-passkey)
shows the request a console sends.

#### Linking a wallet: `qauth_action=link_wallet`

`qauth_action=link_wallet` asks the person to link a wallet to their account
(#1507), so that they can sign in with it. The person signs in again, with the
account's strongest factor, whatever session the browser already has. Then the
hosted pages run the [wallet link](/integrate/wallet-login/#account-linking-238)
on the realm's own origin, for a wallet on the same device alone: the person
confirms the credential the wallet sent before it is linked. The request then goes
on to the consent or the code as after any sign-in.

The code comes back whether or not a wallet was linked: one that was refused, or
that another account already has, is said on the hosted page, which then goes
on. Read the account's wallets with the account API
([`/account/v1-rc.1/wallets`](/integrate/api-reference/#get-accountv1-rc1wallets))
to learn what happened. A person who cancels sends `access_denied`.

The request is refused as one with `setup_passkey` is, by the table above, with
wallet sign-in in the place of passkeys: while the realm cannot serve it
(`WALLET_FEDERATION_ENABLED` and the
[wallet settings](/integrate/wallet-login/#fail-closed-gating)), the
request gets `invalid_request`. An account with no password links no wallet.

#### Registration: `prompt=create`

`prompt=create` ([OpenID Connect Prompt Create 1.0](https://openid.net/specs/openid-connect-prompt-create-1_0.html))
sends the person to register a new password account instead of signing in.
Discovery lists `create` in `prompt_values_supported` only while the realm
allows sign-up. The request is refused, by a redirect to your `redirect_uri`
with `state` and `iss`, when:

| Cause                                                         | `error`               |
| ------------------------------------------------------------- | --------------------- |
| `scope` does not hold `openid`                                | `invalid_request`     |
| the realm does not allow sign-up                              | `invalid_request`     |
| your client's `hosted_flows` do not name `register`           | `unauthorized_client` |
| the request carries `max_age`: a registration signs nobody in | `invalid_request`     |

A client that registered itself gets these errors on a QAuth page instead of a
redirect, as it gets every error before a sign-in. Which clients may register,
and how the realm turns sign-up on, is the operator's choice:
[Clients that may start a registration](/operate/docker/#clients-that-may-start-a-registration-hosted_flows).

The registration asks for the address first, then for an 8-digit code mailed
to it, then for a new password that meets the realm's password policy. The
screens are the same whether or not an account already holds the address:
only the mail differs, and an address that has an account gets help to sign in
to it instead. The account is created once the code and the password pass. The
consent screen follows as for a sign-in, and the client gets its code.

An [unclaimed account](/operate/accounts/#unclaimed-accounts) does not keep
its address: an account its own password created, whose address nobody ever
proved. The right code ends it, and the registration goes on as for a new
address: once the new password passes, the old account is ended and the person
gets a new account with a new `sub`, never linked to the old one. A client that
signed the old account in gets a back-channel logout for its `sub`, if it
registered a back-channel logout URI. Its refresh tokens stop working, and so
does every check QAuth makes (introspection, userinfo); an access token a
resource server validates locally stays valid until it expires
([#641](https://github.com/qauth-labs/qauth/issues/641)).

A registration is not a sign-in: QAuth starts no browser session, and the ID
token carries no `auth_time` and no `amr`. A request for a dangerous scope asks
the person to sign in first. A browser that is already signed in can still
register a new account, and its session stays as it was. `qauth_upstream` and
`qauth_link` are ignored with `prompt=create`.

#### Password reset

The password step of a sign-in offers a reset beside the password, to every client the realm serves.
It asks for an 8-digit code mailed to the address, then for a new password that
meets the realm's password policy. The screens are the same for every address:
only an account with a password and a verified address gets the code, and so
does an [unclaimed account](/operate/accounts/#unclaimed-accounts), whose
address was never proved. A disabled account gets no mail and no change. The
right code never resets an unclaimed account: it ends the account, and the
reset goes on as the registration of a new address, with a new password, a new
`sub` and no link to the old account, whether or not the realm allows sign-up
([#641](https://github.com/qauth-labs/qauth/issues/641)). An account that also
holds a passkey or another
authenticator must prove it before the new password.

A reset ends everything the old password opened: every refresh token of the
user is revoked, every authorization code not yet exchanged is invalidated,
every browser session and every sign-in in progress that began before it is
ended, and the owner is mailed that the password changed. A session that began
within a second after the reset is ended too: that margin covers the clocks of
two server nodes.
Like a registration, a reset is not a sign-in: QAuth starts no browser
session, and the ID token carries no `auth_time` and no `amr`. A request that
asks for a fresh sign-in, with `prompt=login` or `max_age`, offers no reset.

#### Redirect URI matching

`redirect_uri` is compared with the client's registered set (or, for a
[CIMD](/integrate/mcp-quickstart/) client, the document's `redirect_uris`) by
**exact string** — no wildcards, no prefix matching, no normalisation
(RFC 9700 §2.1). There is one exception, required by RFC 8252 §7.3 for native
apps: a **loopback** redirect may carry **any port**.

- Loopback means the `http` scheme and a host of `127.0.0.0/8`, `[::1]` or
  `localhost`. A native / CLI client can register `http://127.0.0.1/callback`
  (no port) and call back on whatever port the OS gave its listener, e.g.
  `redirect_uri=http://127.0.0.1:53817/callback`.
- Only the port may differ. Scheme, host, path and query must still match
  byte for byte, and the host literals are not interchangeable
  (`localhost` ≠ `127.0.0.1` ≠ `[::1]`) — register each one you use.
- `localhost` is accepted because real clients (Claude Code among them) use
  it, but RFC 8252 §8.3 recommends the IP literal: prefer `127.0.0.1` or
  `[::1]` for clients you write.
- `https` and custom-scheme redirects, reverse-domain or listed in
  `REDIRECT_URI_CUSTOM_SCHEMES`, always need an exact match, port included.
- QAuth redirects to the port you **requested** and binds the code to that
  exact URI, so the token request must repeat it verbatim — port included
  (RFC 6749 §4.1.3).
- PKCE (mandatory for every client) is what keeps another listener on the
  same host from redeeming an intercepted code (RFC 8252 §8.1).

QAuth flow: if there's no active session it shows the **login** page; then a
**consent** screen for the requested scopes, naming each requested `resource`
as the audience (skipped if a prior consent already covers those scopes for
every requested `resource`, but
[never for some clients](/integrate/hosted-ui/#a-stored-consent-that-does-not-skip-the-screen),
among them a public client on a loopback redirect URI, as here). See [Hosted UI](/integrate/hosted-ui/) for the
screens and how the browser moves through them. On approval it redirects:

```
http://localhost:5173/callback?code=AUTH_CODE&state=RANDOM_OPAQUE_VALUE
```

Verify `state` matches what you sent before proceeding.

### 3. Exchange the code for tokens

```bash
curl -s -X POST http://localhost:3000/oauth/token \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d grant_type=authorization_code \
  -d code=AUTH_CODE \
  -d redirect_uri=http://localhost:5173/callback \
  -d client_id=YOUR_CLIENT_ID \
  -d code_verifier=$code_verifier \
  -d resource=http://localhost:8088 | jq
```

```json
{
  "access_token": "eyJ…",
  "refresh_token": "a1b2…(64 hex)",
  "id_token": "eyJ…", // present because the request above granted `openid`
  "expires_in": 900,
  "token_type": "Bearer",
  "scope": "openid profile email"
}
```

`id_token` is present **only** when the granted scope includes `openid` on the
`authorization_code` path (OIDC Core §3.1.3.3) — as in this example. Drop `openid`
from `scope` and the member is absent entirely.

Notes:

- **Confidential** clients additionally authenticate, either with HTTP Basic
  (`-u "CLIENT_ID:CLIENT_SECRET"`, `client_secret_basic`) or by adding
  `-d client_secret=…` (`client_secret_post`). Public clients send neither.
- The authorization code is single-use and short-lived; the same
  `redirect_uri` (exactly as sent to `/oauth/authorize`, loopback port
  included) and a PKCE-matching `code_verifier` are mandatory. A missing
  `redirect_uri` is `invalid_grant`, like a different one, with the
  `error_description` `redirect_uri is required for this code`: QAuth keeps
  RFC 6749's rule for codes from a browser redirect, although OAuth 2.1 drops
  the parameter. The code is not spent, so send the request again with it.
- **Redeem a code once.** A second redemption is refused with `invalid_grant`
  and, when it is otherwise a valid request (your client, the same
  `redirect_uri`, the right `code_verifier`, DPoP key and `resource`), revokes
  every token the first one led to (OAuth 2.1 §4.1.3): the refresh tokens of
  its family, and every access token issued from the code or in that family,
  which userinfo, introspection and token exchange then refuse. QAuth cannot
  tell a retry from an attacker who copied the code. So do not retry a token
  request that may have reached the server; send the user through
  `/oauth/authorize` again instead. A code is recognised as spent until the
  hourly purge deletes it, some time after its five-minute lifetime.
- `resource` here must be a **subset** of the resource set bound at authorize
  time, or you get `invalid_target`. Omit it to inherit the code's binding.
- **`refresh_token` is present only when your client's `grant_types` list
  `refresh_token` and the user has a stored consent** for your client that
  covers the granted scopes at every `resource` the token is bound to — the
  row they can review and revoke in the account console. A client registered for
  `authorization_code` alone gets no refresh token, however its consent was
  given: the `refresh_token` grant would refuse it with `unauthorized_client`.
  A consent remembered for one resource server does not cover another. One
  consent remembers at most 100 resources, and about 64 KiB of them; past that
  it forgets others, and the user is asked again when you next name one. If they
  untick **Remember this decision** on the consent screen, the approval is
  one-time: the member is absent, and you send them through `/oauth/authorize`
  again once the access token expires. For an AI agent client (`is_agent`)
  that holds even under a consent stored before: an agent sees the consent
  screen on every request, and a code approved there with the box unticked
  gets no refresh token
  ([Hosted UI](/integrate/hosted-ui/#an-ai-agent-client)). Requesting
  `offline_access` does not change this either way: the grant, the consent
  and, for an agent, the remembered approval decide.
- **`id_token` is issued only for this grant** (`authorization_code`), and
  only when the granted scope includes `openid`. It is a separate,
  **client-audienced** EdDSA JWT (`aud` = your `client_id`, not the resource
  `aud` the access token carries) asserting the sign-in event — see
  [ID token claims](#id-token-claims-oidc) below. `client_credentials` has no
  end user and never carries one; `refresh_token` does **not** reissue one
  either (see [Refresh Token](#refresh-token-rotation)).
- **`access_token_pqc_signature`** sits beside `access_token` when the server
  signs hybrid (`HYBRID_SIGNING_ENABLED`, on by default since 0.2.11): the
  access token's detached ML-DSA signature, base64url without padding (ADR-022
  §3). Every grant's response carries it for a hybrid token; a classical token
  gets no such member. The `access_token` is the same compact JWS either way,
  and a client that does not know the member ignores it (RFC 6749 §5.1). Keep it
  with the token: you may send it to a resource server in the `PQC-Signature`
  header (next step). The ID token is classical and carries no such member.

### ID token claims (OIDC)

Beyond the standard `iss` / `sub` / `aud` / `exp` / `iat`, `id_token` carries
(all via `signIdToken`, `libs/server/jwt/src/lib/jwt-service.ts:180-230`):

| Claim            | Present when                                                                                                                                                                                                            |
| ---------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `nonce`          | The authorize request sent one (OIDC Core §3.1.3.6) — echoed back unmodified.                                                                                                                                           |
| `auth_time`      | A sign-in backs the code: the session's real authentication time, epoch seconds. Not after a registration or a reset, nor for a sign-in through an upstream provider that did not show when the person signed in there. |
| `amr`            | A sign-in backs the code and stored its methods: RFC 8176 values, `["pwd"]` for a password. Not after a registration or a reset, nor for a session from before QAuth stored them.                                       |
| `qauth_upstream` | The sign-in that backs the code completed with an upstream provider's proof: that provider's type, as `qauth_upstream` routes to it (`oidc_corp`). Absent for every other sign-in.                                      |
| `sid`            | A browser session backs the code: its session id, the value the session cookie names.                                                                                                                                   |
| `name`           | The granted scope includes `profile` **and** the account has a [display name](#the-name-claim).                                                                                                                         |
| `email`          | The granted scope includes `email` **and** a verified email attribute exists, in a form QAuth [releases](#which-addresses-email-carries).                                                                               |
| `email_verified` | Same condition as `email`; always `true` when present.                                                                                                                                                                  |

`sid` names the browser session the user signed in with on the auth server, and
is what back-channel logout will name when that session ends (ADR-019 Decisions
3 and 4). After a registration or a password reset nobody signed in, but the ID
token still has a `sid`: it names a logout-only session that no browser holds
and that signs nobody in (ADR-017, amended 2026-11-15). "Sign out everywhere", a
later reset, disabling the account and RP-initiated logout with that ID token
end it, and back-channel logout names it, so your app's session from the sign-up
ends with the account's other sessions. A sign-out spends the codes minted under
the session that are not yet redeemed. The access token, the introspection
response and the refresh token never carry `sid`, and discovery does not
advertise it yet.

`email`/`email_verified` share the same trust-ordered resolution the access
token and [UserInfo](#userinfo-oidc) use, so all three never disagree within
one issuance. `name` follows the rule UserInfo applies (OIDC Core §5.4), so a
client that asks only for `openid` gets no `name` from either.

#### Which addresses `email` carries

QAuth releases only a well-formed address. Before the `@` it has ASCII letters,
digits and the characters `.`, `_`, `'`, `+` and `-`; after it stands a domain
name in ASCII whose last part is letters only, such as `example.com`. An upstream
provider may send an address outside this rule, for example `jürgen@example.com`.
QAuth keeps it on the account as the provider sent it, but releases neither
`email` nor `email_verified`: not in the ID token, not in the access token and not
in [UserInfo](#userinfo-oidc). No other address of the account takes its place. So
treat `email` as optional, and tell people apart by `iss` and `sub`.

#### The `name` claim

`name` is what a person is called. It is what the account holds in the `name`
field of the realm's [user profile](/integrate/hosted-ui/#the-display-name): the
person gives it when they sign up, or when the realm requires it and they have
none, and changes it in the account console. Until they give one, it is the first
and last name an admin or an import gave the account, joined with a space. An
account with neither has no `name` claim, so treat it as optional. A name a person
gives is one line of plain text in Unicode NFC, up to 100 characters unless the
realm set another limit; a first and last name may be longer. A person may write
any name there, so never decide from it who somebody is: that is `iss` and `sub`.

A changed name is in the next ID token and the next [UserInfo](#userinfo-oidc)
response. A refresh issues no ID token, so an app that keeps the name reads UserInfo
again, for example each time it refreshes.

A person's own change is also the event
[`user.profile_changed`](/reference/events/#userprofile_changed-v1-rc0), which the
realm's admin may send to a [webhook](/integrate/webhooks/). It names the account
(`subject.id`, the `sub`) and the fields that changed, never a value: when `fields`
holds `name`, read UserInfo with that user's access token. A webhook is the realm's,
not one app's: it gets the event for **every** account, whether or not the person
uses the app or shared their profile with it, with the address and browser the change
came from. Send it only to a receiver of the realm's operator, never to a third
party's app. An admin's change of the first or last name is in the realm's admin
events instead.

The **access token** follows the same `email` rule on every grant
(`authorization_code`, `refresh_token`, token exchange, `jwt-bearer`): it
carries `email`/`email_verified` only when its own `scope` includes `email`
and a verified address exists. A resource server that needs the address has
the client request `email`, which puts it on the consent screen. A refresh or
an exchange that narrows `email` out of the scope drops the claims, and
`client_credentials` never carries them.

The access token of the code flow also carries the ID token's `auth_time`,
`amr` and `qauth_upstream`, and every refresh of its family keeps them as they
were (RFC 9068 §2.2.1): they say when and how the user signed in, not when the
token was issued, so a resource server can require a recent sign-in, a given
method or a given upstream provider. A token with no `auth_time` says nothing of
when the user signed in: a resource server that requires a recent sign-in asks
for a new one. Discovery lists the three in
`claims_supported`. The tokens of the other grants carry none of them.

Every access token also carries the client's `client_name` beside its
`client_id`, so a resource server can name the app or agent to the person:
in a list of connected apps, or in a security mail. It is the name the
client **declared** when it registered (RFC 7591 §2), which QAuth did not
verify. Show it as declared, as QAuth's consent page does ("calls itself
Notes Agent"), and never as a verified identity: anyone can register a
client under any name. It is cleaned and cut to 64 characters as the
consent page shows it, and is absent for a client with no name left after
that.

### 4. Call a protected resource

```bash
curl -s http://localhost:8088/mcp/memory \
  -H "Authorization: Bearer ACCESS_TOKEN" | jq
```

A resource server (e.g. one using [`resource-guard`](https://github.com/qauth-labs/qauth/blob/main/libs/sdk/resource-guard/README.md))
verifies the signature against the JWKS and checks `iss`, `exp`, `aud`, and scope.
A DPoP-bound token (one carrying `cnf.jkt`) is sent as `Authorization: DPoP
<token>` with a fresh proof in the `DPoP` header. `resource-guard` accepts it
with its `dpop` option at `accept` or `required` (#667), once the proof
verifies under the token's key, and refuses it with `dpop` at `off`, the
default.

With a hybrid access token, the client may send the token's
`access_token_pqc_signature` beside it, in the `PQC-Signature` request header,
so the resource server need not fetch the signature itself. Its value is a
Structured Field Byte Sequence (RFC 9651): the signature's bytes in standard
base64 between colons, so re-encode the member's base64url first:

```bash
PQC_SIGNATURE=":$(node -e 'process.stdout.write(Buffer.from(process.argv[1], "base64url").toString("base64"))' "$ACCESS_TOKEN_PQC_SIGNATURE"):"
curl -s http://localhost:8088/mcp/memory \
  -H "Authorization: Bearer $ACCESS_TOKEN" \
  -H "PQC-Signature: $PQC_SIGNATURE" | jq
```

The field is about 4.4 KB (6.2 KB with ML-DSA-87). Send it only to a resource
server that accepts a header section that large, through every proxy on the
way, and only with the access token it signs; never put it in a cookie or a
URL. It is optional: a resource server without it fetches the signature by
reference or introspection. The
[PQC verifier guide](/operate/pqc-verifier-guide/#the-pqc-signature-request-header)
has the details.

### Caching the JWKS

Every token names the key that signed it in `kid` (a hybrid token names its
ML-DSA key in `pqc_kid` too). A realm's JWKS lists every key that signs or
may still verify: its active keys, a next key before it starts signing, and a
retired key until its retention ends. A relying party or resource server that
verifies tokens locally follows three rules:

- **Cache the JWKS for at most 5 minutes.** `/.well-known/jwks.json` answers
  `Cache-Control: public, max-age=300`.
- **Fetch it again when a token names a `kid` the cached set lacks, at most
  once a minute.** A token whose `kid` is still unknown after that fetch is
  refused, not retried.
- **Drop every key the JWKS no longer lists.** A key leaves the JWKS when its
  retention ends, or when it is retired as compromised; a token it signed must
  stop verifying then. A compromised key is not gone everywhere at once: QAuth's
  own servers refuse its tokens, and drop it from the JWKS and from signing,
  within 10 seconds of its
  [emergency retirement](/operate/keys/#emergency-retirement) (each node reads
  the `kid` denylist every 2 seconds, mostly through a shared cache that lives
  5, and from the database at least every 8; up to 13 seconds when the
  retiring host cannot write that cache, while the database answers each node
  within 5), and
  your JWKS cache adds its own lifetime before your verifier stops. A receiver
  of QAuth's security events can drop the key at once, on the
  [`key.emergency_retired`](/reference/ssf-events/) event.

Pick the key by `kid` and `alg` together, never by `kid` alone: the JWKS of a
realm with hybrid signing holds an `OKP` and an `AKP` key, and retired keys sit
beside active ones. `resource-guard` follows these rules by default: it
caches the JWKS for 5 minutes (`jwksCacheTtlMs`), fetches it again for an
unknown `kid` at most once a minute (`jwksUnknownKidCooldownMs`), and replaces
the whole cached set at each fetch. Given a stream with its `securityEvents`
option, it also takes the `key.emergency_retired` event and refuses the key's
tokens at once.

A rotation through QAuth's key store then changes nothing for users or relying
parties: the new key is in the JWKS before it signs, and the old one stays in it, and keeps verifying at
QAuth's own endpoints, until its retention ends
([The scheduled rotation](/operate/keys/#the-scheduled-rotation)). A signing key
replaced through its variable is not rotated: the new key is published only as
it starts signing, and the old key leaves the JWKS at once, so the tokens it
signed stop verifying
([Replacing a signing key](/operate/keys/#replacing-a-signing-key)).

---

## Refresh Token (rotation)

Renew an access token without re-prompting the user. QAuth **rotates** the
refresh token on every use and detects replay (RFC 9700 §2.2.2): reusing a
already-rotated token revokes the entire token family, and the access tokens
issued in it. That holds for as long
as the family has a live token: the hourly `purge-expired` job deletes a family
only once its newest token has expired, rotated tokens included.
One case is no replay: an AI agent in an Authority Tree may repeat a refresh
[whose answer was lost](/integrate/agent-authorization/#when-the-answer-of-a-refresh-is-lost)
within a minute, under the same DPoP key.

```bash
curl -s -X POST http://localhost:3000/oauth/token \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d grant_type=refresh_token \
  -d refresh_token=CURRENT_REFRESH_TOKEN \
  -d client_id=YOUR_CLIENT_ID | jq
```

- Only a client whose `grant_types` list `refresh_token` may refresh; any
  other gets `unauthorized_client`, and the code exchange gives it no
  refresh token in the first place.
- The response contains a **new** `refresh_token` — store it and discard the old.
- Each new refresh token is good for the realm's refresh token lifetime
  (`tokens.refreshTokenLifespanSeconds`, a week by default) from the refresh.
  When the realm sets `sso_max_lifespan`, the family also ends that long after
  it starts. A family starts at the code exchange, or at the redemption of a
  device code. A family started by a code exchange also ends no later than the
  user's browser session that the authorization ran in. No token of the family
  expires later, and a refresh at or after that point fails with `invalid_grant`
  and revokes the whole family. Send the user through `/oauth/authorize` again.
  A silent `prompt=none` authorization just before the session ends gives a
  family that ends with the session.
- A family an operator's **first-party client** started without a consent
  screen, under the administrative consent of ADR-017 Decision 9, is bound
  tighter (#958): it ends no later than the browser session it came from even
  when the realm sets no `sso_max_lifespan`, and a refresh fails with
  `invalid_grant` and revokes the whole family once that session has ended
  (signed out, ended in the account console, replaced by a new sign-in of the
  account in that browser, idle or past its end) or the client's first-party
  profile no longer holds; a silent `prompt=none` authorization then starts a
  new one. Its code gets no refresh token
  at all when the profile was removed before the exchange, the session has
  ended, or a scope is dangerous or a reserved admin scope (`qauth:admin:*`)
  ([A first-party client](/integrate/hosted-ui/#a-first-party-client)).
- A **browser-based client** gets no more time on a refresh, whatever the realm
  sets (RFC 10017 §6.3.2.3, OAuth 2.1 §9.3.2): for a public client with an
  `https` redirect URI, each new refresh token expires when the one it replaces
  does, so the whole family ends when its first token expires, a week after the
  code exchange by default. A refresh then fails with `invalid_grant`; send the
  user through `/oauth/authorize` again, silently with `prompt=none` while the
  browser session lasts. Confidential clients and native apps, whose every
  redirect URI is a loopback (`http://127.0.0.1/…`) or private-use scheme
  (`com.example.app:/…`) one, keep the expiry that slides with each refresh. A
  native app that calls back on a claimed `https` URI is treated as
  browser-based, since the server cannot tell that URI from a web page's.
- `scope` may be passed to **down-scope** only; requesting a scope not in the
  original set returns `invalid_scope`. Omit it to keep the original scopes.
- The refreshed scopes must still be allowed for the client. If a scope was
  removed from the client (or above its `max_agent_mode`) since the grant, the
  refresh fails with `invalid_scope` and the refresh token is left unspent:
  send a narrower `scope` to continue.
- `resource` may **narrow** the audience but never widen it beyond the set bound
  to the refresh token.
- Confidential clients authenticate as in step 3; public clients send only
  `client_id` (ownership is enforced by refresh-token binding).
- **No `id_token` is issued on refresh**, even when the original grant
  included `openid` — only the `authorization_code` grant mints one. If your
  client needs a fresh ID token, re-run the authorization flow.

---

## Client Credentials (machine-to-machine)

No user, no browser. The token's `sub` is the `client_id` and no refresh token
is issued.

```bash
curl -s -X POST http://localhost:3000/oauth/token \
  -u "CLIENT_ID:CLIENT_SECRET" \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d grant_type=client_credentials \
  -d scope=mcp:read \
  -d resource=http://localhost:8088 | jq
```

- The client must have the `client_credentials` grant and the requested scopes
  in its `scopes` allowlist. **At least one scope is required** (a scopeless
  machine token is rejected per RFC 9700).
- A client that also signs users in can have its `client_credentials` grant
  narrowed by the operator to the scopes it needs as itself
  (`client_credentials_scopes` in the seed manifest): a scope outside that list
  is refused with `invalid_scope` even though the client holds it, so the
  scopes its users grant it never reach a token that names no user. A client
  without the list may request any scope of `scopes`. Its owner cannot add the
  grant to a client that holds a scope or an audience an operator gave it; an
  administrator adds it, with the list. The exception is a CIMD client,
  whose document chose the grant: it gets no `client_credentials` token until
  the operator lists the scopes in its `cimd_clients` entry
  ([Tokens a CIMD client gets as itself](/operate/docker/#tokens-a-cimd-client-gets-as-itself)).
  See [SSF transmitter](/operate/ssf-transmitter/#register-a-receiver).
- `resource` must fall within the client's configured `audience` (or defaults to
  the `client_id`); it sets the token `aud`.
- An audience in the reserved `urn:qauth:aud:` namespace, such as the developer
  API's `urn:qauth:aud:developer:v1-rc.1`, is issued only to a client whose
  `audience` lists it, on every grant; any other client gets `invalid_target`.
  See [API conventions](/reference/api-conventions/#issuing-a-family-audience).
- Provision such clients with the seed script (it lets you set `scopes` and
  `audience` explicitly) — see the
  [MCP Quickstart, Option B](/integrate/mcp-quickstart/#option-b--verify-the-handshake-with-curl-no-browser).

---

## Device Authorization Grant (RFC 8628)

For a client on a device that has no browser, or no keyboard to type a
password with: a TV, a console, a CLI on a remote host. The device shows the
person a short code; the person enters it on their phone or computer, signs in
and approves; the device polls the token endpoint until they have.

> **The code entry needs a ceremony app.** The auth server runs it at
> `{issuer}/device` through the Interaction API's `device_code` and
> `device_confirm` steps, on the ceremony page `/ui/interaction/{id}`.
> The bundled ceremony app has a
> screen for both ([The device pages](/integrate/hosted-ui/#the-device-pages)),
> and the reference proxy routes to it; a ceremony app of your own renders
> the two steps itself.

The client needs the `urn:ietf:params:oauth:grant-type:device_code` grant: an
operator sets it through the admin API, a developer in the developer portal.
Public clients may hold it (RFC 8628 §3.1); dynamic registration and CIMD
documents cannot. A client that holds it with `refresh_token` needs no
redirect URI.

**1. Start a device authorization.** The client authenticates as at the token
endpoint; a public client sends its `client_id` alone.

```bash
curl -s -X POST http://localhost:3000/oauth/device_authorization \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d client_id=CLIENT_ID \
  -d scope='openid profile' | jq
```

```json
{
  "device_code": "GmRhmhcxhwAzkoEqiMEg_DnyEysNkuNhszIySk9eSAs",
  "user_code": "WDJB-MJHT",
  "verification_uri": "http://localhost:3000/device",
  "verification_uri_complete": "http://localhost:3000/device?user_code=WDJB-MJHT",
  "expires_in": 300,
  "interval": 5
}
```

Show `user_code` and `verification_uri` (or a QR code of
`verification_uri_complete`). The user code is 8 characters of
`BCDFGHJKLMNPQRSTVWXZ`; case, spaces and the dash do not matter when it is
entered. Both codes expire after `expires_in` seconds (`DEVICE_CODE_LIFETIME`),
and QAuth stores them only as hashes, with the address and user agent of the
request, which the code-entry page shows the person.

**The person's side.** At `verification_uri` the person signs in first, if
the browser has no session, and then enters the code on the `device_code`
step. An unknown, an expired and a used code get the same
`invalid_user_code`. Entering codes has hard stops, each counted over 15
minutes: 5 entries of one code, and 10 failed entries from one browser
session, 20 from one account or 20 from one address (an IPv6 address by its
/64); past one, every entry is refused with `429` and `Retry-After` until its
window ends, the right code included. A
`verification_uri_complete` link moves the code into the interaction: the
redirect from `{issuer}/device` carries the interaction id alone, never the
code.

Either way the person then confirms on the `device_confirm` step, which is
always asked: it shows the code to compare with the device, when the device
asked, its user agent and, when the operator gives QAuth an offline IP
database (`DEVICE_LOCATION_DB_PATH`, `DEVICE_NETWORK_DB_PATH`), the
approximate location and network of its address, looked up on the server
with no outside call. Without a database the location is unknown. The
consent step follows, every time, even for a client that may skip consent
elsewhere or that the person approved before. An approval or a denial uses
the code up: the device gets its tokens, or `access_denied`, at its next
poll, and the code cannot be entered again. A cancel decides nothing, and the
code works until it expires. The browser ends on `{issuer}/device/status`, or
on the realm's ceremony error page with `code=device_finished`.

QAuth needs no particular database. DB-IP's free
[IP to City Lite](https://db-ip.com/db/download/ip-to-city-lite) (or IP to
Country Lite) and [IP to ASN Lite](https://db-ip.com/db/download/ip-to-asn-lite)
databases, in MMDB format, are licensed under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), which asks a
deployment that uses them to credit DB-IP, for example with "IP Geolocation by
DB-IP" and a link to `https://db-ip.com`. They are updated monthly. QAuth reads
a file the first time a confirmation needs it and keeps it for the life of
the process, so restart the auth server after replacing one; a file it cannot
read is logged and left out.

**2. Poll the token endpoint** no faster than every `interval` seconds:

```bash
curl -s -X POST http://localhost:3000/oauth/token \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d grant_type=urn:ietf:params:oauth:grant-type:device_code \
  -d device_code=DEVICE_CODE \
  -d client_id=CLIENT_ID | jq
```

| Answer                        | Meaning                                                                 |
| ----------------------------- | ----------------------------------------------------------------------- |
| `400 authorization_pending`   | The person has not decided. Poll again after `interval` seconds.        |
| `400 slow_down`               | You polled too soon. Add 5 seconds to your interval, for good.          |
| `400 access_denied`           | The person denied the request. Stop polling.                            |
| `400 expired_token`           | The codes expired. Start again, when the person asks to.                |
| `400 invalid_grant`           | The device code is unknown, another client's, or used up. Stop polling. |
| `200` with the token response | Approved: the same response as the authorization code grant's.          |

The tokens come once. A device code presented again after it issued them is
`invalid_grant`, and it revokes what it issued: the refresh family
(`token.family_revoked`, reason `device_code_replay`), and every access token
recorded for it goes on the denylist. QAuth keeps a device authorization's
record until 15 minutes after its codes expire; a device code presented after
that is refused as unknown and revokes nothing. The denylist is best-effort:
an access token whose recording failed when it was issued stays valid until it
expires.

The endpoint is rate-limited per address (`DEVICE_AUTHORIZATION_RATE_LIMIT`)
and, for a confidential client, per client
(`DEVICE_AUTHORIZATION_CLIENT_RATE_LIMIT`). A public client is counted per
address alone: its `client_id` is no secret, so a count of its own would let
anyone shut its devices out. A parameter sent with no value is treated as
omitted (RFC 8628 §3.1).

A device code refused because the account was disabled, the client
suspended or the agent's mode lowered since the approval is spent: presented
again it is `invalid_grant` (reason `device_code_spent`) and revokes nothing,
since it issued nothing.

---

## Access tokens for a resource server that verifies RSA only

A resource server that verifies RSA signatures only cannot take the realm's
access tokens, which are signed with its classical key, EdDSA or ES384. A
common case is a third-party API a workload reaches through workload identity
federation: the workload exchanges its QAuth access token for the third
party's own token (an RFC 7523 or RFC 8693 exchange at the third party's token
service), and that service checks the QAuth token against the realm's JWKS.
QAuth signs the access tokens of such a resource with the realm's RS256 key
when its registration asks for it (#1177).

**1. Register the resource with RS256** (the operator). In the seed manifest's
`resources` section, or with the admin API's `resourceServers.create`
(`accessTokenSigningAlg: "RS256"`):

```json
{
  "realm": "master",
  "resources": [
    {
      "resource": "https://api.partner.example",
      "scopes": [
        { "scope": "partner:call", "text": { "en": "Call the partner API" } }
      ],
      "clients": ["reports-workload"],
      "access_token_signing_alg": "RS256"
    }
  ]
}
```

The realm signs with its active RS256 `token_signing` key, the one that signs
its ID tokens; the admin API refuses `RS256` while the realm has none
([Keys](/operate/keys/#access-tokens-for-a-resource-that-verifies-rsa-only)).

**2. List it in the client's `audience`** (the operator). A token for such a
resource is issued only to a client whose `audience` lists it, on every
grant; the JWT bearer grant reads the client's ID-JAG targets instead. Any
other client is refused with `invalid_target`, at `/oauth/authorize` before
the user signs in and at the token endpoint, since a third party that trusts
a token by its issuer and audience alone would take one issued to any client.
A dynamically registered client lists nothing, so it never gets one.

**3. Ask for a token with `resource`:**

```bash
curl -s -X POST http://localhost:3000/oauth/token \
  -u "CLIENT_ID:CLIENT_SECRET" \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d grant_type=client_credentials \
  -d scope=partner:call \
  -d resource=https://api.partner.example | jq -r .access_token
```

The token's protected header is `{"alg":"RS256","kid":"<the realm's RS256 key>","typ":"at+jwt"}`,
and its `aud` is the resource. The `typ` tells it from an ID token, which the
same key signs with `typ: JWT`.

**4. Check the third party's side.** Point it at the realm's `jwks_uri`, and
check that it accepts a key set that holds more than RSA keys: the realm's
JWKS also lists its Ed25519 or P-384 key (`OKP`, `EC`) and, with hybrid
signing on, its ML-DSA keys (`AKP`). A verifier that picks the key by `kid`
takes the RSA one; one that refuses a set with a key type it does not know
cannot use the realm's JWKS.

**5. Keep the lifetime within the third party's limit.** Many token services
refuse a token that lives longer than an hour. The realm's access-token
lifetime is `tokens.accessTokenLifespanSeconds` (900 seconds by default), and
`tokens.developmentAccessTokenLifespanSeconds` for a development client
(28800 by default): keep the one your client gets at 3600 or under
([Realm policies](/reference/realm-policies/)).

- **Every grant signs it so**: the authorization code, the refresh token,
  `client_credentials`, token exchange and the JWT bearer grant. A refresh
  follows the registration as it stands then.
- **One algorithm per token.** A request whose audiences take different
  algorithms, this resource beside one of the realm's own, is refused with
  `invalid_target`: at `/oauth/authorize` before the user signs in, and at the
  token endpoint. Ask for a token per resource. A token exchange's subject
  token names the agent, an audience of the realm's own algorithm, so it never
  names such a resource beside it: an agent gets a token for the resource
  through its own grant.
- **No fallback.** While the realm holds no active RS256 key, a token for the
  resource is refused with `server_error`, never signed with another key.
- **Never hybrid.** With hybrid signing on, the token is plain RS256, with no
  `access_token_pqc_signature`.
- **Not for QAuth.** QAuth's own APIs accept no RS256 access token, and
  introspection answers `active: false` for one: the resource server verifies
  it against the JWKS itself. `/oauth/revoke` does not reach one either: it
  answers `200`, and the token stays valid until it expires. `@qauth-labs/resource-guard` takes it with
  `allowedAlgorithms: ['RS256']`; its default takes the classical algorithms
  only.

---

## Choosing the algorithm of ID tokens and access tokens

A relying party whose library verifies ML-DSA (RFC 9964) may ask for
post-quantum ID tokens when it is ready, and a resource server for
post-quantum access tokens, one at a time
([#1241](https://github.com/qauth-labs/qauth/issues/1241)). A client or a
resource that asks for nothing gets the tokens it gets today.

**A client's ID tokens.** Register `id_token_signed_response_alg` (OpenID
Connect Dynamic Client Registration 1.0 §2) at `/oauth/register`, or have the
operator set it (`idTokenSignedResponseAlg` in the admin API,
`id_token_signed_response_alg` in the realm file). It must be an algorithm
the realm signs ID tokens with now, each of which its
`id_token_signing_alg_values_supported` lists: `RS256`, `ES384` or `EdDSA`
while the realm holds an active key of it, and `ML-DSA-44`, `ML-DSA-65` or
`ML-DSA-87` while it holds one for plain ML-DSA tokens of that set. Any
other value is refused with `invalid_client_metadata`, the description
naming the ones it takes. While a realm moves from EdDSA to ES384 or back,
discovery also lists the old algorithm as long as its retired key verifies,
and registration refuses it.

A registration that names an algorithm the realm does not sign with was
registered before this release, the member ignored; it is now refused. A
client library that sends `id_token_signed_response_alg: RS256` by default
registers with a realm that holds an RS256 key, as a new deployment's realm
does; against a realm without one it leaves the member out or names one the
realm lists.

```bash
curl -s -X POST http://localhost:3000/oauth/register \
  -H 'Content-Type: application/json' \
  -d '{"redirect_uris":["https://app.example.com/callback"],
       "token_endpoint_auth_method":"client_secret_post",
       "id_token_signed_response_alg":"ML-DSA-65"}'
```

The client's ID tokens are then signed in that algorithm, and so are the
[back-channel logout](#back-channel-logout) tokens it is sent. An ML-DSA ID
token's protected header is `{"alg":"ML-DSA-65","kid":"<the realm's ML-DSA-65 key>","typ":"JWT"}`;
verify it against the `AKP` key of the realm's JWKS that `kid` names. The
access token stays the realm's own: the choice is the client's ID tokens'.

**A resource's access tokens.** The operator registers the resource with
`access_token_signing_alg` set to `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87`,
as for [RS256](#access-tokens-for-a-resource-server-that-verifies-rsa-only),
and lists it in the client's `audience`. Every grant then signs a token for it
with the realm's key of that set, `typ: at+jwt`, and introspection reports it
active. `@qauth-labs/resource-guard` takes it with
`allowedAlgorithms: ['ML-DSA-87']` (the set the resource registered); its
default takes the classical algorithms only.

**What you give up.** A plain ML-DSA token carries no classical signature.
A verifier that does not know ML-DSA cannot check it, and the token holds only
while ML-DSA holds, where the default hybrid token holds while either of its
signatures does. It is larger too: its signature is 3.2 KB in base64url for
ML-DSA-44, 4.4 KB for ML-DSA-65 and 6.2 KB for ML-DSA-87. Choose it when your
verifier checks ML-DSA and you want one post-quantum signature in the token
itself.

- **No fallback.** While the realm holds no active key of the algorithm, the
  token endpoint refuses the token with `server_error`, and the code stays
  unspent. It never signs one with another key.
- **One algorithm per access token.** A request whose audiences take
  different algorithms is refused with `invalid_target`, as for RS256.

---

## Token Exchange — agent on-behalf-of delegation (RFC 8693)

> ADR-007 §2 / agent-native authorization. On-behalf-of delegation is an MCP
> auth **extension** ([ext-auth](https://github.com/modelcontextprotocol/ext-auth)),
> not core MCP — QAuth provides it as a value-add. This section is the wire-level
> reference; for the end-to-end agent story (registering an agent, scope modes,
> step-up, and audit) see the [Agent Authorization guide](/integrate/agent-authorization/).

An **agent** client exchanges a user's access token (`subject_token`) for a
delegated access token whose `sub` is the user and whose `act` (actor) claim
identifies the agent. Chained delegation nests `act` (RFC 8693 §4.1). While the
operator has `AUTHORITY_TREE_ENABLED` on, each actor has an `iss` and a
`sub_profile` too, an agent that exchanges its own token adds none, and the token
of the agent's authorization code has the claim as well
([Agent Authorization](/integrate/agent-authorization/#the-act-claim-shape)).

```bash
curl -s -X POST http://localhost:3000/oauth/token \
  -u "AGENT_CLIENT_ID:AGENT_CLIENT_SECRET" \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  -d subject_token=USERS_ACCESS_TOKEN \
  -d subject_token_type=urn:ietf:params:oauth:token-type:access_token \
  -d 'scope=read:docs' | jq
```

Response (`issued_token_type` is required by RFC 8693 §2.2.1):

```jsonc
{
  "access_token": "eyJ…", // sub = user, act = { "sub": "AGENT_CLIENT_ID" }
  "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
  "token_type": "Bearer",
  "expires_in": 900,
  "scope": "read:docs",
}
```

Rules and guarantees:

- **Agent-only, default-deny.** Only clients classified as agents
  (`is_agent: true`) **and** granted the token-exchange grant type may use it.
  Because `is_agent` is self-asserted, the server never trusts it alone.
- **Confidential clients only.** The token-exchange grant requires confidential
  client authentication (`client_secret_basic` / `client_secret_post`); a public
  agent (`token_endpoint_auth_method=none`) is rejected with `invalid_client`.
- **Subject token must be bound to the agent.** The `subject_token` must be a
  QAuth-issued **access token** (verified EdDSA signature + `exp`, matching
  issuer, and an `access`-use marker — ID tokens and other JWTs are rejected
  with `invalid_request`) **and** its `aud` must contain the requesting agent's
  `client_id` — i.e. the token was minted for this agent. Together with the
  confidential-client requirement, this prevents an attacker from minting a
  delegated token from any captured user token plus a known agent `client_id`.
  The subject user must also exist and be enabled.
  A CIMD agent's `client_id` is a URL, which any client may name as its
  `resource`, so for it that is not enough: the token must be its own, or of a
  client whose configured audience, which an operator sets, lists the agent.
- **Down-scoping only.** `scope` must be a subset of the subject token's scope
  (else `invalid_scope`); omit it to ask for the full set. `resource` /
  `audience` must fall within the subject token's `aud` (else `invalid_target`).
  Scope and audience are preserved or narrowed — **never widened**.
- **The agent's registered scopes bound it too**, while the operator has
  `AUTHORITY_TREE_ENABLED` on: a scope the agent is not registered for is refused
  with `invalid_scope`, not dropped, so send `scope` to ask for less than the
  subject token holds
  ([Agent Authorization](/integrate/agent-authorization/#ask-for-less-than-the-subject-token-holds)).
- **An agent type's token is bound to its DPoP key**, while
  `AUTHORITY_TREE_ENABLED` is on: an agent with an operator-set `max_agent_mode`
  sends a proof with each request, and `token_type` is `DPoP`. The one exception is
  its own token narrowed to a single resource that the operator listed
  ([Agent Authorization](/integrate/agent-authorization/#the-key-an-agent-types-tokens-are-bound-to)).
- **A bound token goes to another key only with a `spawn_assertion`.** A subject
  token that is bound to a DPoP key is exchanged under that key. While
  `AUTHORITY_TREE_ENABLED` is on, the agent that holds it can start another agent type
  under a key of that one's own, with a JWT it signs for it. An agent type that the
  operator does not let it start is refused with `actor_unauthorized`
  ([Agent Authorization](/integrate/agent-authorization/#start-another-agent)).
- **What the agent may do is named at each exchange.** While `AUTHORITY_TREE_ENABLED` is
  on, a token from an exchange has `authorization_details` (RFC 9396) only when the
  exchange named them, each a part of the subject token's. Anything more is refused with
  `invalid_authorization_details`
  ([Agent Authorization](/integrate/agent-authorization/#name-what-each-new-token-may-do)).
- **Lifetime never exceeds the subject token.** The delegated token's
  `expires_in` is clamped to `min(configured_lifespan, subject_token_remaining)`,
  so delegation can never outlast the authority it derives from.
- **Token types.** Only
  `urn:ietf:params:oauth:token-type:access_token` is supported for
  `subject_token_type` / `actor_token_type` / `requested_token_type`; anything
  else returns `invalid_request`. An optional `actor_token` (the acting party)
  requires `actor_token_type` when present. While `AUTHORITY_TREE_ENABLED` is on, one
  with an `act` of its own is `invalid_request`.
- **Bounded delegation depth.** Chained re-exchanges are capped (the nested
  `act` chain may not exceed 4 actors); deeper requests get `invalid_request`. While
  `AUTHORITY_TREE_ENABLED` is on, so does the ninth exchange in a row by which an agent
  narrows its own token
  ([Agent Authorization](/integrate/agent-authorization/#narrow-your-own-token)).
- **No refresh token** is issued — a delegated token is short-lived; the agent
  re-exchanges as needed.
- Every exchange (success and failure) is recorded as an event
  (`token.issued`, `token.request_failed`), including the acting agent, its
  delegation chain and the delegation depth.

---

## Client authentication with `private_key_jwt` (RFC 7523 §2.2)

A confidential client can authenticate at the token endpoint by presenting a
short-lived JWT it signed, instead of a shared secret. QAuth advertises
`private_key_jwt` in `token_endpoint_auth_methods_supported` unconditionally.
The revocation and introspection endpoints take the same assertion, under the
same rules, and list `private_key_jwt` in their own
`revocation_endpoint_auth_methods_supported` and
`introspection_endpoint_auth_methods_supported`, each with its
`…_auth_signing_alg_values_supported` member. The revocation endpoint lists
`none` too, for [public clients](#token-revocation-rfc-7009).

The practical motivation is CIMD: a client identified by an HTTPS URL was never
issued a secret, so assertion-based authentication is the only confidential
method available to it.

```bash
curl -s -X POST http://localhost:3000/oauth/token \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d grant_type=client_credentials \
  -d client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer \
  -d client_assertion=eyJ… | jq
```

| Parameter               | Required | Notes                                                                                         |
| ----------------------- | -------- | --------------------------------------------------------------------------------------------- |
| `client_assertion_type` | yes      | Exactly `urn:ietf:params:oauth:client-assertion-type:jwt-bearer`.                             |
| `client_assertion`      | yes      | The signed JWT. Its `sub` names the client.                                                   |
| `client_id`             | no       | MAY be omitted when an assertion is present (RFC 7521 §4.2) — the assertion's `sub` names it. |

Rules that are load-bearing rather than incidental:

- **The public key comes from registration, never from the assertion.** Keys are
  read from the client's registered `jwks` (inline) or `jwks_uri` (by reference).
  Key material carried _by_ the assertion — `jwk`, `jku`, `x5u` headers — is
  rejected outright; honouring it would let anyone sign their own credential and
  supply the key to check it against.
- **Public keys only.** A key set holding any private member (`d`, the RSA
  primes and CRT values `p`, `q`, `dp`, `dq`, `qi` and `oth`, an ML-DSA `priv`
  or a symmetric `k`) is refused whole, and so is a key without the public
  members its type needs (EC `crv`, `x` and `y`; OKP `crv` and `x`; RSA `n` and
  `e`). The assertion is refused with `invalid_client`. A key whose private
  members were published is exposed: replace it with a new key, not a trimmed
  copy of the old one.
- **Asymmetric algorithms only.** `alg` is intersected with the same list
  discovery advertises, which contains no `none` and no `HS*`. An HS256
  assertion verified against a public JWK is the classic algorithm-confusion
  attack, where the "signature" is an HMAC over a key the attacker can also read.
- **The registered method must match exactly.** A client provisioned for
  `client_secret_*` cannot authenticate by assertion, and a `private_key_jwt`
  client cannot fall back to its secret.
- **`aud` is the issuer, and only the issuer.** Name the `issuer` from the discovery
  document as the sole audience, as a string or a one-element array. The token
  endpoint URL is refused with `invalid_client`, and so is an `aud` array that
  holds anything next to the issuer (RFC 10070). Many client
  libraries default to the token endpoint URL, so set the audience explicitly.
- **One method per request.** Presenting more than one authentication method is
  rejected with `invalid_client` (RFC 6749 §2.3) — never "try each until one
  passes".
- **Each assertion is used once, at any endpoint.** Its `jti` is spent at the
  token, revocation or introspection endpoint that first accepts it, and the
  same assertion is refused at all three afterwards. Sign a new one per request.

> ⚠️ **`private_key_jwt` cannot be self-registered.** `POST /oauth/register`
> accepts only `none`, `client_secret_basic` and `client_secret_post`, and the
> `jwks` / `jwks_uri` fields are stripped from a registration request. This is
> deliberate: a client must not be able to self-register the keys that
> authenticate it, nor hand the server a URL to dereference, through an
> unauthenticated endpoint. It is provisioned by an operator — the
> `seed-oauth-clients` manifest or admin — exactly like `max_agent_mode`.

---

## ID-JAG — enterprise-managed authorization (ADR-011)

An **Identity Assertion JWT Authorization Grant** is the credential at the centre
of MCP Enterprise-Managed Authorization. QAuth implements both sides.

**Off by default.** `ID_JAG_ENABLED=false`, and `ID_JAG_TRUSTED_ISSUERS` defaults
to empty — an empty allowlist rejects every assertion. Nothing in an assertion
ever nominates its own trust: verification keys come only from an OIDC discovery
run against an already-allowlisted issuer.

### Consuming an ID-JAG (QAuth as the resource authorization server)

A client presents an ID-JAG minted by a trusted enterprise IdP under the
`jwt-bearer` grant and receives an access token audience-restricted to the MCP
server named by the assertion's `resource` claim. That `resource` must be among
the client's ID-JAG targets, which an operator sets with `id_jag_targets` in the
seed manifest; an empty list denies, and the client's `audience` does not count.
See [Provisioning a client for ID-JAG](/operate/docker/#provisioning-a-client-for-id-jag).

The token's subject is the account an operator linked the assertion's `iss`
and `sub` to; QAuth never creates an account for an assertion and never finds
one by an address. An assertion whose subject no account holds is refused with
`invalid_grant`. See
[Linking enterprise subjects to accounts](/operate/docker/#linking-enterprise-subjects-to-accounts).

```bash
curl -s -X POST http://localhost:3000/oauth/token \
  -u "CLIENT_ID:CLIENT_SECRET" \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer \
  -d assertion=eyJ… | jq
```

**An assertion bound to a DPoP key.** The IdP may bind the ID-JAG to the
client's DPoP key with a `cnf` claim, `{"cnf": {"jkt": "<thumbprint>"}}`
(`-04` §9.8.1). QAuth then redeems it only with a `DPoP` proof under that key,
which needs `DPOP_ENABLED=true`, and the access token it issues is bound to the
same key (`cnf.jkt` in the token, `token_type: DPoP`). Without a proof the
answer is `invalid_grant` with the description "proof of possession is required
for this assertion"; the assertion is not spent, so send it again with a proof.
A proof under another key, a server with DPoP off, and a `cnf` that names any
confirmation method but `jkt` are refused with the bare `invalid_grant`. The
grant type stays `jwt-bearer`: `-06` names
`urn:ietf:params:oauth:grant-type:jwt-dpop` for a bound ID-JAG, and QAuth
follows `-04`, the revision the EMA extension names. An assertion without `cnf`
works as before: a proof binds the token to its key, and without one the token
is a Bearer token.

**Rotating the IdP's signing key.** QAuth caches the issuer's discovery document
and JWKS for `ID_JAG_JWKS_CACHE_TTL`. An assertion whose `kid` is not in the
cached set makes QAuth fetch both again, but at most once per issuer per
`ID_JAG_JWKS_REFRESH_COOLDOWN` (30 seconds by default); inside that window the
assertion is refused. Publish a new key in the JWKS at least one cooldown before
the IdP signs with it, and no assertion under it is refused while the IdP stays
reachable. This needs a `kid` in every assertion: without one, the JWKS must hold
exactly one key, so an IdP that signs without `kid` cannot publish two at once.
While the IdP cannot be reached, QAuth tries it again only every
`ID_JAG_JWKS_NEGATIVE_CACHE_TTL` (30 seconds by default); keys it has already
cached keep working, and a key it has not seen waits for that window too.

### An ID-JAG is not an access token

It is a single-use, short-lived, audience-restricted authorization **grant**,
presented to one authorization server exactly once and exchanged. Three
properties enforce that:

- the protected header `typ` is `oauth-id-jag+jwt`, distinct from `at+jwt`
  (access token) and `JWT` (ID token), so no token signed for another purpose can
  be substituted — and vice versa;
- `aud` is a **single** authorization-server issuer identifier. A multi-valued
  `aud` is rejected: an assertion authorizing two servers is one that either of
  them can redeem;
- `jti` is consumed exactly once, inside a window bounded by
  `ID_JAG_MAX_ASSERTION_LIFETIME`.

**No re-submission.** The draft (`-04` §4.4.3) lets a client re-submit the same
ID-JAG for a new access token while the assertion is unexpired. QAuth refuses the
second presentation with `invalid_grant`. When the access token expires, ask the IdP
for a fresh ID-JAG. With the default lifetimes nothing changes in practice: an
assertion lives at most 5 minutes and the access token it buys at least 15, so the
assertion expires first.

The grant is confidential-client only, and the client must additionally be
registered for it — which, like `private_key_jwt`, only an operator can do.

**An assertion carrying `authorization_details` (RFC 9396) is refused, not
ignored.** QAuth does not implement rich authorization requests on this path, and
silently dropping a constraint the enterprise IdP applied would hand the client
more authority than was authorized — a downgrade. Unrecognised members that are
_not_ authorization constraints are still tolerated, so a later spec revision
does not break existing deployments.

Every rejection returns a bare `invalid_grant` (RFC 6749 §5.2). The specific
reason is recorded as the event's `reason` code and in the server log, and never sent
on the wire: a caller learning which
check failed would learn whether an issuer is allowlisted, whether a `jti` was
already burned, and whether a `kid` exists — all oracles. The one exception is a
DPoP-bound assertion sent without a proof, which says a proof is required: only
the authenticated client the assertion names gets that far, after every other
check passed.

### Minting an ID-JAG (QAuth as the enterprise IdP)

An RFC 8693 token exchange requesting
`requested_token_type=urn:ietf:params:oauth:token-type:id-jag` returns an
assertion targeted at a **third-party** resource authorization server.

The agent client is provisioned by the operator, and its registration bounds
what it can mint:

- `audience` (exactly one value, the target authorization server's issuer) and
  `resource` (exactly one value, the MCP server) must both appear in the
  client's ID-JAG targets (`id_jag_targets` in the seed manifest). An empty list
  denies. The client's `audience`, which bounds the tokens QAuth issues, does not
  count.
- The assertion's `scope` is the subject token's scope, or the narrower `scope`
  the request names, and every value must also appear in the client's
  registered `scopes`. A value outside that list is refused with
  `invalid_scope`, not dropped: send `scope` to ask for less. A client
  registered with no `scopes` cannot mint a scoped assertion. This is the same
  check `client_credentials` applies ([ADR-011](/reference/records/adr/011-enterprise-managed-authorization/) §3, amended
  2026-10-19).

Minted assertions are signed with EdDSA — the same key that signs access tokens —
so a foreign authorization server verifies them from the JWKS it already fetches
from `GET /.well-known/jwks.json`. This is deliberately **not** the hybrid
(ADR-005) signer: the detached ML-DSA component is delivered through
introspection, and a foreign server has no introspection relationship with QAuth,
so a hybrid ID-JAG would be unverifiable at exactly the party that must verify it.

---

## RP-Initiated Logout

`GET` or `POST /oauth/end-session` signs the browser out of QAuth at an app's
request, then sends it back to the app (OpenID Connect RP-Initiated Logout 1.0).
Discovery lists it as `end_session_endpoint`. The app sends the browser there
with a link, a redirect or a form post. It is not an API call. The session
cookie is `SameSite=Lax`, so a browser leaves it out of a form post from
another site; such a POST is answered `303` to the same endpoint as a `GET`
with the same parameters, which carries the cookie. A large `id_token_hint`
then travels in the URL, so prefer `GET`.

```text
https://auth.example.com/oauth/end-session
  ?id_token_hint=ID_TOKEN
  &client_id=CLIENT_ID
  &post_logout_redirect_uri=https%3A%2F%2Fapp.example.com%2Fsigned-out
  &state=af0ifjsldkj
```

| Parameter                   | Notes                                                                                                                                                                                  |
| --------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `id_token_hint`             | An ID token QAuth issued to the app. Its signature, issuer and `typ` must verify; an expired one is accepted (§2). One that does not verify counts as absent.                          |
| `client_id`                 | The app. With `id_token_hint`, it must be the hint's audience, or the request is refused.                                                                                              |
| `post_logout_redirect_uri`  | Where the browser goes afterwards. It must be one of the app's registered `post_logout_redirect_uris`, matched exactly. Any other value gets an information page and never a redirect. |
| `state`                     | Added to `post_logout_redirect_uri` when the browser goes back.                                                                                                                        |
| `ui_locales`, `logout_hint` | Accepted and not read.                                                                                                                                                                 |

What happens:

- **The hint names an account signed in on this browser.** That account's
  session ends at once: QAuth revokes it, takes it out of the session cookie,
  which keeps the browser's other accounts signed in (#548) and is cleared
  when none is left, and goes back to the registered URI with `state`, or
  shows "You are signed out", or, while the browser keeps other accounts, "This
  account is signed out" with a link to sign out of them too. The hint's `sid` must be that session's: a
  hint from another session of the account,
  or one without `sid` (an ID token minted before ID tokens carried it), is
  suspect (§2) and gets the confirmation step. So does a hint of an app that
  was deleted, disabled or suspended since.
- **The hint is a sign-up's or a reset's ID token.** Its `sid` names a
  logout-only session, which no browser holds. That session ends at once on
  the hint alone, and the browser goes back to the registered URI. A session
  the browser holds itself is then handled as above.
- **Any other signed-in browser** gets a confirmation step, which lists the
  browser's accounts: sign out (the account the hint names, else the one the
  browser acts as; the others stay), sign out of all accounts (every account
  on this browser), or stay signed in. Nothing ends until the person answers.
  So a request without a valid hint, such as a cross-site image tag, ends
  nothing. The browser then goes back to the registered URI with `state`,
  whatever the person chose, or to the sign-out status page
  (`/oauth/end-session/status`), which says whether the browser is still
  signed in.
- **A browser that is not signed in** goes back to the registered URI, or sees
  "You are signed out".
- **An app the operator did not set up** (open dynamic registration, a CIMD
  document, the developer API) chose its own return URIs, so QAuth does not
  send the browser there before it has shown a page of its own (RFC 9700
  §4.11.2, as for the authorization endpoint's errors). When the session ends
  at once, or there is none, "You are signed out" names the host of the return
  URI and links to it, with `state`. After the confirmation step the browser
  goes back as for any app.
- **A refused request** (a `client_id` that is not the hint's audience, a
  return URI with no client named, a URI the client did not register, or a
  disabled client) gets a `400` information page. Nothing ends and the browser
  is not redirected to the app.
- **A realm that names its ceremony app's error page**
  ([`ceremonyApp.errorPage`](/integrate/hosted-ui/#the-ceremony-apps-error-page),
  #1106) gets a `303` to that page on its own origin in place of each of QAuth's
  pages above: the refusal (`logout_refused`), "You are signed out", with the
  return URI's host as text and no link (`logout_finished`), and the status
  page; a confirmed sign-out with no app to go back to says which accounts it
  ended, every one with `accounts=all`, and one while another stays signed in
  with `accounts=one` (#708).

The route ends the browser session only, and the agents the person allowed go on. It
revokes no refresh token: an app that signs out revokes its own refresh token at [`/oauth/revoke`](#token-revocation-rfc-7009)
first, then sends the browser here. Each outcome is recorded as
`user.signed_out`, which names the ended session (`sid`), or as
`user.sign_out_failed` with the reason. QAuth sends no front-channel logout;
it tells apps by [back-channel logout](#back-channel-logout).

Register return URIs as `post_logout_redirect_uris`: in the
[registration request](#dynamic-client-registration-rfc-7591), in a CIMD
document, or in the seed manifest. They follow the same scheme rules as
`redirect_uris`. A client that registered none is never redirected. A CIMD
document whose list breaks a rule registers none, and its client still
resolves.

### Back-channel logout

When a browser session ends, QAuth POSTs a logout token to every app the
session signed in to that registered a `backchannel_logout_uri`
([OpenID Connect Back-Channel Logout 1.0](https://openid.net/specs/openid-connect-backchannel-1_0.html)).
Whatever ended the session sends it: this endpoint, "sign out everywhere", a
password reset, an admin, a retired key, the browser's session limit, or the
session lapsing. Discovery says so with `backchannel_logout_supported` and
`backchannel_logout_session_supported`.

```http
POST /backchannel HTTP/1.1
Host: app.example
Content-Type: application/x-www-form-urlencoded

logout_token=eyJhbGciOiJFZERTQSIsInR5cCI6ImxvZ291dCtqd3QiLCJraWQiOiIuLi4ifQ...
```

The token is a JWT with `typ: logout+jwt`, signed with the key and the
algorithm of your ID tokens (§2.4), which the realm's `jwks_uri` publishes:
verify it as you verify an ID token, and tell the two apart by `typ` and by
`events`. Its claims are `iss`, `aud` (your `client_id`), `iat`, `exp` (two
minutes later), `jti`, `events` with the member
`http://schemas.openid.net/event/backchannel-logout` and an empty object,
`sub` (the user, as in your ID tokens) and `sid` (the session, as in your ID
tokens). It never carries `nonce`. Validate it as §2.6 says, then end your
own session for that `sid`, or every session of that `sub`, and answer `200`
or `204`.

- **One token per app and session.** Each attempt signs a new token with a
  fresh `iat` and `exp`; a retry keeps the `jti`, so an app that keeps the
  `jti` values it has seen can tell a retry it already acted on.
- **Retries.** A `5xx`, `408` or `429` answer, a timeout or a network failure
  is retried on the server's delivery schedule. Any other answer, such as a
  `400`, is final, as §2.5 asks.
- **Sign-out never waits.** The session ends first; the token is queued in the
  same database transaction and sent afterwards, so an app that is down never
  holds anyone signed in, and a server that stops loses no token.
- **`backchannel_logout_session_required: true`** asks for `sid` in every
  token. QAuth always sends it.

Register the URI as `backchannel_logout_uri` in the
[registration request](#dynamic-client-registration-rfc-7591), in a CIMD
document, or in the seed manifest. It must be an absolute `https` URL with a
host, no user name or password and no fragment. A URI you register yourself
must resolve only to public addresses: a private, loopback or link-local
address is refused at registration, even for a development client, and
checked again before every token. Only the operator, through the seed
manifest, may set a URI the deployment's egress allowlist opens. A CIMD
document whose URI breaks a rule registers none, and its client still
resolves.

---

## Token Revocation (RFC 7009)

`POST /oauth/revoke` invalidates an access or refresh token. A client revokes
only its own tokens. A confidential client authenticates by the method it
registered:
`client_secret_basic` (header), `client_secret_post` (body) or `private_key_jwt`
(a [client assertion](#client-authentication-with-private_key_jwt-rfc-7523-22)
in the body). The route rejects its request if it uses none of them, or more
than one. A public client, registered with `token_endpoint_auth_method` `none`,
sends its `client_id` alone.

```bash
curl -s -X POST http://localhost:3000/oauth/revoke \
  -u "CLIENT_ID:CLIENT_SECRET" \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d token=REFRESH_TOKEN \
  -d token_type_hint=refresh_token -i
# → HTTP/1.1 200 OK  (empty body)
```

A public client:

```bash
curl -s -X POST http://localhost:3000/oauth/revoke \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d client_id=CLIENT_ID \
  -d token=REFRESH_TOKEN -i
```

| Field                                       | Required | Notes                                                                                                         |
| ------------------------------------------- | -------- | ------------------------------------------------------------------------------------------------------------- |
| `token`                                     | Yes      | The access or refresh token to revoke.                                                                        |
| `token_type_hint`                           | No       | `access_token` or `refresh_token`. **Advisory only** (§2.1) — the server determines the real type regardless. |
| `client_id`                                 | No       | A public client's own, or with `client_secret_post`; optional beside an assertion.                            |
| `client_secret`                             | No       | Only when authenticating via `client_secret_post`.                                                            |
| `client_assertion_type`, `client_assertion` | No       | Only when authenticating via `private_key_jwt`.                                                               |

**It always returns `200` with an empty body on success** — including when the
token was already expired, already revoked, or simply never existed (RFC 7009
§2.2). That is deliberate: a distinguishable response would let a caller probe
which tokens are valid. The non-200 outcomes are `invalid_client` (§2.2.1)
when client authentication fails, and `503` `temporarily_unavailable` with
`Retry-After` when the server cannot check the client or the token now, or cannot tell
its cache that the tokens of an
[agent's tree](/integrate/agent-authorization/#end-an-agent-and-everything-it-started)
have ended: the token may still be valid, so send the request again, with a new client
assertion if it had one.

Revoking a refresh token also revokes its whole rotation family, so a stolen
descendant cannot be replayed. That of an agent's tree ends
[the whole tree](/integrate/agent-authorization/#end-an-agent-and-everything-it-started). When it was the last live refresh token of a
[native app's sign-in](/integrate/first-party-login/#signing-out), the
logout-only session that sign-in left ends with it, and the other clients on
that session are told by back-channel logout. A browser's session stays.

### What revocation reaches

Every way of ending a grant stops new tokens being minted from it:

| Revocation                                                                                                                                                      | Ends                                                                                                                                                                                            |
| --------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/oauth/revoke` with a refresh token                                                                                                                            | That token's whole rotation family                                                                                                                                                              |
| A replayed refresh token, or a replayed authorization code                                                                                                      | The whole rotation family, and every access token issued in it or from the code, and those an agent exchanged for them (denylisted by `jti` until they would have expired)                      |
| `/oauth/revoke` with an access token                                                                                                                            | That access token (denylisted by `jti` until it would have expired)                                                                                                                             |
| The same, with an access token that carries `tree_id`, while the [Authority Tree](/integrate/agent-authorization/#end-an-agent-and-everything-it-started) is on | Every token of its agent and of each agent below it, and for the agent the person approved the whole tree and its refresh token                                                                 |
| [`/agent/v1-rc.0/tokens/{jti}/revoke`](/integrate/agent-authorization/#end-an-agent-by-its-name), by an agent of the tree                                       | The same, for itself or an agent below it                                                                                                                                                       |
| Consent revocation (`DELETE /account/v1-rc.1/consents/{consentId}`)                                                                                             | The user's refresh tokens and unredeemed authorization codes for that client                                                                                                                    |
| "Sign out everywhere" (`POST /account/v1-rc.1/sessions/end-all`)                                                                                                | The user's hosted browser sessions, refresh tokens and unredeemed authorization codes at every client, but with the Authority Tree on not the refresh token of an agent's tree; no access token |
| `/oauth/end-session` ([RP-initiated logout](#rp-initiated-logout))                                                                                              | One browser session and its unredeemed authorization codes; no refresh token                                                                                                                    |

**With the Authority Tree on, each of these that ends a refresh token of an agent's
approval [ends the whole tree](/integrate/agent-authorization/#when-the-approval-ends)**,
the access tokens of the agent and of every agent it started among them.

**Otherwise, access tokens already issued under the grant are not reached.**
They are stateless JWTs and stay valid until `exp` wherever they are accepted:
at resource servers that verify them locally, at introspection, at
`/oauth/userinfo`, and as a token-exchange `subject_token`. Only an access token
revoked at `/oauth/revoke`, ended with the agent it belongs to or with its whole tree, or
revoked by a replay of the grant it came from,
is refused before then, and only where the denylist is consulted: introspection,
userinfo, token exchange and QAuth's own bearer-protected routes, not a resource
server that verifies the JWT locally. A replay revokes the access tokens QAuth
recorded when it issued them, in Redis; one issued while Redis could not record
it, or a replay while Redis is unavailable, leaves the token valid until it
expires, and the server logs it. A short access-token lifetime is what bounds
this window: the realm's `tokens.accessTokenLifespanSeconds` (900 s by default)
for a staging or production client, its
`tokens.developmentAccessTokenLifespanSeconds` (8 hours by default) for a
development client, each at most a day, and at most its
`tokens.adminAccessTokenLifespanSeconds` (600 s by default, at most 900 s) for a
token whose audience is the admin API, which is also bound to a DPoP key ([API
conventions](/reference/api-conventions/#the-dpop-check-of-the-admin-listener)).
With the Authority Tree on, an agent's token that carries `tree_id` lives at most
300 seconds, 900 for a development client
([why](/operate/token-checks/#the-window-of-an-agents-token)).
A delegated token from token exchange, and an ID-JAG minted from one, never
outlive the subject token they were derived from.

---

## Token Introspection (RFC 7662)

Resource servers can validate opaque or near-real-time-revocable tokens by
asking the AS. Requires **confidential** client authentication, by the method
the client registered: `client_secret_basic`, `client_secret_post` or
`private_key_jwt` (a
[client assertion](#client-authentication-with-private_key_jwt-rfc-7523-22),
as at the token endpoint). Only a client stored by registration or by the
operator may introspect: a client identified by its metadata document (CIMD)
is refused with `invalid_client`.

```bash
curl -s -X POST http://localhost:3000/oauth/introspect \
  -u "CLIENT_ID:CLIENT_SECRET" \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d token=ACCESS_TOKEN | jq
```

```json
{
  "active": true,
  "sub": "…",
  "client_id": "…",
  "scope": "openid profile email",
  "aud": "http://localhost:8088",
  "iss": "http://localhost:3000",
  "exp": 1750000000,
  "iat": 1749999100,
  "token_type": "Bearer"
}
```

An inactive, expired, unknown, or wrong-audience token, or a user's token once
that user is disabled, returns `{ "active": false }` with no other fields. For most resource servers, **local
JWT verification against the JWKS is preferred** (no per-request round-trip);
introspect before writes and actions that cannot be undone, where a revoked
token must stop working within a minute
([Token checks at resource servers](/operate/token-checks/)).

With the Authority Tree on (`AUTHORITY_TREE_ENABLED`, off by default), the answer
about an agent's token that carries `tree_id` also says which tree it belongs to
and which tokens it comes from
([API reference](/integrate/api-reference/#introspection-response-post-oauthintrospect-200-ok)).
The token an agent that may start others gets from its approval, or by a refresh,
names those agents in its `aud`, so it is a wrong-audience token for every resource
server
([the agents an agent may start](/integrate/agent-authorization/#the-agents-an-agent-may-start)).

> When `HYBRID_SIGNING_ENABLED=true` (the default since 0.2.11 — see the
> [Status page](/reference/status/)), a successful response also carries
> `pqc_signature` and `pqc_alg`: the token's detached ML-DSA signature and
> its parameter set (`ML-DSA-65` or `ML-DSA-87`), delivered here because the
> bearer JWT itself has no room for a second signature. A token of a set with
> an SLH-DSA key, the default set, also gets `pqc_hbs_signature` and
> `pqc_hbs_alg`. Omitted for a classical token, such as one a realm signs
> with a key outside any set while it waits for its move (#1195), and
> whenever the flag is off. With the flag on, a token of a set whose stored
> signature is missing or does not verify is reported `active: false`.
>
> A verifier without client credentials, such as a resource server behind an
> MCP client, gets the same two members from `GET /pqc/signature?digest=<d>`
> on the issuer, where `<d>` is the base64url SHA-256 of the token's JWS
> Signing Input (the token up to its last `.`). It needs no authentication,
> answers `404` for a digest the realm keeps nothing for (an expired token's
> included), and says nothing about whether the token is active. The discovery
> documents name it `pqc_signature_endpoint` while hybrid signing is on
> ([API reference](/integrate/api-reference/#get-pqcsignature)).

---

## UserInfo (OIDC)

Return the authenticated end user's claims for a user-context access token:

```bash
curl -s http://localhost:3000/oauth/userinfo \
  -H "Authorization: Bearer ACCESS_TOKEN" | jq
# → { "sub": "…", "email": "…", "email_verified": true, "name": "…" }
```

> `email`/`email_verified` require the `email` scope AND a **verified** email
> attribute (ADR-002 trust order). With no verified email on record, or one
> outside [the form QAuth releases](#which-addresses-email-carries), **both
> claims are omitted entirely** — treat `email` as optional. When present,
> `email_verified` is always `true`. `name` requires the `profile` scope and is
> omitted for an account with [no name](#the-name-claim).

UserInfo accepts an access token only when it is addressed to UserInfo. Its
`aud` must contain either:

- the token's own `client_id`. A grant that named no `resource`, for a client
  without an operator-configured `audience`, gets exactly that, so the token
  from an ordinary OIDC code flow works; or
- the UserInfo URL that discovery publishes as `userinfo_endpoint`
  (`http://localhost:3000/oauth/userinfo` here).

A token whose `aud` names only other resource servers is refused with `401`
and `WWW-Authenticate: Bearer error="invalid_token"`. The token from the code
flow above, bound by `resource=http://localhost:8088`, is such a token: it is
for that MCP server, and that server must not be able to read the user's
claims with it. A client that binds its grant to a resource server can read
the user's identity from the [ID token](#id-token-claims-oidc) instead, or list
the UserInfo URL as another `resource` at `/oauth/authorize`. The second gives
a token both audiences accept, so the resource server can then call UserInfo
with it too.

---

## Dynamic Client Registration (RFC 7591)

`POST /oauth/register` is **open** (no `initial_access_token`) and rate-limited.
See the example in [step 0](#0-prerequisites--a-client). Key fields:

| Field                          | Notes                                                                                                                                    |
| ------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------- |
| `redirect_uris`                | Required for `authorization_code`. Schemes: see below.                                                                                   |
| `post_logout_redirect_uris`    | Optional. Where [RP-initiated logout](#rp-initiated-logout) may return.                                                                  |
| `backchannel_logout_uri`       | Optional. Where [back-channel logout](#back-channel-logout) POSTs.                                                                       |
| `id_token_signed_response_alg` | Optional. The algorithm of the client's ID tokens: see [Choosing the algorithm](#choosing-the-algorithm-of-id-tokens-and-access-tokens). |
| `grant_types`                  | Subset of `authorization_code`, `refresh_token`, `client_credentials`.                                                                   |
| `token_endpoint_auth_method`   | `none` (public/PKCE), `client_secret_basic`, or `client_secret_post`.                                                                    |
| `scope`                        | Space-separated; **capped to the realm allowlist**. No `qauth:` scope.                                                                   |

Each redirect URI must be `https`, `http` to a loopback host (`127.0.0.1`,
`[::1]` or `localhost`), or an RFC 8252 §7.1 private-use scheme for a native
app: a reverse domain name you control, such as `com.example.app:/callback`. A
scheme without a period (`myapp:`) is accepted only when the server's operator
lists it in `REDIRECT_URI_CUSTOM_SCHEMES`, as for the Cursor desktop app's
`cursor:`. Any other scheme, `javascript:`, `data:` and `file:` included, is
refused with `invalid_redirect_uri`, and a URI with a fragment is refused too. So is a URI whose query carries a parameter of the
authorization response (`code`, `state`, `iss`, `error`, `error_description`
or `error_uri`), which the server adds to the query itself: a query of other
parameters, such as `?tab=1`, is kept as registered. The same rule applies to `POST /api/clients` and to a
CIMD document, and `/oauth/authorize` refuses any other scheme still stored on a
client.

Those two lists are exhaustive for self-registration, and the omissions are
deliberate rather than incomplete. `private_key_jwt`, the `jwks` / `jwks_uri`
fields, and the `jwt-bearer` (ID-JAG) grant are all **operator-provisioned
only** — a client must not be able to grant itself a capability whose trust
boundary an operator owns. Zod strips these keys, so a registration request
carrying them is silently ignored rather than honoured; do not rely on that
silence as the enforcement mechanism.

A scope the realm allowlist does not list is dropped, and the client is
registered with the rest (RFC 7591 §2 lets the server narrow the request). The
`qauth:` scope namespace, in any case, is QAuth's own: the admin API's scopes
(`qauth:admin:read`, `qauth:admin:write`, `qauth:admin:security`) live in it,
and only an operator provisions their clients. A realm's allowlist cannot hold
such a scope, so registration always drops one; a client that echoes a
resource's `scopes_supported` still registers. A CIMD document's `scope` is
never stored, so one there is ignored. Other servers' scopes that look
administrative, such as `admin:org`, are ordinary scopes. The three admin
scopes and what they allow are on the
[admin permissions](/reference/admin-permissions/) page.

QAuth's API audiences, the `urn:qauth:aud:` namespace in any case, follow the
same rule: self-registration never obtains one. Registration ignores one in an
`audience` or `resource` member and registers the client with the rest, as it
ignores every other value there, and a CIMD document that names one resolves
with that value ignored. Only a client an operator set up receives such an
audience (see
[API conventions](/reference/api-conventions/#issuing-a-family-audience)).

For MCP clients, **CIMD** (an HTTPS-URL `client_id`) is the recommended
alternative to DCR — see the [MCP Quickstart](/integrate/mcp-quickstart/#client-registration-cimd-vs-dcr).
A CIMD document is read by draft `-03` ([#1178](https://github.com/qauth-labs/qauth/issues/1178)),
which differs from a registration request in two ways. It may list
`token_endpoint_auth_methods_supported`, which QAuth reads in place of
`token_endpoint_auth_method` when the document has it. And a document with
neither registers a public client (`none`), not RFC 7591's
`client_secret_basic`. When the methods offered include `private_key_jwt`,
QAuth picks it, and the document must publish `jwks` or an `https` `jwks_uri`:
one without is refused, even when it offers `none` as well. Otherwise QAuth
picks `none`, and refuses a document that offers neither.

---

## Errors

QAuth returns standard OAuth error codes (RFC 6749 §5.2):

> **Where they arrive.** In a JSON error body these codes come from
> `apps/auth-server/src/app/plugins/error-handler.ts`, which is registered ahead
> of both route sweeps so that every route resolves it. On the OAuth protocol
> endpoints the body holds only `error`, the bare registered code, and
> `error_description`, the human-readable detail, where there is any to give.
> Every other route answers an RFC 9457 problem document instead; see the
> [error model](/integrate/api-reference/#error-model).
>
> `/oauth/authorize` is different by design. Once `client_id` and `redirect_uri`
> validate it returns `invalid_request`, `invalid_scope`, `access_denied`,
> `login_required` and `consent_required` as redirect query parameters, with
> `state` and `iss`. A parameter that is missing, repeated, malformed or over
> its bound is `invalid_request`, whichever it is: no `code_challenge`, a
> `code_challenge_method` other than `S256`, a `response_type` other than
> `code`, a `prompt` QAuth does not know
> ([#1402](https://github.com/qauth-labs/qauth/issues/1402)). Its
> `error_description` names the parameter. A `state` that is itself repeated or
> longer than 2048 characters is not sent back.
> The errors RFC 6749 §4.1.2.1 forbids redirecting — a `client_id` that names
> no client, and a `redirect_uri` that is not registered or not permitted for
> the environment — reach the caller in the JSON body instead, as
> `invalid_request`. So is `unauthorized_client` (a disabled client, or one not
> registered for the `authorization_code` grant or the `code` response type):
> it is checked before any user interaction, and is never redirected. A CIMD
> client whose metadata document was refused gets `invalid_client` in the body
> (HTTP `400`), and one whose document cannot be fetched now
> `temporarily_unavailable` (HTTP `503`, with `Retry-After`; CIMD `-03` §6.1,
> [#1178](https://github.com/qauth-labs/qauth/issues/1178)). Neither is
> redirected.
> A realm that names its ceremony app's error page
> ([`ceremonyApp.errorPage`](/integrate/hosted-ui/#the-ceremony-apps-error-page))
> sends the browser there instead, with a `303` to that page on its own origin,
> for every one of these but the `503`: `code=authorization_refused` with
> `reason=client` or `reason=request` and the request's `trace_id` (#708).
> It does the same for two refusals answered before the route runs
> ([#1374](https://github.com/qauth-labs/qauth/issues/1374)): a request over
> the endpoint's rate limit, which otherwise gets `temporarily_unavailable`
> (HTTP `429`), goes there with `code=too_many_requests`; and a request whose
> `client_id` or `redirect_uri` is missing, repeated, malformed or over its
> bound, which otherwise gets `invalid_request` (HTTP `400`), goes there with
> `reason=request`. The `429` is never redirected to the client, even for a
> valid request: the limit counts the address before QAuth reads anything in
> the request.
>
> **Clients no operator provisioned.** RFC 9700 §4.11.2 lets an
> authorization server redirect automatically only to a redirect URI it trusts.
> QAuth trusts the redirect URIs of a client an operator provisioned: the
> system client and the clients of the `db:seed-oauth-clients` manifest
> (`oauth_clients.provisioned_by_operator`). Every other client registered its
> own redirect URI: one created through `POST /oauth/register`, one resolved
> from a Client ID Metadata Document, and one a developer account created
> through `POST /api/clients`. For such a client an error that would leave the
> issuer before any QAuth page is shown (for example `login_required` for an
> unauthenticated `prompt=none`, or `invalid_request` for a missing
> `code_challenge`) is rendered on an issuer page, with HTTP 400
> and a link that carries the full error response to the redirect URI, instead
> of a 302. The same holds for an error the request ends in after the user signed
> in, which is shown at `/interaction/v1-rc.0/authorization-error/{errorId}`. What
> the user answers goes to the redirect URI: a cancel, and a consent refused or
> allowed. An owner who changes the redirect URIs of an operator-provisioned
> client through `PATCH /api/clients/{id}` removes that trust.

| Code                            | Meaning                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| ------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `invalid_request`               | Missing/malformed parameter.                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `invalid_client`                | Client authentication failed or client unknown; at `/oauth/authorize`, a CIMD client whose metadata document was refused (HTTP `400`).                                                                                                                                                                                                                                                                                                           |
| `invalid_grant`                 | Bad, expired or already-redeemed code, wrong or missing `redirect_uri`, bad PKCE verifier, or invalid/replayed refresh token.                                                                                                                                                                                                                                                                                                                    |
| `unauthorized_client`           | Client not allowed to use this grant.                                                                                                                                                                                                                                                                                                                                                                                                            |
| `invalid_scope`                 | Requested scope outside the allowlist (or empty for `client_credentials`).                                                                                                                                                                                                                                                                                                                                                                       |
| `invalid_target`                | RFC 8707 `resource` outside the grant's bound audience, or a QAuth API audience (`urn:qauth:aud:`) the client's `audience` does not list. At `/oauth/authorize` also an audience the consent screen cannot show whole.                                                                                                                                                                                                                           |
| `invalid_authorization_details` | At `/oauth/authorize`, while the Authority Tree is on: `authorization_details` of a client that is no agent type, with a value QAuth does not take (RFC 9396 §5), or beyond what the operator registered the agent type for or the root ceiling of the agent that `agent_id` names. With a code for such an agent, when one of the two does not hold a right any more. At the token exchange also what no one object of the subject token holds. |
| `actor_unauthorized`            | At the token exchange, while the Authority Tree is on: the operator does not let the agent type of the subject token start this one (draft-ietf-oauth-actor-profile-00 §9).                                                                                                                                                                                                                                                                      |
| `unsupported_grant_type`        | A `grant_type` the token endpoint does not serve; a missing one is `invalid_request`.                                                                                                                                                                                                                                                                                                                                                            |
| `invalid_client_metadata`       | Dynamic registration: a metadata value is not valid or not allowed (RFC 7591 §3.2.2).                                                                                                                                                                                                                                                                                                                                                            |
| `invalid_redirect_uri`          | Dynamic registration: a redirect URI is not valid or not allowed (RFC 7591 §3.2.2).                                                                                                                                                                                                                                                                                                                                                              |
| `access_denied`                 | Dynamic registration with a developer token: the developer already has as many clients as the realm allows (HTTP `403`). RFC 7591 defines no error for this refusal; QAuth answers RFC 6749's `access_denied`.                                                                                                                                                                                                                                   |
| `invalid_token`                 | Userinfo, and dynamic registration with a developer token that is not valid: the access token is missing, not valid, or names no active user (RFC 6750 §3.1). A request without one gets a challenge with no error code.                                                                                                                                                                                                                         |
| `invalid_dpop_proof`            | With DPoP on, the DPoP proof is missing or not valid (RFC 9449).                                                                                                                                                                                                                                                                                                                                                                                 |
| `use_dpop_nonce`                | With DPoP on, a first-party `native_backend` client's proof carries no current nonce (RFC 9449 §8): the `DPoP-Nonce` header holds the one to use.                                                                                                                                                                                                                                                                                                |
| `temporarily_unavailable`       | HTTP `503` with `Retry-After` when the server is too busy to check the client secret now, cannot fetch a CIMD client's metadata document now and holds no valid copy, or cannot tell now whether an agent type's proof or assertion was used before, or `429` when the rate limit refuses the request; retry after the delay.                                                                                                                    |
| `server_error`                  | HTTP `5xx`: the server failed. The answer says nothing more; its `X-Request-Id` finds the log line.                                                                                                                                                                                                                                                                                                                                              |

---

## See also

- [MCP Quickstart](/integrate/mcp-quickstart/) — end-to-end QAuth → MCP handshake.
- [Hosted UI](/integrate/hosted-ui/) — the login, consent, and resume screens.
- [Agent Authorization](/integrate/agent-authorization/) — the agent-native layer
  (`is_agent`, scope modes, step-up, per-agent audit) built on these grants.
- [`@qauth-labs/resource-guard`](https://github.com/qauth-labs/qauth/blob/main/libs/sdk/resource-guard/README.md) —
  resource-server SDK that validates these tokens.
- [ADR-006: OAuth grants and audience](/reference/records/adr/006-oauth-grants-and-audience/).
