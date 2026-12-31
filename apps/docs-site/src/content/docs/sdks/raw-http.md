---
title: Raw HTTP
description: Use QAuth from any language, with its OAuth library and the rules QAuth's own SDKs follow.
sidebar:
  order: 4
lastVerified: '2026-12-24'
---

> **Stability:** the wire this page describes is QAuth's, and stable from QAuth 1.0 under
> [ADR-018](/reference/records/adr/018-1-0-scope-and-stability/) §5. A Python `resource-guard`
> comes in 1.x, and Go later; until then, any language works over HTTP.

QAuth is a standard OAuth 2.1 and OpenID Connect server: use your language's certified OpenID
Connect library, and follow the rules below, which are the ones QAuth's TypeScript SDKs build in.
[OAuth 2.1 Flow](/integrate/oauth-flow/) has each request with `curl`.

## Find the endpoints

Read the issuer's metadata at `<issuer>/.well-known/openid-configuration` (or
`/.well-known/oauth-authorization-server`), and check that its `issuer` equals the issuer you
configured, exactly. Take every endpoint from it; never build one from the issuer's URL.

## Sign users in, from a server

A web app, or the backend for frontend (BFF) of a browser app, signs users in with the
authorization code flow, and keeps the tokens on the server:

1. **Start.** Make a fresh PKCE verifier, `state` and `nonce` for each sign-in, keep them on the
   server bound to the browser (a short-lived, `HttpOnly` cookie that names them), and redirect to
   the authorization endpoint with `code_challenge_method=S256`. QAuth refuses a request without
   PKCE.
2. **Come back.** At the redirect URI, check `state` against the one you kept, and the `iss`
   parameter against the issuer, before anything else. Use each pending sign-in once.
3. **Redeem.** Send the code and the verifier to the token endpoint, authenticated as the client
   (`client_secret_basic`, or `private_key_jwt` with a fresh `jti` per assertion).
4. **Check the ID token**: its signature with the issuer's keys, `iss`, `aud`, `azp`, `exp`,
   `nonce`, and `auth_time` when you sent `max_age`.
5. **Keep the tokens in a server-side session.** Give the browser a random session id in an
   `HttpOnly`, `Secure`, `SameSite=Lax` cookie, and a new id at each sign-in. Never send an
   access or refresh token to the browser; only the logout redirect below carries the ID token,
   as `id_token_hint`.

**Refresh once at a time per session.** QAuth rotates refresh tokens, and a refresh token used
twice revokes its whole family ([Refresh Token](/integrate/oauth-flow/#refresh-token-rotation)),
so two requests that refresh at once sign the user out. Take a lock per session, across instances.

**Sign out** by revoking the refresh token at the revocation endpoint, dropping the session, and
sending the browser to the end-session endpoint with `id_token_hint`
([RP-Initiated Logout](/integrate/oauth-flow/#rp-initiated-logout)).

A native app that signs users in with its own screens uses another endpoint, from its backend, and
the endpoint is experimental: [First-party sign-in](/sdks/first-party/#over-raw-http-from-another-language)
has the steps over raw HTTP, a JSON Schema of the wire and the vectors.

## Accept tokens, in an API

A resource server checks each access token itself, against the issuer's published keys:

- **Pin the algorithm.** QAuth signs access tokens with ES384, or EdDSA in a realm still on
  Ed25519. Accept those, never `none` or an HMAC algorithm, and pick the key by `kid` and `alg`
  together.
- **Check the claims**: `typ` is `at+jwt` (an ID token is signed with the same key), `iss` is the
  issuer, `aud` contains your resource's URL, `exp` has not passed, and `scope` holds what the
  operation needs, compared exactly.
- **Follow the JWKS rule**: cache the JWKS for at most 5 minutes, fetch it again for an unknown
  `kid` at most once a minute, and drop every key it no longer lists
  ([Caching the JWKS](/integrate/oauth-flow/#caching-the-jwks)).
- **Refuse with a challenge**: `401` with `WWW-Authenticate: Bearer` and a `resource_metadata`
  parameter that points at your metadata document, or `403` with `error="insufficient_scope"`
  and the scopes needed. Serve the metadata (RFC 9728) at
  `/.well-known/oauth-protected-resource`, so a client finds QAuth from your API alone.
- **Answer `503`, not `401`, when QAuth cannot be reached**: the client's token is not at fault.

A token with `cnf.jkt` is DPoP-bound: accept it only under the `DPoP` scheme with a valid proof
(RFC 9449), and refuse it sent as `Bearer`. If your library cannot check DPoP proofs, refuse every
token with `cnf`. A token with `act` was obtained by token exchange: `sub` is the user and
`act.sub` the agent acting for them ([Agent authorization](/integrate/agent-authorization/)).

Instead of verifying locally, an API may ask QAuth's introspection endpoint
([Token Introspection](/integrate/oauth-flow/#token-introspection-rfc-7662)), authenticated as a
client of its own. Keep an answer no longer than 60 seconds, and never past the token's `exp`, as
`resource-guard` does.

## Manage realms

The admin API is plain HTTP with DPoP-bound tokens: a service account gets a token with
`client_credentials` and `private_key_jwt`, binds it to a DPoP key, and sends a fresh proof with
each request. [Admin API](/reference/admin-api/) and [API conventions](/reference/api-conventions/)
describe the operations, the approvals and the errors; the OpenAPI document generates a client in
any language.

## Check your code against the vectors

The repository's [`test-vectors/`](https://github.com/qauth-labs/qauth/tree/main/test-vectors)
directory holds QAuth's shared, language-neutral test vectors: plain JSON files of inputs and
expected answers, for the PKCE check, the redirect response and ID token checks, `private_key_jwt`
assertions, the access token checks, DPoP proofs, the JWKS cache rule, the bearer challenge and
the resource metadata. The [first-party sign-in](/sdks/first-party/#over-raw-http-from-another-language)
of a native app's backend, which is experimental, has vectors of its own there. Every QAuth SDK
runs the files that concern it, and
[`SDKS.md`](https://github.com/qauth-labs/qauth/blob/main/test-vectors/SDKS.md) explains how to
run them from yours.
