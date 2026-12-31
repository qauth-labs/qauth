---
title: node
description: Sign users in to a server-side app or a backend for frontend with @qauth-labs/node.
sidebar:
  order: 2
lastVerified: '2026-12-31'
---

> **Package:** `@qauth-labs/node`, at QAuth's version: 0.4.0 on npm's `latest` and 0.3.0-rc.0
> on `next` at this page's last check, both with everything this page shows. **Stability:** stable from QAuth 1.0
> ([ADR-018](/reference/records/adr/018-1-0-scope-and-stability/) §6); before 1.0 a minor release
> may change it. Its `/first-party` subpath, for a native app's own
> sign-in screens, is [experimental](/sdks/first-party/) and outside that promise.

`@qauth-labs/node` signs users in to a server-side web app, or to the backend for frontend (BFF) of
a browser app. It runs the authorization code flow with every check, keeps the tokens in a
server-side session, refreshes them, signs the user out, and exchanges tokens for an API.

## Browsers get no tokens

A browser app never holds an access token or a refresh token. It talks to its own server, the
BFF, over a session cookie, and the BFF calls APIs with the session's tokens:

```text
browser ──cookie──▶ BFF (@qauth-labs/node) ──access token──▶ your API (resource-guard)
                      │
                      └── tokens in a server-side session store
```

The cookie is `HttpOnly`, `Secure` and `SameSite=Lax`, under a `__Host-` name, and holds only a
random session id that changes at every sign-in. A script on the page cannot read a token, because
the page has none. There is no browser token SDK for this reason
([ADR-018](/reference/records/adr/018-1-0-scope-and-stability/) §6). One token passes through the
browser: at sign-out, the logout redirect carries the ID token as `id_token_hint`, which tells QAuth
whose session ends; it grants no access to an API.

## Register the client

The BFF is a confidential client with the authorization code and refresh token grants, and its
redirect URI:

```json
{
  "realm": "master",
  "clients": [
    {
      "client_id": "notes-web",
      "name": "Notes",
      "grant_types": ["authorization_code", "refresh_token"],
      "scopes": ["openid", "profile", "email", "offline_access", "notes:read"],
      "audience": ["https://api.example.com"],
      "redirect_uris": ["https://app.example.com/callback"],
      "post_logout_redirect_uris": ["https://app.example.com/"],
      "require_pkce": true,
      "token_endpoint_auth_method": "client_secret_basic"
    }
  ]
}
```

Seed it as [Clients](/operate/clients/) shows, or create it in the developer portal. `audience`
lists the APIs whose tokens it may get; `offline_access` gives it a refresh token.

## Sign in

```sh
npm install @qauth-labs/node
```

```ts
import rateLimit from '@fastify/rate-limit';
import { createClient, createSessionManager } from '@qauth-labs/node';
import { qauthLogin, toWebRequest } from '@qauth-labs/node/fastify';
import Fastify from 'fastify';

const qauth = createClient({
  issuer: 'https://auth.example.com',
  clientId: 'notes-web',
  redirectUri: 'https://app.example.com/callback',
  scopes: ['openid', 'profile', 'email', 'offline_access', 'notes:read'],
  clientAuthentication: {
    method: 'client_secret_basic',
    clientSecret: process.env.QAUTH_CLIENT_SECRET!,
  },
});
const sessions = createSessionManager({ client: qauth });
const ORIGIN = 'https://app.example.com';

const app = Fastify();

// Before the routes it limits. `global: false`: only the routes that ask for a limit get one.
await app.register(rateLimit, { global: false });

// GET /login?returnTo=/notes, and GET /callback
await app.register(qauthLogin, {
  client: qauth,
  // For each of the two routes: 10 requests a minute from one address.
  routeConfig: { rateLimit: { max: 10, timeWindow: '1 minute' } },
  onLogin: async (result, request, reply) => {
    // The request lets it drop a session the browser held before the sign-in.
    const { cookie } = await sessions.create(
      result,
      toWebRequest(request, ORIGIN)
    );
    reply.header('set-cookie', cookie);
  },
});
```

`GET /login` sends the browser to QAuth with PKCE, `state` and `nonce`; `GET /callback` checks the
answer (the login cookie, `state`, the `iss` parameter, the ID token's
[classical signature](#the-signatures-of-a-hybrid-token) and its claims),
redeems the code, and calls `onLogin`. `returnTo` must be a relative path, so the login route is
never an open redirect. With Express, `@qauth-labs/node/express` gives the
same two handlers; `@qauth-labs/node` alone works on Web `Request` and `Response`.

**Rate-limit both routes**, whatever the framework. Anyone may start a sign-in, with no
credentials, and each start takes a place in the store of pending sign-ins, which drops the oldest
when it is full. The limit above counts by `request.ip`. Behind a proxy that is the proxy's address,
and all visitors share one limit, until the app trusts the proxy:
`Fastify({ trustProxy: '10.0.0.5' })`, with the address of every proxy in front of it. The outermost
one must set `X-Forwarded-For` itself, and not pass on what a visitor sent. Never set
`trustProxy: true`. With either mistake a visitor picks the address they are counted by.

## Use the session

```ts
app.get('/api/notes', async (request, reply) => {
  const session = await sessions.get(toWebRequest(request, ORIGIN));
  if (session === undefined) return reply.code(401).send();
  const answer = await session.fetch('https://api.example.com/notes');
  return reply.code(answer.status).send(await answer.json());
});
```

`toWebRequest` gives `sessions.get` the Web `Request` it reads the cookie from. `session.fetch`
sends the access token to the URL it is given and follows no redirect: build the URL from your
configuration, never from a request.

**Refresh** is automatic: `session.getAccessToken()` and `session.fetch` refresh the token 60
seconds before it expires (`refreshSkewSeconds`). However many requests ask at once, one refresh
runs, across instances too when they share a store, so a rotated refresh token is never sent twice.
A refused refresh ends the session with a `SessionError` whose `code` is `session_ended`: sign the
user in again.

With several instances, keep the sessions in Redis with `createRedisSessionStore(redis)`. The
tokens in the store are credentials: keep it private to the app.

`sessions.create` throws a `SessionError` with the code `session_ended` when the user's session at
QAuth ended while the sign-in was completing: start the sign-in again.

## Sign out

```ts
app.post('/logout', async (request, reply) => {
  // A cookie travels with a request another page starts: accept this one from your origin only.
  if (request.headers.origin !== ORIGIN) return reply.code(403).send();
  const session = await sessions.get(toWebRequest(request, ORIGIN));
  if (session === undefined) return reply.redirect('/', 303);
  const result = await sessions.logout(session, {
    postLogoutRedirectUri: `${ORIGIN}/`,
  });
  // To QAuth's end-session URL, with the session cookie removed.
  return reply
    .header('set-cookie', result.clearCookie)
    .redirect(result.url ?? '/', 303);
});
```

`logout` revokes the refresh token (QAuth revokes its whole family), drops the session, and gives
the RP-initiated logout URL that ends the user's session at QAuth too. To end sessions when the
user signs out elsewhere, serve `sessions.backchannelLogout(request)` at the client's
`backchannel_logout_uri`.

Accept every state-changing request only from your own origin, as `POST /logout` above does: check
its `Origin` header, since a cookie travels with a request another page starts. The `bff` example
checks it for every method but `GET` and `HEAD`.

## The signatures of a hybrid token

QAuth signs an ID token and a logout token with a classical signature and, by default, with two
detached post-quantum signatures as well, ML-DSA-87 and SLH-DSA-SHA2-128f. **`@qauth-labs/node`
checks the classical signature only.** It does not read the detached ones that come beside the token
in the token response and in the logout request, and does not fetch them from the signature
endpoint. The [PQC Verifier Guide](/operate/pqc-verifier-guide/) says what each verifier checks.

To have a post-quantum signature checked today, let QAuth sign the client's tokens with ML-DSA
alone:

1. Run the app on a runtime whose Web Crypto has ML-DSA.
   [Node.js has it from 24.7.0 on](https://nodejs.org/docs/latest-v24.x/api/webcrypto.html), with
   OpenSSL 3.5 or later, and still marks it as under active development; Node.js 22 does not have it.
   For another runtime, see its own documentation. Without it the SDK can check no ML-DSA token: every
   sign-in and every back-channel logout fails with the code `jwks_unavailable`.
2. Register the client with `id_token_signed_response_alg` set to `ML-DSA-44`, `ML-DSA-65` or
   `ML-DSA-87`, as
   [Choosing the algorithm](/integrate/oauth-flow/#choosing-the-algorithm-of-id-tokens-and-access-tokens)
   shows. QAuth then signs its ID tokens and its logout tokens with that algorithm. The realm needs
   [a key for it](/operate/keys/#keys-for-plain-ml-dsa-tokens), which its operator creates first.
3. Set `idTokenSigningAlgorithms` to the same algorithm, and to nothing else:

```ts
const qauth = createClient({
  ...config,
  idTokenSigningAlgorithms: ['ML-DSA-87'], // the client's id_token_signed_response_alg
});
```

Do not leave the third step out. Without it the SDK takes every algorithm the server lists and the
SDK verifies, so a token with a forged classical signature would still pass.

**For an app in use**, set the option before the registration changes, to the algorithm of its
tokens today and the new one, such as `['ES384', 'ML-DSA-87']`. Some minutes after the realm got its
key, when the app can have read it, change the registration. Then take the old algorithm out. With
the option unset, a running app goes by the server's metadata, which it keeps for up to an hour
(`discoveryCacheSeconds`). It may refuse the new tokens for that long, and QAuth does not send a
refused logout token again.

An ML-DSA token carries no classical signature and no second post-quantum one, so it holds only while
ML-DSA holds, and it is larger. Read "What you give up" in
[Choosing the algorithm](/integrate/oauth-flow/#choosing-the-algorithm-of-id-tokens-and-access-tokens)
before you choose it.

## Exchange a token for an API

When the BFF calls an API for the user with fewer rights, or another API that should see the BFF
as the actor, it exchanges the session's token (RFC 8693):

```ts
const delegated = await sessions.exchangeToken(session, {
  resource: 'https://api.example.com',
  scope: ['notes:read'],
});
const answer = await session.fetch(
  'https://api.example.com/notes',
  {},
  {
    accessToken: delegated.accessToken,
  }
);
```

The new token keeps the user as `sub` and names the BFF in `act`, which `resource-guard` hands to the
API as `actors`. QAuth exchanges tokens for agent clients only, and only a subject token minted for
the client that exchanges it. Register the BFF with three more fields:

```json
{
  "client_id": "notes-web",
  "grant_types": [
    "authorization_code",
    "refresh_token",
    "urn:ietf:params:oauth:grant-type:token-exchange"
  ],
  "audience": ["notes-web", "https://api.example.com"],
  "is_agent": true
}
```

`is_agent` makes it an agent client, the grant lets it exchange, and its own `client_id` in
`audience` puts it in the `aud` of the session's token, which QAuth requires of a subject token
([Agent authorization](/integrate/agent-authorization/)). A refusal throws a `TokenError` whose
`code` is QAuth's error, such as `invalid_target` or `invalid_scope`.

## DPoP

`createClient({ ..., dpop: true })` binds every token to a key of the session's own: the code
redemption, each refresh and each exchange carry a proof, and `session.fetch` presents the token as
`DPoP` with a proof for each request. A copied token is then useless without the key. The API must
accept DPoP-bound tokens: `resource-guard`'s `dpop` option at `accept` or `required`.

## Errors

| Error          | When                                                                                                                                                |
| -------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| `LoginError`   | The callback failed a check: `code` says which (`state_mismatch`, `iss_mismatch`, …); `status` is 400 for the request's fault, 502 for the server's |
| `SessionError` | The session cannot go on, such as `session_ended` after a refused refresh                                                                           |
| `TokenError`   | The token endpoint refused a refresh or an exchange: `code` is its error                                                                            |

No error message carries a secret, a code, a state or a token. When your store fails, both
`LoginError` and `SessionError` have the code `store_unavailable`, and the store's own error is not
passed on, because it may hold the tokens it was writing: log it in the store's client.

## A whole BFF

The [`bff` example](https://github.com/qauth-labs/qauth/tree/main/examples/bff) is a BFF on Fastify
with sign-in, session, refresh, logout and token exchange, and CI checks against a running QAuth
that the browser never receives a token. The package's
[README](https://github.com/qauth-labs/qauth/blob/main/libs/sdk/node/README.md) has every option.
