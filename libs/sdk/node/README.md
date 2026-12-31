# @qauth-labs/node

Sign users in to a server-side app or a backend for frontend (BFF) with a
**[QAuth](../../../README.md)** authorization server, or any OpenID Connect
provider that follows the same rules.

- **Redirect login** with the authorization code flow: PKCE `S256`, `state`
  and `nonce` on every request.
- **Every check on the way back**: the login cookie that binds the callback to
  the browser that started it, `state`, the `iss` response parameter
  (RFC 9207) against the pinned issuer, error responses, and the ID token's
  signature, `iss`, `aud`, `azp`, `exp`, `nonce`, and `auth_time` when
  `max_age` was sent. The session id (`sid`) is kept. Of a hybrid token's
  signatures it checks [the classical one only](#the-signatures-of-a-hybrid-token).
- **Client authentication** with `client_secret_basic`, `client_secret_post`,
  `private_key_jwt` (a fresh `jti` and a 60-second life for each assertion),
  or none for a public client, which PKCE protects.
- **Single-use pending logins** that expire in minutes, in a store you choose.
- **Server-side sessions**: the tokens stay in a session store (memory, or
  Redis for several instances) and the browser holds only an opaque id in a
  `__Host-` cookie, which changes at every sign-in. The access token is
  refreshed once at a time per session, however many requests ask.
- **Logout**: the refresh token revoked as the client, and the RP-initiated
  logout URL with `id_token_hint`; **back-channel logout** tokens verified and
  the sessions of their `sid` ended.
- **Token exchange** (RFC 8693) with typed errors, and **DPoP** (RFC 9449):
  a key per session, a proof on every call, the server's nonce handled.
- **Only relative `returnTo` paths**: an absolute or protocol-relative one is
  refused, so the login route is never an open redirect.
- **Web-standard `Request` and `Response`**, plus short adapters for Fastify
  and Express.
- **Experimental: first-party sign-in** for a native app's own screens, through
  its backend, in a [subpath of its own](#first-party-sign-in-experimental).

It depends on [`jose`](https://github.com/panva/jose) alone, and runs on
Node 22 and later and on other runtimes with WebCrypto and `fetch`.

There is no browser token SDK: a browser app signs in through a BFF, so
tokens never reach the browser.

## Install

```sh
npm install @qauth-labs/node
```

## Use

```ts
import { createClient } from '@qauth-labs/node';

const qauth = createClient({
  issuer: 'https://auth.example.com',
  clientId: 'my-app',
  redirectUri: 'https://app.example.com/callback',
  scopes: ['openid', 'email'],
  clientAuthentication: {
    method: 'client_secret_basic',
    clientSecret: process.env.QAUTH_CLIENT_SECRET!,
  },
});

// GET /login?returnTo=/dashboard
export async function login(request: Request): Promise<Response> {
  const { response } = await qauth.login.start(request);
  return response; // 302 to the authorization server, with the login cookie
}

// GET /callback
export async function callback(request: Request): Promise<Response> {
  const result = await qauth.login.callback(request);
  // result.claims: the verified ID token claims; result.sid: the session id;
  // result.tokens: accessToken, refreshToken, idToken, expiresAt.
  const response = result.redirect(); // 302 to returnTo, the login cookie removed
  const { cookie } = await sessions.create(result, request); // see Sessions below
  response.headers.append('set-cookie', cookie);
  return response;
}
```

`login.start` reads `returnTo` from the request's query unless you pass it,
and takes `prompt`, `maxAge`, `loginHint` and `resource` as options. A refusal
throws a `LoginError` whose `code` says why (`state_mismatch`,
`iss_mismatch`, `iss_missing`, `authorization_error`, `id_token_invalid`, …)
and whose `status` is `400` for the request's fault or `502` for the
server's. No message carries a secret, a code, a state or a token.

### Fastify

```ts
import rateLimit from '@fastify/rate-limit';
import { qauthLogin } from '@qauth-labs/node/fastify';

// First: it limits only routes registered after it, and of those, with
// `global: false`, only the ones that ask.
await app.register(rateLimit, { global: false });

await app.register(qauthLogin, {
  client: qauth,
  // For each of the two routes: 10 requests a minute from one address.
  routeConfig: { rateLimit: { max: 10, timeWindow: '1 minute' } },
  onLogin: async (result, request, reply) => {
    const { cookie } = await sessions.create(result);
    reply.header('set-cookie', cookie);
  },
});
```

It serves `GET /login` and the path of the redirect URI, and redirects to
`returnTo` after `onLogin`. `sessions.create` takes a Web `Request` only to
read the cookie of a session the browser held before; without it, that older
session is not dropped, and simply expires. To answer otherwise, send the reply
in `onLogin` and return it, as in any async Fastify handler
(`return reply.redirect('/welcome')`). Fastify is an optional peer
dependency.

Rate-limit both routes, since [anyone may start a sign-in](#pending-logins).
`routeConfig` sets a limit on them alone, as above; a global limit of the app's
`@fastify/rate-limit` covers them too. The limit counts by `request.ip`. Behind
a proxy that is the proxy's address, and all visitors share one limit, until the
app trusts the proxy: `Fastify({ trustProxy: '10.0.0.5' })`, with the address of
every proxy in front of it. The outermost one must set `X-Forwarded-For` itself,
and not pass on what a visitor sent. Never set `trustProxy: true`. With either
mistake a visitor picks the address they are counted by.

### Express

```ts
import { qauthLogin } from '@qauth-labs/node/express';

const login = qauthLogin({
  client: qauth,
  onLogin: async (result, req, res) => {
    /* start the app's session */
  },
});
app.get('/login', login.start);
app.get('/callback', login.callback);
```

A refusal goes to `next(error)`; Express answers with the error's `status`.
The adapter imports nothing of Express.

## Client authentication

```ts
// A secret, in the Authorization header (form-encoded, RFC 6749 §2.3.1) or the body
{ method: 'client_secret_basic', clientSecret }
{ method: 'client_secret_post', clientSecret }

// private_key_jwt: a private JWK (its alg and kid are used) or a WebCrypto key
{ method: 'private_key_jwt', privateKey: jwk }
{ method: 'private_key_jwt', privateKey: cryptoKey, algorithm: 'ES256', keyId: 'key-1' }

// A public client: PKCE alone
{ method: 'none' }
```

A `private_key_jwt` assertion has the `client-authentication+jwt` type, the
client id as `iss` and `sub`, the issuer identifier as its single audience, a
fresh random `jti` and a 60-second life. `none` and HMAC algorithms are
refused.

## Pending logins

Between `login.start` and the callback the client keeps the `state`, the
`nonce`, the PKCE verifier and `returnTo` in a pending login. The browser
holds only the random key it is stored under, in a `__Host-qauth-login`
cookie (`HttpOnly`, `Secure`, `SameSite=Lax`). A pending login is taken from
the store on the first callback, whatever the outcome, and expires after
`pendingLoginTtlSeconds` (default 600).

One browser holds one login cookie, so a second sign-in started in another
tab replaces the first, and only the later one can finish. A request to the
callback with the cookie but without the matching `state` also uses the
pending login up: the user starts again. A pending login names the issuer and
the client it was started for, and another client that shares the store and the
cookie name refuses it (`login_not_found`).

The default store is this process's memory, bounded in size (10 000 pending
logins by default). Starting a sign-in needs no credentials, so more starts
than that within a pending login's lifetime push the oldest out: rate-limit
the login route. Behind a load balancer, give every instance the same store:

```ts
const pendingLogins: PendingLoginStore = {
  set: (key, login, ttl) =>
    redis.set(`login:${key}`, JSON.stringify(login), 'EX', ttl),
  take: async (key) => {
    const value = await redis.getdel(`login:${key}`); // read and delete in one step
    return value === null ? undefined : JSON.parse(value);
  },
};
```

## Sessions

`createSessionManager` keeps the app's own sessions on the server. The
browser holds a random 256-bit id in a `__Host-qauth-session` cookie
(`HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/`); the access, refresh and ID
tokens live in the store and nowhere else.

```ts
import {
  createRedisSessionStore,
  createSessionManager,
} from '@qauth-labs/node';

const sessions = createSessionManager({
  client: qauth,
  store: createRedisSessionStore(redis), // default: this process's memory
});

// At the callback: a new session under a new id. The session the request's
// cookie named, if any, is dropped, so an id from before the sign-in never
// survives it.
const { session, cookie } = await sessions.create(result, request);

// Any later request
const current = await sessions.get(request); // undefined: not signed in
const accessToken = await current.getAccessToken(); // refreshed when near expiry
const notes = await current.fetch('https://api.example.com/notes'); // Bearer or DPoP
```

`session.fetch` sends the access token to the URL it is given, over `https`
(or `http` on localhost), and follows no redirect unless `init.redirect` asks:
build the URL from your configuration, never from a request.

`getAccessToken` refreshes the token `refreshSkewSeconds` (default 60) before
it expires. However many requests ask at once, one refresh runs: callers in
the process share it, and instances that share the store take its lock, which
outlasts the longest refresh, so a rotated refresh token is never sent twice
(QAuth revokes the whole family of a refresh token used twice). A refused refresh token (`invalid_grant`) ends
the session and throws a `SessionError` with the code `session_ended`; sign
the user in again. A session also ends `ttlSeconds` (default a day) after its
sign-in, whatever its tokens do.

When a store fails, the SDK throws a `SessionError` or a `LoginError` with the
code `store_unavailable`, and not the store's own error, which may hold the
record it was writing, tokens included. Log that one in the store's client,
without the arguments of the command.

### Logout

```ts
// POST /logout
const result = await sessions.logout(current, {
  postLogoutRedirectUri: 'https://app.example.com/signed-out', // registered for the client
  state,
});
return result.redirect(); // 302 to the end-session URL (or `/`), the session cookie removed
```

`logout` revokes the session's refresh token at the revocation endpoint,
authenticated as the client (QAuth revokes its whole family), builds the
RP-initiated logout URL with `id_token_hint`, `client_id`,
`post_logout_redirect_uri` and `state`, and drops the session, even when the
revocation fails (`result.revoked` says). Without an end-session endpoint,
`redirect()` goes to `/`: only the server checks `post_logout_redirect_uri`
against the client's registration, so the SDK never sends the browser there
itself. QAuth accepts revocation from
confidential clients only. An Authority Tree is not a session: signing out
leaves the user's trees as they are.

### Back-channel logout

```ts
// POST /backchannel-logout, the client's backchannel_logout_uri
export const backchannelLogout = (request: Request) =>
  sessions.backchannelLogout(request);
```

It verifies the logout token (OpenID Connect Back-Channel Logout 1.0 §2.6:
the [classical signature](#the-signatures-of-a-hybrid-token) with the issuer's keys, `iss`, `aud`, `iat`, `exp`, `jti`, the
logout event, `sub` or `sid`, no `nonce`, and `typ` `logout+jwt` when typed)
and ends every session of its `sid`: `200` when it did, `400` for a token
that fails a check, `503` when the issuer's keys cannot be read or the store
fails, so the server sends it again. A sign-in that was completing when its `sid`
ended starts no session: `sessions.create` throws a `SessionError` with the code
`session_ended`, and the user signs in again. Sessions are found by `sid`, so register the client
with `backchannel_logout_session_required: true`: a token without a `sid` is
refused. `verifyLogoutToken(token)` and `endSessionBySid(sid, claims.iat)` are there
to build your own route.

### Token exchange

```ts
const delegated = await sessions.exchangeToken(current, {
  audience: 'https://api.example.com', // or resource: [...]
  scope: ['notes:read'],
});
// delegated.accessToken, delegated.issuedTokenType, delegated.scope, delegated.expiresAt
```

The session's access token is the subject token unless you pass
`subjectToken`; `qauth.exchangeToken(request)` does the same without a
session. With DPoP, the exchanged token is bound to the session's key: present
it with `session.fetch(url, init, { accessToken: delegated.accessToken })`. A
refusal throws a `TokenError` whose `code` is the server's error
(`invalid_target`, `invalid_scope`, `invalid_grant`, `invalid_client`, …),
and a request RFC 8693 forbids is not sent (`code` `invalid_request`, with a
`reason` such as `missing_actor_token_type`). QAuth exchanges tokens for
agent clients only.

### DPoP

```ts
const qauth = createClient({ ...config, dpop: true }); // ES256; or { algorithm: 'EdDSA' }
```

Each sign-in gets a key pair of its own, kept with the session in the store.
The code redemption, every refresh and every exchange carry a proof under it,
and `session.fetch` presents the token as `DPoP` with a proof for the
request. A `use_dpop_nonce` answer is retried once with the server's nonce,
which is remembered per origin. A sign-in whose tokens the server did not
bind is refused (`dpop_unsupported`). A DPoP-bound token works only with its
key: call APIs through `session.fetch`.

### Session stores

The memory store (`createMemorySessionStore`) fits one instance; sessions do
not survive a restart. With several instances, share a store:
`createRedisSessionStore(client, { keyPrefix })` needs only `get` and `eval`,
which an `ioredis` client has. Every write is one atomic script; on Redis
Cluster, use a prefix with a hash tag, such as `{qauth}:`. For `node-redis`:

```ts
const store = createRedisSessionStore({
  get: (key) => client.get(key),
  eval: (script, keys, ...args) =>
    client.eval(script, {
      keys: args.slice(0, keys),
      arguments: args.slice(keys),
    }),
});
```

Apps may share a store: each record names the issuer and client it signed in
with, and a manager reads, refreshes, signs out and ends by `sid` only its
own. A store of your own implements `SessionStore` (`get`, `set`, `replace`,
`delete`, `findBySid`, `lock`, `unlock`), and `markEnded` and `endedAt`, which are
optional: without them, a sign-in that was completing when its `sid` ended
starts a session. The tokens in it are credentials:
keep the store private to the app, and encrypted at rest where the platform
offers it.

| Option               | Default                                          | Meaning                                                                                                                                |
| -------------------- | ------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------- |
| `client`             | required                                         | The client the sessions sign in with                                                                                                   |
| `store`              | memory                                           | The session store                                                                                                                      |
| `cookie`             | `{ name: '__Host-qauth-session', secure: true }` | `secure: false` (name `qauth-session`) only for plain-http development                                                                 |
| `ttlSeconds`         | `86400`                                          | 300 to 2 592 000: the session's life from its sign-in                                                                                  |
| `refreshSkewSeconds` | `60`                                             | 0 to 600                                                                                                                               |
| `refreshLockSeconds` | `60`, or longer for a slow client                | 5 to 300: how long a refresh holds the lock, and others wait; at least 3 × the client's `httpTimeoutMs` and a second, or it is refused |
| `fetch`              | the platform's                                   | What `session.fetch` calls                                                                                                             |
| `logger`             | none                                             | `warn(message, fields)` when a session ends; never a token                                                                             |

## The signatures of a hybrid token

QAuth signs an ID token and a logout token with a classical signature and, by
default, with two detached post-quantum signatures as well, ML-DSA-87 and
SLH-DSA-SHA2-128f. **This SDK checks the classical signature only.** It does not
read the detached ones, which come beside the token (`id_token_pqc_signature` and
`id_token_pqc_hbs_signature` in the token response, `logout_token_pqc_signature`
and `logout_token_pqc_hbs_signature` in the logout request), and does not fetch
them from the server's signature endpoint. So a hybrid token is worth no more to
this SDK than its classical signature.

To have a post-quantum signature checked today, let QAuth sign the client's
tokens with ML-DSA alone:

1. Run the app on a runtime whose Web Crypto has ML-DSA.
   [Node.js has it from 24.7.0 on](https://nodejs.org/docs/latest-v24.x/api/webcrypto.html),
   with OpenSSL 3.5 or later, and still marks it as under active development;
   Node.js 22 does not have it. For another runtime, see its own documentation.
   Without it the SDK can check no ML-DSA token: every sign-in and every
   back-channel logout fails with the code `jwks_unavailable`.
2. Register the client with `id_token_signed_response_alg` set to `ML-DSA-44`,
   `ML-DSA-65` or `ML-DSA-87`
   ([how](https://docs.qauth.dev/integrate/oauth-flow/#choosing-the-algorithm-of-id-tokens-and-access-tokens)).
   QAuth then signs its ID tokens and its logout tokens with that algorithm. The
   realm needs [a key for it](https://docs.qauth.dev/operate/keys/#keys-for-plain-ml-dsa-tokens),
   which its operator creates first.
3. Set `idTokenSigningAlgorithms` to the same algorithm, and to nothing else:

```ts
const qauth = createClient({
  ...config,
  idTokenSigningAlgorithms: ['ML-DSA-87'], // the client's id_token_signed_response_alg
});
```

Do not leave the third step out. Without it the SDK takes every algorithm the
server lists and this SDK verifies, so a token with a forged classical signature
would still pass.

**For an app in use**, set the option before the registration changes, to the
algorithm of its tokens today and the new one, such as `['ES384', 'ML-DSA-87']`.
Some minutes after the realm got its key, when the app can have read it, change
the registration. Then take the old algorithm out. With the option unset, a
running app goes by the server's metadata, which it keeps for up to an hour
(`discoveryCacheSeconds`). It may refuse the new tokens for that long, and QAuth
does not send a refused logout token again.

An ML-DSA token carries no classical signature and no second post-quantum one, so
it holds only while ML-DSA holds, and it is larger. Read
[what you give up](https://docs.qauth.dev/integrate/oauth-flow/#choosing-the-algorithm-of-id-tokens-and-access-tokens)
before you choose it.

## Configuration

| Option                     | Default                                        | Meaning                                                                                  |
| -------------------------- | ---------------------------------------------- | ---------------------------------------------------------------------------------------- |
| `issuer`                   | required                                       | The issuer identifier, exactly as the server's metadata gives it                         |
| `clientId`                 | required                                       | The client's id                                                                          |
| `redirectUri`              | required                                       | The registered redirect URI                                                              |
| `clientAuthentication`     | required                                       | See above                                                                                |
| `scopes`                   | `['openid']`                                   | With `openid`, the callback requires and validates an ID token                           |
| `pendingLogins`            | memory                                         | The pending-login store                                                                  |
| `pendingLoginTtlSeconds`   | `600`                                          | 60 to 3600                                                                               |
| `cookie`                   | `{ name: '__Host-qauth-login', secure: true }` | `secure: false` (name `qauth-login`) only for plain-http development                     |
| `idTokenSigningAlgorithms` | the server's, those this SDK verifies          | Never `none` or an HMAC algorithm; [ML-DSA alone](#the-signatures-of-a-hybrid-token)     |
| `clockToleranceSeconds`    | `60`                                           | 0 to 300                                                                                 |
| `discoveryCacheSeconds`    | `3600`                                         | How long the server's metadata is kept, at most a day                                    |
| `httpTimeoutMs`            | `10000`                                        | The time limit of each call to the server                                                |
| `fetch`                    | the platform's                                 | The `fetch` to call the server with                                                      |
| `dpop`                     | off                                            | `true` (ES256) or `{ algorithm: 'ES256' \| 'EdDSA' }`: DPoP-bound tokens                 |
| `logger`                   | none                                           | `warn(message, fields)` for each refusal; the fields hold codes, never secrets or tokens |

The issuer must use `https` (`http` only on `localhost`, and then its
endpoints only on this machine too). Its metadata is read
from `<issuer>/.well-known/openid-configuration`, and its `issuer` must equal
the configured one. Every call to the server is bounded in time and size and
follows no redirect.

## First-party sign-in (experimental)

> **Experimental.** `@qauth-labs/node/first-party`, item
> [`node-first-party`](https://docs.qauth.dev/reference/experimental-features/#node-first-party),
> is outside QAuth's 1.0 stability promise, as the endpoint it calls is: it may
> change in a minor release, without a deprecation window. The rest of this
> package never imports it.

For the backend of a native app (iOS, Android, desktop) that shows its own
sign-in screens. The app sends each answer to its backend, and the backend runs
the sign-in at QAuth's authorization challenge endpoint
([ADR-017](https://docs.qauth.dev/reference/records/adr/017-first-party-login/)).
It is not for web front-ends, third-party apps, MCP clients or agents.

```ts
import { createFirstPartyClient } from '@qauth-labs/node/first-party';

const qauth = await createFirstPartyClient({
  issuer: 'https://auth.example.com',
  clientId: 'my-native-app',
  signingKey: JSON.parse(process.env.QAUTH_CLIENT_JWK!), // private_key_jwt
  steps: ['password', 'password_reset', 'email_code', 'new_password', 'totp'],
  redirectUri: 'https://app.example.com/auth/callback', // claimed by the app
  store, // createRedisFirstPartyStore(redis) for several instances
});

const result = await qauth.signInWithPassword({
  sessionKey: appSession.id,
  identifier,
  password,
  endUser: {
    peerAddress: req.socket.remoteAddress,
    forwardedFor: req.headers['x-forwarded-for'],
    trustedProxies: ['10.0.0.0/8'],
  },
});
// result.kind: 'tokens' | 'step' | 'redirect_to_web' | 'failed'
```

It refuses to start on a server that does not advertise the endpoint. PKCE, the
client assertion with the user's address, the `iss` check, one round at a time
per `sessionKey` and DPoP are built in; tokens and handles stay in the store.
[First-party sign-in](https://docs.qauth.dev/sdks/first-party/) is the guide: every
function, the steps, what a call returns, and the same over raw HTTP for other
languages.

## Test vectors

The SDK runs the shared, language-neutral vectors of
[`test-vectors/`](../../../test-vectors/SDKS.md): `pkce/s256`,
`client/redirect-response`, `client/private-key-jwt`, `client/id-token`,
`client/token-exchange-request` and `client/logout-token`, and for the
experimental subpath `first-party/challenge-request`,
`first-party/challenge-response` and `first-party/end-user-ip`
(`vectors/claims.json`, `vectors/adapter.ts`).
