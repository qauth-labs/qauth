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
  `max_age` was sent. The session id (`sid`) is kept.
- **Client authentication** with `client_secret_basic`, `client_secret_post`,
  `private_key_jwt` (a fresh `jti` and a 60-second life for each assertion),
  or none for a public client, which PKCE protects.
- **Single-use pending logins** that expire in minutes, in a store you choose.
- **Only relative `returnTo` paths**: an absolute or protocol-relative one is
  refused, so the login route is never an open redirect.
- **Web-standard `Request` and `Response`**, plus short adapters for Fastify
  and Express.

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
  response.headers.append('set-cookie', await startAppSession(result));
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
import { qauthLogin } from '@qauth-labs/node/fastify';

await app.register(qauthLogin, {
  client: qauth,
  onLogin: async (result, request, reply) => {
    reply.header('set-cookie', await startAppSession(result));
  },
});
```

It serves `GET /login` and the path of the redirect URI, and redirects to
`returnTo` after `onLogin`. Rate-limit both routes: the app's global
`@fastify/rate-limit` covers them, and `routeConfig` (for example
`{ rateLimit: { max: 10, timeWindow: '1 minute' } }`) sets a tighter limit on
them alone. To answer otherwise, send the reply in `onLogin`
and return it, as in any async Fastify handler
(`return reply.redirect('/welcome')`). Fastify is an optional peer
dependency.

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
pending login up: the user starts again.

The default store is this process's memory, bounded in size (10 000 pending
logins by default). Starting a sign-in needs no credentials, so more starts
than that within a pending login's lifetime push the oldest out: rate-limit
the login route. Behind a load balancer, give every instance the same store:

```ts
const pendingLogins: PendingLoginStore = {
  set: (key, login, ttl) => redis.set(`login:${key}`, JSON.stringify(login), 'EX', ttl),
  take: async (key) => {
    const value = await redis.getdel(`login:${key}`); // read and delete in one step
    return value === null ? undefined : JSON.parse(value);
  },
};
```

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
| `idTokenSigningAlgorithms` | the server's, those this SDK verifies          | Never `none` or an HMAC algorithm                                                        |
| `clockToleranceSeconds`    | `60`                                           | 0 to 300                                                                                 |
| `discoveryCacheSeconds`    | `3600`                                         | How long the server's metadata is kept, at most a day                                    |
| `httpTimeoutMs`            | `10000`                                        | The time limit of each call to the server                                                |
| `fetch`                    | the platform's                                 | The `fetch` to call the server with                                                      |
| `logger`                   | none                                           | `warn(message, fields)` for each refusal; the fields hold codes, never secrets or tokens |

The issuer must use `https` (`http` only on `localhost`, and then its
endpoints only on this machine too). Its metadata is read
from `<issuer>/.well-known/openid-configuration`, and its `issuer` must equal
the configured one. Every call to the server is bounded in time and size and
follows no redirect.

## Test vectors

The SDK runs the shared, language-neutral vectors of
[`test-vectors/`](../../../test-vectors/SDKS.md): `pkce/s256`,
`client/redirect-response`, `client/private-key-jwt` and `client/id-token`
(`vectors/claims.json`, `vectors/adapter.ts`).
