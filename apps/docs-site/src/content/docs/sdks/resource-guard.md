---
title: resource-guard
description: Protect an API or an MCP server with @qauth-labs/resource-guard.
sidebar:
  order: 1
lastVerified: '2026-12-31'
---

> **Package:** `@qauth-labs/resource-guard`, at QAuth's version. DPoP-bound tokens and the
> delegation chain need 0.3.1 or later. **Stability:** stable from QAuth 1.0
> ([ADR-018](/reference/records/adr/018-1-0-scope-and-stability/) §6); before 1.0 a minor release
> may change it.

`resource-guard` is the SDK of a resource server: an API or an MCP server that accepts QAuth's
access tokens. It checks each token, serves the resource's metadata so a client can find the
authorization server, and answers a refused request with the challenge OAuth clients expect.

It checks the token's signature against QAuth's published keys, its issuer, its expiry, that its
audience names this resource, and its scopes. A token minted for another resource is refused, and
the guard never forwards a token anywhere.

## Protect an API in ten minutes

You need Node.js 22 or later, Docker with Compose, `openssl`, `curl` and `jq`.

**1. Start QAuth.**

```sh
git clone https://github.com/qauth-labs/qauth.git && cd qauth
cp .env.docker.example .env
openssl rand -base64 32   # the key-encryption key (KEK)
```

In `.env`, set `DB_PASSWORD` and `REDIS_PASSWORD` to two passwords of letters and digits
(`openssl rand -hex 24` makes one), `KEK` to the output above, and `JWT_ISSUER=http://localhost:3000`. Then:

```sh
docker compose up -d
curl -s http://localhost:3000/ready | jq .status   # "ok" once it has started
```

Step 1 of the [MCP Quickstart](/integrate/mcp-quickstart/) explains each setting.

**2. Register a client that calls your API.** A machine client uses the `client_credentials`
grant. Its `audience` is your API's URL, which becomes the token's `aud`:

```json title="api-caller.json"
{
  "realm": "master",
  "clients": [
    {
      "client_id": "api-caller",
      "name": "API caller",
      "grant_types": ["client_credentials"],
      "scopes": ["notes:read", "notes:write"],
      "audience": ["http://localhost:4000"],
      "token_endpoint_auth_method": "client_secret_basic"
    }
  ]
}
```

```sh
docker compose exec -T auth-server sh -c 'cat > /tmp/api-caller.json' < api-caller.json
docker compose exec auth-server node seed-oauth-clients.js --manifest=/tmp/api-caller.json
```

The seed prints the client's secret once: set `SECRET` to it for step 4.

**3. Guard the API.** In a new Node.js project, an ES module so `server.ts` may use top-level
`await`:

```sh
npm init -y && npm pkg set type=module
npm install @qauth-labs/resource-guard fastify
```

```ts title="server.ts"
import { resourceGuardPlugin } from '@qauth-labs/resource-guard/fastify';
import Fastify from 'fastify';

const app = Fastify();

await app.register(resourceGuardPlugin, {
  // This API's URL: every token must carry it in `aud`.
  resource: 'http://localhost:4000',
  // QAuth's issuer, exactly as its discovery document names it.
  authorizationServer: 'http://localhost:3000',
  scopesSupported: ['notes:read', 'notes:write'],
});

// A valid token for this API, with any scope:
app.get('/whoami', { preHandler: app.requireBearer }, async (request) => ({
  sub: request.tokenClaims?.sub,
  scopes: request.tokenClaims?.scopes,
}));

// A valid token that also carries `notes:read`:
app.get(
  '/notes',
  { preHandler: app.requireScopes('notes:read') },
  async () => []
);

await app.listen({ port: 4000 });
```

```sh
npx tsx server.ts
```

**4. Call it.** Get a token and send it:

```sh
TOKEN=$(curl -s -u "api-caller:$SECRET" http://localhost:3000/oauth/token \
  -d grant_type=client_credentials -d resource=http://localhost:4000 -d scope=notes:read \
  | jq -r .access_token)
curl -s http://localhost:4000/notes -H "Authorization: Bearer $TOKEN"
```

Without a token, the API answers `401` with a `WWW-Authenticate` challenge that points at its
metadata document, `http://localhost:4000/.well-known/oauth-protected-resource`. With a token that
lacks `notes:read`, it answers `403 insufficient_scope`.

The [`guarded-api` example](https://github.com/qauth-labs/qauth/tree/main/examples/guarded-api)
is this API with notes per user, DPoP and the delegation chain, and CI runs it against QAuth on
every change.

## Protect an MCP server

An MCP server is a resource server too, and the MCP authorization profile asks for exactly what
the guard does: the metadata document, audience-bound tokens, and the challenges that let a client
discover QAuth, register and sign the user in. The [MCP Quickstart](/integrate/mcp-quickstart/)
walks through it end to end with the `memory-mcp` example server, and connects an MCP client to it.

Name one scope per operation, and list them in `scopesSupported`: the challenge on a refused
request advertises the scopes the operation needs, so the client asks for them in one round.

## Without Fastify

The framework-agnostic core works in any Node.js server:

```ts
import { ResourceGuard, ResourceGuardError } from '@qauth-labs/resource-guard';

const guard = new ResourceGuard({
  resource: 'https://api.example.com',
  authorizationServer: 'https://auth.example.com',
});

try {
  const claims = await guard.authenticate(req.headers.authorization, [
    'notes:read',
  ]);
  // claims.sub, claims.clientId, claims.scopes, …
} catch (error) {
  if (!(error instanceof ResourceGuardError)) throw error;
  res.statusCode = error.statusCode; // 401 or 403
  res.setHeader('WWW-Authenticate', guard.challengeHeader(error));
  res.end();
}
```

Serve `guard.getProtectedResourceMetadata()` at `guard.getMetadataPath()` yourself. With DPoP (from
0.3.1), pass the request's `dpop` header, `method` and `url` as
`authenticate`'s third argument, and answer a `DpopProofError` that carries a `nonce` with that
nonce in the `DPoP-Nonce` header; the package's README shows it.

## DPoP-bound tokens

_From 0.3.1._ A client that holds a DPoP key gets tokens bound to it: the token names the key's thumbprint in
`cnf.jkt`, and every request carries a fresh proof of the key in the `DPoP` header. A stolen copy
of the token is useless without the key. The `dpop` option says what the guard accepts:

| `dpop`          | Bearer token | DPoP-bound token with a valid proof | DPoP-bound token sent as `Bearer` |
| --------------- | ------------ | ----------------------------------- | --------------------------------- |
| `off` (default) | accepted     | refused                             | refused                           |
| `accept`        | accepted     | accepted                            | refused                           |
| `required`      | refused      | accepted                            | refused                           |

The proof's `htu` is checked against the origin of `resource` and the request's path, never the
`Host` header: serve the API at the path its `resource` names. Behind several instances, share a
replay store (`dpopReplayStore`) so a proof is accepted once across all of them.

## Delegated tokens

_From 0.3.1._ An agent that acts for a user exchanges the user's token for one of its own (RFC 8693 token
exchange). That token keeps the user as `sub` and names the agent in `act`. The guard hands the
chain over as `request.tokenClaims.actors`, the current actor first:

```ts
app.get(
  '/notes',
  { preHandler: app.requireScopes('notes:read') },
  async (request) => {
    const actor = request.tokenClaims?.actors[0]?.sub; // the agent's client_id, or undefined
    // Decide on the user (`sub`) and the current actor; keep the rest for the audit trail.
  }
);
```

An empty list means the token is not delegated. `maxActDepth` (4 by default) caps the chain.

`allowDelegation: false` refuses every token that has `act`. While the operator has the
[Authority Tree](/integrate/agent-authorization/#the-act-claim-shape) on, **that is every token of a
tree, the first one too**: the token an agent gets from a person's approval names that agent in
`act`, as does each refresh of it. So leave the option at `true` for a resource that agents call.
[Agent authorization](/integrate/agent-authorization/) explains how QAuth mints these tokens.

## The JWKS rule

A resource server that verifies QAuth's tokens itself follows one rule: cache the JWKS for at most
5 minutes, fetch it again for an unknown `kid` at most once a minute, and drop every key the JWKS no
longer lists. The guard follows it by default (`jwksCacheTtlMs` 300000, `jwksUnknownKidCooldownMs`
60000), and refuses a longer cache unless you set `dangerouslyAllowJwksCacheAboveFiveMinutes`.
[Caching the JWKS](/integrate/oauth-flow/#caching-the-jwks) explains why, and how a retired key
leaves.

## QAuth's addresses

The guard trusts the keys it reads from QAuth, and sends QAuth access tokens and its own client
secret when it introspects. From 0.4.2:

- **It follows no redirect of the introspection call.** Set the final address. A redirect, such as
  one from `http` to `https`, is an `IntrospectionError`. The key fetch never followed one. A
  `fetch` of your own must pass on the `redirect` option it is given.
- **It warns about plain `http`.** When the guard is made, `authorizationServer`, `jwksUri`,
  `introspectionEndpoint` and `securityEvents.jwksUri` each log one warning if the address is
  neither `https` nor `http` on `localhost`, `127.0.0.1` or `[::1]`. The guard still works.
  `JwtValidator` and `IntrospectionValidator` check their own address the same way.

Inside a container network QAuth is often `http://auth-server:3000`. Where only you can listen on
that network, `dangerouslyAllowPlainHttp: true` says that `http` is intended and turns the warning
off. A later minor release may refuse plain `http` without it.

## Errors

| Situation                                        | Answer                                                    | Class                      |
| ------------------------------------------------ | --------------------------------------------------------- | -------------------------- |
| No token                                         | `401`, a bare `Bearer` challenge with `resource_metadata` | `MissingTokenError`        |
| A bad, expired or foreign token                  | `401`, `error="invalid_token"`                            | `InvalidTokenError`        |
| A valid token without the scopes                 | `403`, `error="insufficient_scope"` and the scopes needed | `InsufficientScopeError`   |
| A DPoP proof that fails a check                  | `401`, `DPoP error="invalid_dpop_proof"`                  | `DpopProofError`           |
| An introspection call or a signature fetch fails | `503` from the Fastify plugin, no challenge               | `IntrospectionError`       |
| Options that cannot work                         | Thrown at start-up                                        | `ResourceGuardConfigError` |

No answer says which check failed, and the token never appears in an answer or a log. A failure on
QAuth's side is never blamed on the client's token, so a client does not refresh in a loop.

## Reference

The package's [README](https://github.com/qauth-labs/qauth/blob/main/libs/sdk/resource-guard/README.md)
has every option: introspection mode, hybrid post-quantum tokens, retired keys and the security
events that drop them at once, and the security model.
