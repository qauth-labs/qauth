# @qauth-labs/resource-guard

> Targets the **MCP Authorization** specification, **revision 2026-07-28**, and
> **RFC 9728** (OAuth 2.0 Protected Resource Metadata).

The resource-server (RS) side SDK for protecting an **MCP server** with a
self-hosted **[QAuth](../../../README.md)** OAuth 2.1 authorization server.

Drop it into an MCP server and you get spec-correct OAuth in minutes:

- **RFC 9728** Protected Resource Metadata at
  `/.well-known/oauth-protected-resource[/<path>]`
- **RFC 6750 §3** `401` / `403` `WWW-Authenticate: Bearer` challenges, with the
  `resource_metadata` pointer (and the well-known doc as the fallback per MCP
  2026-07-28)
- **Scope guidance on the first 401**: the scopes the operation needs are
  advertised on the credential-absent `401` as well as the `403`, so a client
  authorizes in one round instead of fetching PRM and guessing. A resource with
  one scope per operation advertises all of them (see
  [One scope per operation](#one-scope-per-operation)). `offline_access`
  is filtered out of both advertisement surfaces — it concerns refresh-token
  issuance at the AS, not access to this resource
- Bearer-token validation in two modes — local **JWT** verification against the
  QAuth JWKS, or **RFC 7662** introspection. Sender-constrained (DPoP-bound or
  certificate-bound) tokens are refused; see [Security model](#security-model)
- **No token passthrough**: tokens not audience-bound to this resource
  (**RFC 8707**) are rejected, and the inbound token is never forwarded upstream
- **Step-up** `403 insufficient_scope` scope challenges for incremental consent

It ships both a **Fastify 5 plugin** and a **framework-agnostic core**
(`ResourceGuard`) for non-Fastify hosts.

> Targets the MCP Authorization profile **revision 2026-07-28** and QAuth's AS
> contract (JWKS at `/.well-known/jwks.json`, discovery at
> `/.well-known/oauth-authorization-server`, introspection at
> `/oauth/introspect`). See [ADR-007](../../../docs/adr/007-mcp-first-positioning.md).

## Install

```bash
pnpm add @qauth-labs/resource-guard
# The Fastify entry also needs fastify@5 (an optional peer dependency).
pnpm add fastify
```

Two entry points: `@qauth-labs/resource-guard` is the framework-agnostic core
and never imports Fastify; `@qauth-labs/resource-guard/fastify` is the Fastify 5
plugin. `jose` comes with the package.

## Quick start (Fastify)

```ts
import Fastify from 'fastify';
import { resourceGuardPlugin } from '@qauth-labs/resource-guard/fastify';

const app = Fastify();

await app.register(resourceGuardPlugin, {
  // This resource's canonical URL — the `aud` every accepted token must carry.
  resource: 'https://memory.mcp.example.com',
  // Your QAuth instance (the issuer identifier).
  authorizationServer: 'https://auth.example.com',
  // Default scopes required for any protected route.
  requiredScopes: ['mcp:read'],
  // 'jwt' (default, offline) | 'introspection' (RFC 7662, online).
  validationMode: 'jwt',
});

// Require a valid, audience-bound bearer carrying the default scopes:
app.get('/mcp/memory', { preHandler: app.requireBearer }, async (req) => {
  return { subject: req.tokenClaims?.sub };
});

// Step-up: this route additionally requires `mcp:write`. A token missing it
// gets a 403 insufficient_scope challenge advertising the full required set.
app.put('/mcp/memory/:key', { preHandler: app.requireScopes('mcp:write') }, async (req) => {
  return { ok: true };
});
```

Registering the plugin automatically:

1. serves the RFC 9728 metadata document (`GET /.well-known/oauth-protected-resource`,
   plus the nested path for a path-bearing `resource`),
2. decorates the instance with `resourceGuard`, `requireBearer`, and `requireScopes(...)`,
3. converts guard failures into the correct Bearer challenge responses.

The validated claims are available on `request.tokenClaims`
(`{ sub, clientId, scopes, audience, issuer, expiresAt, issuedAt, raw }`).

### Several resources in one app

A Fastify scope carries one guard. Register each further guard, together with the
routes it protects, in an encapsulated child scope; there the decorators refer to
that scope's guard. A second registration on the same scope fails at boot with
`ResourceGuardConfigError`.

```ts
await app.register(async (admin) => {
  await admin.register(resourceGuardPlugin, {
    resource: 'https://mcp.example.com/admin',
    authorizationServer: 'https://auth.example.com',
    requiredScopes: ['mcp:admin'],
  });
  admin.get('/admin', { preHandler: admin.requireBearer }, async () => ({ ok: true }));
});
```

### One scope per operation

An MCP server often gives each tool its own scope and requires none of every
request. List every scope in `scopesSupported` and leave `requiredScopes` empty:
any valid, audience-bound token passes `requireBearer`, and each tool call checks
its own scope once the request body names the tool.

```ts
import { ResourceGuardError } from '@qauth-labs/resource-guard';
import { resourceGuardPlugin, sendBearerChallenge } from '@qauth-labs/resource-guard/fastify';

const TOOL_SCOPES = new Map([
  ['notes.search', 'notes:read'],
  ['notes.create', 'notes:write'],
  ['notes.delete', 'notes:delete'],
]);

await app.register(resourceGuardPlugin, {
  resource: 'https://notes.mcp.example.com',
  authorizationServer: 'https://auth.example.com',
  // Advertised, never required of every request.
  scopesSupported: [...TOOL_SCOPES.values()],
});

app.post('/mcp', { preHandler: app.requireBearer }, async (request, reply) => {
  const { method, params } = request.body as { method: string; params?: { name?: string } };
  if (method === 'tools/call') {
    // A tool the map does not name is refused, never run unchecked.
    const scope = TOOL_SCOPES.get(params?.name ?? '');
    if (scope === undefined) {
      return reply.code(400).send({ error: 'unknown tool' });
    }
    try {
      // A token without the tool's scope gets a 403 naming that scope only.
      app.resourceGuard.assertScopes(request.tokenClaims!, [scope]);
    } catch (error) {
      if (error instanceof ResourceGuardError) {
        return sendBearerChallenge(app.resourceGuard, reply, error);
      }
      throw error;
    }
  }
  // …dispatch the request. Other methods (`initialize`, `tools/list`, …) need
  // only the valid token checked above; give one that needs a scope its own check.
});
```

The metadata document lists every tool's scope as `scopes_supported`. A request
without a token gets a `401` that names them all, because the guard answers it
before the body says which tool is called:

```
WWW-Authenticate: Bearer scope="notes:read notes:write notes:delete",
                  resource_metadata="https://notes.mcp.example.com/.well-known/oauth-protected-resource"
```

A route behind `requireScopes(...)` still names only its own scopes and
`requiredScopes` on its `401` and `403`. `scopesSupported` defaults to
`requiredScopes` and must hold every entry of it, or the guard throws
`ResourceGuardConfigError`. The core works the same way without Fastify:
`guard.authenticate(header)`, then `guard.assertScopes(claims, [scope])`.

## The handshake (what an MCP client sees)

```
client → GET /mcp/memory                         (no token)
server → 401  WWW-Authenticate: Bearer scope="mcp:read",
              resource_metadata="https://…/.well-known/oauth-protected-resource"
client → GET /.well-known/oauth-protected-resource
server → 200  { resource, authorization_servers: ["https://auth.example.com"], … }
client → (discovers AS, runs authorization_code + PKCE against QAuth, gets a
          token with aud=https://memory.mcp.example.com)
client → GET /mcp/memory   Authorization: Bearer <token>
server → 200  ✅  (resource-guard verified signature, issuer, audience, scopes)
```

## Validation modes

### `jwt` (default, recommended)

Verifies the bearer locally against the QAuth JWKS using `jose`
(`createRemoteJWKSet`). Checks the EdDSA signature, `iss`, `exp`, and that
`aud` contains this resource. No per-request call to the AS. The JWKS is cached
in-process; control freshness with `jwksCacheTtlMs` (default 5 min) so rotated
AS keys are picked up automatically.

### `introspection` (RFC 7662)

Verifies the bearer locally exactly as `jwt` mode does, then calls the QAuth
introspection endpoint for the authoritative verdict — use for near-real-time
revocation (or to receive the detached PQC signature QAuth delivers over
introspection). Only a token that passes the local check is introspected: the
AS never reports a token it did not sign as active, so a made-up bearer is
refused here without spending one of the RS's rate-limited introspection
calls. If the JWKS cannot be fetched, the token is introspected anyway rather
than refused. For an AS that issues opaque tokens, set
`introspectionLocalCheck: false`; every bearer is then introspected, so rate-limit
your own callers. QAuth limits introspection per caller address
(`INTROSPECT_RATE_LIMIT`, 30 per minute by default), so size it for this RS's
traffic. Requires confidential client credentials (RFC 7662 mandates client
authentication):

```ts
await app.register(resourceGuardPlugin, {
  resource: 'https://memory.mcp.example.com',
  authorizationServer: 'https://auth.example.com',
  validationMode: 'introspection',
  introspectionClient: {
    clientId: process.env.INTROSPECT_CLIENT_ID!,
    clientSecret: process.env.INTROSPECT_CLIENT_SECRET!,
  },
});
```

Even though QAuth only returns `active: true` to an audience-authoritative
introspection client, `resource-guard` re-checks `aud` locally as defence-in-depth,
so the no-passthrough guarantee never depends solely on AS-side configuration.

## Configuration

| Option                    | Type                         | Default                                        | Notes                                                               |
| ------------------------- | ---------------------------- | ---------------------------------------------- | ------------------------------------------------------------------- |
| `resource`                | `string` (required)          | —                                              | Resource identifier; `aud` tokens must carry (RFC 8707)             |
| `authorizationServer`     | `string` (required)          | —                                              | QAuth issuer identifier                                             |
| `requiredScopes`          | `string[]`                   | `[]`                                           | Default scopes for any protected route                              |
| `scopesSupported`         | `string[]`                   | `requiredScopes`                               | Every scope the resource understands; advertised, never required    |
| `validationMode`          | `'jwt' \| 'introspection'`   | `'jwt'`                                        | Token-validation strategy                                           |
| `jwksUri`                 | `string`                     | `${authorizationServer}/.well-known/jwks.json` | Both modes: introspection verifies locally first                    |
| `jwksCacheTtlMs`          | `number`                     | `300000`                                       | JWKS cache/cooldown                                                 |
| `introspectionEndpoint`   | `string`                     | `${authorizationServer}/oauth/introspect`      | Introspection mode                                                  |
| `introspectionClient`     | `{ clientId, clientSecret }` | —                                              | **Required** in introspection mode                                  |
| `introspectionLocalCheck` | `boolean`                    | `true`                                         | Verify locally before introspecting; `false` only for opaque tokens |
| `allowedAlgorithms`       | `string[]`                   | `['EdDSA']`                                    | Pinned to defend against alg-confusion                              |
| `metadataCacheControl`    | `string`                     | `public, max-age=3600`                         | `Cache-Control` for the PRM document                                |
| `fetch`                   | `FetchLike`                  | global `fetch`                                 | Injectable (tests / SSRF-guarded client)                            |

## Framework-agnostic core

```ts
import { ResourceGuard, ResourceGuardError } from '@qauth-labs/resource-guard';

const guard = new ResourceGuard({
  resource: 'https://memory.mcp.example.com',
  authorizationServer: 'https://auth.example.com',
  requiredScopes: ['mcp:read'],
});

try {
  const claims = await guard.authenticate(req.headers.authorization, ['mcp:write']);
  // claims.sub, claims.scopes, claims.audience, …
} catch (err) {
  if (err instanceof ResourceGuardError) {
    res.statusCode = err.statusCode; // 401 | 403
    res.setHeader('WWW-Authenticate', guard.challengeHeader(err));
    res.end();
  }
}
```

- `guard.getProtectedResourceMetadata()` — the RFC 9728 document to serve.
- `guard.getMetadataPath()` / `getMetadataUrl()` — well-known path / absolute URL.
- `guard.assertScopes(claims, ['mcp:write'])` — mid-handler step-up check.

## Security model

- **Audience binding (RFC 8707).** Both validators reject any token whose `aud`
  does not include `resource`. This is the no-passthrough control: a token
  minted for another resource cannot be replayed here.
- **No upstream forwarding.** The core only validates and returns _claims_; it
  never returns the raw token to a call site or forwards it to upstream APIs.
- **Algorithm pinning.** JWT mode accepts `EdDSA` only by default, closing
  algorithm-confusion attacks.
- **Sender-constrained tokens are refused.** A token bound to a key, DPoP-bound
  (`cnf.jkt`, RFC 9449) or certificate-bound (`cnf["x5t#S256"]`, RFC 8705), is
  refused with `401 invalid_token` in both modes, because this version verifies
  no proof of possession. JWT mode refuses any token that carries `cnf`;
  introspection mode refuses a response that carries `cnf` or whose
  `token_type` is present and is not `Bearer` (compared ignoring case), so a
  bound type another authorization server names differently is refused too. Accepting such a token as a plain bearer would let anyone who copied
  it use it (RFC 9449 §7.2). The `DPoP` authorization scheme is not accepted
  either: it gets the same bare `Bearer` challenge as a request without a token
  (RFC 6750 §3.1), and the thrown `MissingTokenError` names the scheme. A
  client that calls a resource server on this SDK must use unbound tokens: it
  sends no `DPoP` proof to the token endpoint. With QAuth, three kinds of token
  are always bound, so they cannot be used here until this SDK verifies DPoP
  proofs: the tokens of a client marked `dpop_bound_access_tokens`, a token
  exchanged from a DPoP-bound subject token, and an access token issued for a
  `cnf`-bound ID-JAG. DPoP proof support is planned.
- **Exact scope matching.** Scopes are compared exactly and case-sensitively
  (RFC 6749 §3.3) — no prefix or wildcard semantics. QAuth's scope vocabulary
  declares no scope hierarchy (no scope implies another), so the MCP 2026-07-28
  requirement that servers account for hierarchies is satisfied by construction.
  A host whose own vocabulary _is_ hierarchical must list the implied scopes
  itself in `requiredScopes` / `requireScopes(...)`.
- **Fail closed.** Transport errors, non-2xx introspection responses, malformed
  tokens, and unknown signing keys all fail validation. Error reasons are short
  and non-sensitive; **the token is never echoed** in a challenge or a log.

## Runnable example

A minimal MCP-style memory server is in [`examples/memory-mcp/server.ts`](./examples/memory-mcp/server.ts).
It is the RS half of the Claude Code → QAuth → MCP quickstart:

```bash
QAUTH_ISSUER=http://localhost:3000 \
MCP_RESOURCE=http://localhost:8088 \
npx tsx examples/memory-mcp/server.ts
```

## Standards

RFC 9728 (Protected Resource Metadata) · RFC 8707 (Resource Indicators) ·
RFC 7662 (Token Introspection) · RFC 6750 §3 (Bearer challenges) ·
RFC 8414 (AS Metadata) · MCP Authorization 2026-07-28.

## Testing

```bash
pnpm nx test resource-guard
pnpm nx build resource-guard
```

`nx test resource-guard` first runs the shared test vectors this package claims in
`vectors/claims.json`: the RFC 9068 access token checks, Bearer challenges, RFC 9728 metadata and
scope checks, through `vectors/adapter.ts`
([test-vectors/SDKS.md](../../../test-vectors/SDKS.md)).
