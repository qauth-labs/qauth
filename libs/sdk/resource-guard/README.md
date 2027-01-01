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
  QAuth JWKS, or **RFC 7662** introspection
- **DPoP-bound tokens (RFC 9449)** when `dpop` is on: the proof is verified
  under the token's key, a replayed one refused, and a bound token sent as
  `Bearer` refused (see [DPoP-bound tokens](#dpop-bound-tokens)). Off by
  default, which refuses every sender-constrained token
- **The `act` chain** of a delegated token, as an ordered list of actors, with
  a depth cap and a switch to refuse delegation (see
  [Delegated tokens](#delegated-tokens-the-act-chain))
- **No token passthrough**: tokens not audience-bound to this resource
  (**RFC 8707**) are rejected, and the inbound token is never forwarded upstream
- **Step-up** `403 insufficient_scope` scope challenges for incremental consent
- **QAuth's JWKS cache rule** by default, and **retired keys dropped**: at the
  next JWKS fetch, or at once when QAuth's key-retirement security event
  reaches the guard (see [The JWKS cache rule](#the-jwks-cache-rule))
- **Hybrid post-quantum verification**: the ML-DSA-65 or ML-DSA-87 half of a hybrid token
  is checked whenever the issuer publishes an ML-DSA key, and its hash-based
  SLH-DSA-SHA2-128f signature whenever it publishes an SLH-DSA key, with no
  introspection credentials needed (see [Hybrid post-quantum tokens](#hybrid-post-quantum-tokens))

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
app.put(
  '/mcp/memory/:key',
  { preHandler: app.requireScopes('mcp:write') },
  async (req) => {
    return { ok: true };
  }
);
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
  admin.get('/admin', { preHandler: admin.requireBearer }, async () => ({
    ok: true,
  }));
});
```

### One scope per operation

An MCP server often gives each tool its own scope and requires none of every
request. List every scope in `scopesSupported` and leave `requiredScopes` empty:
any valid, audience-bound token passes `requireBearer`, and each tool call checks
its own scope once the request body names the tool.

```ts
import { ResourceGuardError } from '@qauth-labs/resource-guard';
import {
  resourceGuardPlugin,
  sendBearerChallenge,
} from '@qauth-labs/resource-guard/fastify';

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
  const { method, params } = request.body as {
    method: string;
    params?: { name?: string };
  };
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
`guard.authenticate(header, [], { pqcSignature })`, then
`guard.assertScopes(claims, [scope])`.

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

## ES384 tokens

A QAuth realm signs its tokens with a P-384 key (`ES384`), the default since
QAuth 0.2.11 (#1195), or with an Ed25519 key (`EdDSA`) until it moves to one. A hybrid token's classical signature is either one;
its post-quantum signature is checked the same way. This release accepts both
by default, for access tokens and for security event tokens.

**If you set `allowedAlgorithms` yourself, add `ES384` before the issuer's
realm switches**, or the guard refuses every token the realm signs from then
on. The same holds for `securityEvents.allowedAlgorithms`. `EdDSA` stays
accepted for as long as a realm can hold an Ed25519 key.

## Plain ML-DSA tokens

A resource registered for them (#1241: `access_token_signing_alg` of
`ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87` in the admin API or the realm file)
gets access tokens signed by the realm's ML-DSA key alone (RFC 9964): the
JWS `alg` is the parameter set, its `kid` names an `AKP` key of the same JWKS,
and there is no classical signature and no detached one. Name the set in
`allowedAlgorithms`, such as `allowedAlgorithms: ['ML-DSA-87']`; the default
takes none, so a guard that has not opted in refuses them.

Such a token is checked as any other is, `iss`, `aud`, `exp`, `typ` and `cnf`
included, against the key its `kid` names, by the same cache rule and
deny-list. Its header may carry no `crit`, `b64` or `pqc_*` member, and its
signature must be the set's length in canonical base64url. Its one signature
is post-quantum, so it meets every `pqc` mode and `claims.pqcVerified` is
`true`. Nothing else is fetched for it: no detached signature applies.

A token with no classical signature trusts ML-DSA alone. The hybrid tokens
below stay the default because they do not: whoever breaks one of the two
algorithms still cannot forge them. A plain token is for a resource that
verifies ML-DSA and wants the smaller, single-signature form.

## Validation modes

### `jwt` (default, recommended)

Verifies the bearer locally against the QAuth JWKS using `jose`. Checks the
EdDSA or ES384 signature, `iss`, `exp`, and that `aud` contains this resource. No
per-request call to the AS. The JWKS is cached in-process by
[QAuth's JWKS cache rule](#the-jwks-cache-rule), so a rotated AS key is picked
up and a retired one dropped without a restart.

### `introspection` (RFC 7662)

Verifies the bearer locally exactly as `jwt` mode does, then calls the QAuth
introspection endpoint for the authoritative verdict — use for near-real-time
revocation. Only a token that passes the local check is introspected: the
AS never reports a token it did not sign as active, so a made-up bearer is
refused here without spending one of the RS's rate-limited introspection
calls. If the JWKS cannot be fetched, the token is introspected anyway rather
than refused, unless the guard checks post-quantum signatures (see
[Hybrid post-quantum tokens](#hybrid-post-quantum-tokens)). For an AS that issues opaque tokens, set
`introspectionLocalCheck: false`; every bearer is then introspected, so rate-limit
your own callers. Requires confidential client credentials (RFC 7662 mandates client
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

#### The introspection cache and the AS's budget

The guard keeps each introspection answer for its token, keyed by a SHA-256
hash, so the cache holds no bearer token. The hash is of the token's header and
payload once the guard has verified its signature itself, and of the whole token
where it has not (an unreachable JWKS, `introspectionLocalCheck: false`):

- An **active** answer is kept for 60 seconds, and never past the `exp` the
  AS reported. An active answer without a numeric `exp` is not kept.
- An **inactive** answer, and a refusal drawn from an active one (another
  audience, or a DPoP-bound token with `dpop: 'off'`), are kept for 60 seconds. A kept refusal can
  only refuse for longer; it never accepts.
- A **failed call** is never kept: an AS that cannot be reached, a redirect, a
  `429`, a `5xx` or a malformed answer fails the request with
  `IntrospectionError`, and the next request asks again.

A token presented again while its answer is kept is answered without a call,
and concurrent requests with a new token share one call. Each guard keeps up
to 1,000 tokens' answers; past that, the one kept longest goes first. So a
token revoked at the AS stays accepted here for up to 60 seconds, which is
QAuth's standard for a resource server that introspects
([Token checks at resource servers](https://docs.qauth.dev/operate/token-checks/)).
`introspectionCacheTtlMs` lowers the 60 seconds; `0` turns the cache off, so
every request asks the AS. A value above 60 seconds is refused with
`ResourceGuardConfigError`.

QAuth limits introspection **per client**: each introspecting client has a
budget of calls per window, 600 a minute by default (`INTROSPECT_CLIENT_RATE_LIMIT`
per `INTROSPECT_RATE_WINDOW`), which an admin can set for one client
(`introspectionRateLimit` in the admin API). This resource server's calls count
against its own client's budget alone, so another resource server's traffic
never spends it. With the cache, the budget is spent per distinct token a
minute and guard process, not per request: size it for the distinct tokens
each process sees in a minute, summed over every process that introspects as
the client, plus the tokens a process asks about again after dropping their
answers to stay within 1,000. Past it, QAuth answers `429` until the window ends, and the guard
fails those requests with `IntrospectionError`.

## The JWKS cache rule

A relying party or resource server that verifies QAuth's tokens itself follows
one rule
([ADR-019 Decision 9](../../../docs/adr/019-deployment-topology-and-trust-boundaries.md)):

- **Cache the JWKS for at most 5 minutes.** `/.well-known/jwks.json` answers
  `Cache-Control: public, max-age=300`.
- **Fetch it again when a token names a `kid` the cached set lacks, at most
  once a minute.** A token whose `kid` is still unknown after that fetch is
  refused, not retried.
- **Drop every key the JWKS no longer lists.** A key leaves the JWKS when its
  retention ends, or when it is retired as compromised; a token it signed must
  stop verifying then.

Pick the key by `kid` and `alg` together, never by `kid` alone.

`resource-guard` follows the rule by default:

| Option                                      | Default  | What it may be                                                                    |
| ------------------------------------------- | -------- | --------------------------------------------------------------------------------- |
| `jwksCacheTtlMs`                            | `300000` | Lower. Above 5 minutes it is refused, unless the next option is set               |
| `dangerouslyAllowJwksCacheAboveFiveMinutes` | `false`  | `true` keeps a longer cache on purpose: a retired key verifies for that long      |
| `jwksUnknownKidCooldownMs`                  | `60000`  | Lower. A cold cache's first fetch counts, so an unknown `kid` never fetches twice |

The cache lifetime counts from the fetch, and every fetch replaces the whole
cached set. A fetch that fails after the lifetime ends refuses the token rather
than use the old set. An ML-DSA key is cached, picked and denied the same way
as an Ed25519 key: the [post-quantum check](#hybrid-post-quantum-tokens) picks
it by the token's signed `pqc_kid` from the same cached set, and an unknown
`pqc_kid` fetches the set again at most once a minute, as an unknown `kid`
does. The deny-list refuses a hybrid token when its `pqc_kid`, the ML-DSA key,
is denied, whatever the `pqc` mode. The transmitter's JWKS (below) is cached
the same way.

### Retired keys and the deny-list

When an operator retires a key that may be compromised, QAuth takes it out of
the JWKS at once and sends a `key-emergency-retired` security event naming its
`kid` on every event route
([Emergency retirement](https://docs.qauth.dev/operate/keys/#emergency-retirement)).
The guard drops the key either way:

- **Without the event**, at its next JWKS fetch, within the cache lifetime: 5
  minutes at most.
- **With the event**, at once. The guard puts the `kid` on its deny-list, and
  from then on a token whose header names it, in `kid` or, for a hybrid token,
  in `pqc_kid`, is refused before any fetch, whatever a JWKS lists.

To receive the event, give the guard a stream at the realm's Shared Signals
Framework transmitter
([SSF transmitter](https://docs.qauth.dev/operate/ssf-transmitter/)): a receiver
client with `ssf:stream` creates it with push delivery to the guard's endpoint
and an `authorization_header`:

```json
{
  "events_requested": ["urn:qauth:secevent:key-emergency-retired:v1-rc.0"],
  "delivery": {
    "method": "urn:ietf:rfc:8935",
    "endpoint_url": "https://memory.mcp.example.com/ssf/events",
    "authorization_header": "Bearer <a long random secret>"
  }
}
```

Then point the guard at it. `securityEventsPath` makes the Fastify plugin
serve the endpoint:

```ts
await app.register(resourceGuardPlugin, {
  resource: 'https://memory.mcp.example.com',
  authorizationServer: 'https://auth.example.com',
  securityEvents: {
    // The receiver client's client_id: QAuth puts it in every SET's `aud`.
    audience: 'memory-mcp-receiver',
    // The stream's authorization_header, checked on every push.
    authorizationHeader: process.env.SSF_PUSH_AUTHORIZATION!,
  },
  securityEventsPath: '/ssf/events',
});
```

On another framework, mount `guard.handleSecurityEventPush({ body,
contentType, authorization })` at a `POST` route and send back the
`statusCode`, `contentType` and `body` it returns.

A pushed Security Event Token (RFC 8417) is acted on only when its signature
verifies with a key of the transmitter's JWKS (`${authorizationServer}/ssf/jwks.json`
by default, which holds no token key), its `typ` is `secevent+jwt`, its `iss`
is the authorization server and its `aud` is `securityEvents.audience`. The
endpoint answers as RFC 8935 asks: `202` when it accepts the SET, `400` with an
`{"err", "description"}` object when it refuses it (a forged SET changes
nothing), and `503` when the transmitter's JWKS cannot be fetched, so QAuth
retries. An event the guard does not act on is accepted and ignored.

Once the transmitter's JWKS publishes an ML-DSA key, a SET must also carry a
post-quantum signature that verifies, by the rules of a
[hybrid token](#hybrid-post-quantum-tokens), and once it publishes an SLH-DSA
key, a hash-based signature too (#1249). A push carries the SET alone, so
the guard fetches the signatures from the issuer's reference endpoint, by the
digest of the SET's signing input. This follows the transmitter's JWKS,
whatever `pqc` says of tokens. A SET whose post-quantum signatures are missing
or do not verify is refused (`400`, `invalid_key`) and changes nothing; an
endpoint that cannot be reached answers `503`, so QAuth retries.

The deny-list lives in memory, in one guard of one process. A resource server
that runs several replicas behind one endpoint denies the key at once only on
the replica the push reached; the others drop it at their next JWKS fetch,
within 5 minutes. To deny it everywhere at once, give each replica a stream of
its own, with its own `endpoint_url`, or take the `kid`s from
`guard.receiveSecurityEvent(set)`, which returns them as `retiredKids`, and
pass each to `guard.denyKid(kid)` on the other replicas. A process that
restarts fetches the JWKS afresh, which no longer lists a retired key.
`deniedKids` seeds the list, and `guard.denyKid(kid)` adds a `kid` learned
another way.

## Hybrid post-quantum tokens

With hybrid signing on (`HYBRID_SIGNING_ENABLED`, ADR-005, on by default
since QAuth 0.2.11, #1195), QAuth signs every access token with the realm's
key set: an ordinary JWS, signed with the realm's classical key (P-384 by
default, Ed25519 for a realm that has not moved yet), whose signed header
carries `pqc_ver`, `pqc_alg` and `pqc_kid`, and a detached ML-DSA signature
over the same bytes: ML-DSA-87 by default, or ML-DSA-65 for a set that has
that key (#1198). The JWKS publishes the ML-DSA public key beside the classical one, as
a `kty: "AKP"` entry (RFC 9964). The bearer token stays small; the signature,
4.4 KB for ML-DSA-65 and 6.2 KB for ML-DSA-87, does not travel with it. QAuth
hands it out as `pqc_signature`, over introspection and from its reference
endpoint, `GET /pqc/signature?digest=<d>`, which needs no credentials. It also
gives it to the client beside the token, as `access_token_pqc_signature`, and
the client may pass it on in a `PQC-Signature` request header (ADR-022).

A realm whose key set also has an SLH-DSA-SHA2-128f key (FIPS 205), as the
default set does, signs each token a third time, with that hash-based key (ADR-022, the 2026-12-05
amendment). Its signed header then names the carrier's
`urn:qauth:jws:parallel-hybrid:v1-rc.1` and carries `pqc_hbs_alg` and
`pqc_hbs_kid` too, and the JWKS publishes the SLH-DSA public key as another
`AKP` entry. The signature is 17,088 bytes, about 22.8 KB in base64url. QAuth
hands it out as `pqc_hbs_signature` beside the ML-DSA one, over introspection
and from the reference endpoint, both in one answer of about 29 KB. It is not
given to the client beside the token and travels in no request header: a
field that long is over the header limits of nginx, Apache and Node.js.

A guard that checks only the classical signature gains nothing from this:
whoever can forge it sends a token without the `pqc_*` members, and it is
accepted. The `pqc` option decides what the guard requires.

**Left unset, `pqc` follows the key that signed the token** (#1195). QAuth's
JWKS marks every classical token key, `EdDSA` or `ES384`, with `pqc_algs`: the
post-quantum algorithms of its key set, `["ML-DSA-87", "SLH-DSA-SHA2-128f"]`
for the default set, or `[]` for a key outside any set. The guard reads it
from the key that verified the token, matched by `kid` and `alg`:

- a non-empty list requires the ML-DSA signature, and the hash-based one too
  when it names an SLH-DSA algorithm;
- `[]` requires none. Such a key signs classical tokens while its realm waits
  for its move to a key set, and stays published only as long as those
  tokens live after the switch; a token of a set
  is never accepted without its signatures;
- no `pqc_algs` on the key, or a malformed one (not an array of strings, or
  more than 8 entries), keeps the whole-JWKS rule: `'required'` while the AS
  JWKS publishes an `AKP` key, and `'off'` only while it publishes none. Under
  that rule the guard also requires the hash-based signature while the JWKS
  publishes an SLH-DSA key (#1249), so a token whose header names none is
  refused: otherwise whoever could forge the classical and the ML-DSA
  signatures would leave the hash-based members out.

`'required'` refuses every token with a classical signature alone, whatever
`pqc_algs` says. It requires the hash-based signature as the key's `pqc_algs`
says, and by the whole-JWKS rule for a key without the member; the table's
last column reads so.

| `pqc`        | A token that asserts a post-quantum signature     | A token with a classical signature alone | A token without the hash-based signature, while the JWKS publishes an SLH-DSA key |
| ------------ | ------------------------------------------------- | ---------------------------------------- | --------------------------------------------------------------------------------- |
| `'required'` | verified; refused unless its signatures are valid | refused                                  | refused                                                                           |
| `'accept'`   | verified; refused unless its signatures are valid | accepted: a downgrade                    | accepted on its other two signatures: a downgrade                                 |
| `'off'`      | accepted on its classical signature, as before    | accepted                                 | accepted on its classical signature                                               |

The default follows the issuer, not this package's version: a guard pointed at
an issuer that signs hybrid refuses a token of a key set with a classical
signature alone, and a guard pointed at a classical issuer validates exactly as
before. A realm's move to a key set needs no `'accept'`: leave `pqc` unset
until the realm has switched, and the classical tokens of the wait pass. A
release of this package without the `pqc_algs` rule refuses them once the new
set is published, so update the guard before the issuer. `'accept'` accepts a
token with a classical signature alone, whatever its key; the guard logs the
choice once, at start, as a downgrade. `'off'` checks the classical signature
alone on purpose, with the algorithms `allowedAlgorithms` allows.

A token whose signed header asserts a post-quantum signature is held to it in
every mode but `'off'`: it is refused when its detached signature is missing,
does not verify, is reported by its source under another algorithm, or when
no single ML-DSA key of the JWKS matches its `pqc_kid`, or the key it names is
of another parameter set than the signed `pqc_alg`. A version or algorithm the
guard does not know is refused, not read as classical: it knows `ML-DSA-65`
and `ML-DSA-87`, and the carrier's `v1-rc.0` and `v1-rc.1`.

A header that names a hash-based signature, by `pqc_hbs_alg` or
`pqc_hbs_kid`, binds the same way, in every mode but `'off'`: the token is
refused when its header lacks either member or names an algorithm other than
`SLH-DSA-SHA2-128f`, when the signature is missing, is not 17,088 bytes of
unpadded base64url, is reported under another algorithm or does not verify,
or when not exactly one SLH-DSA key of the JWKS has its `pqc_hbs_kid` and
`alg`. A `v1-rc.0` header that names one is refused: that version has no
hash-based signature. The guard checks the ML-DSA signature first, in the
order of the shared vectors. `claims.pqcVerified` is `true` exactly when the
guard verified every post-quantum signature the header asserts.

**The check needs no credentials.** In `jwt` mode, for a token that asserts a
post-quantum signature, the guard takes each signature from the first of these
that has it (ADR-022 §4 and its 2026-12-05 amendment):

1. **The request's `PQC-Signature` header**, a Structured Field Byte Sequence
   (RFC 9651) that signs the access token in `Authorization`: the ML-DSA
   signature only. The Fastify
   plugin reads it; on another framework, pass it as
   `guard.authenticate(authorization, scopes, { pqcSignature: req.headers['pqc-signature'] })`.
   A header that does not parse or does not verify refuses the request
   (`401 invalid_token`), with no fallback to another source: a client that
   sends a wrong signature has made an error, and a fallback would hide it.
2. **The outcome the guard keeps** for the token, under the SHA-256 digest of
   its JWS Signing Input, until the token expires (up to 1,000 tokens).
3. **Introspection**, when `introspectionClient` is set, if its answer
   carries every signature the token's header asserts. A token the
   introspection reports inactive is refused there.
4. **The issuer's reference endpoint**: `pqc_signature_endpoint` from its
   RFC 8414 metadata (`${authorizationServer}/.well-known/oauth-authorization-server`,
   whose `issuer` must be `authorizationServer`), else
   `${authorizationServer}/pqc/signature`. It answers both signatures, about
   29 KB for a token with a hash-based one.

Each source is asked once per token, and each signature verified once. The
guard keeps the outcome until the token expires, not the signatures, which
would be about 29 KB a token: whether each signature verified, with the key
it verified with (its `kid`, its `alg` and the SHA-256 digest of its `pub`),
or why it was refused. Every request checks those keys again against the
deny-list and the JWKS of that moment, by the cache rule, so a key the issuer
retires or replaces refuses the token at once. A token whose signature no
source had, or whose signature does not verify, is refused until it expires
without asking again. A token refused because the JWKS had no key of its
`pqc_kid` or `pqc_hbs_kid` looks the key up again on each request, refetching
the JWKS for it at most once a minute, and the guard asks for its signatures
again once the key is published. A `PQC-Signature` header that verifies
replaces the kept ML-DSA outcome. A client that sends `PQC-Signature` saves
nothing for a token with a hash-based signature: the guard still fetches that
one, once per token. Concurrent requests with a new
token share one call. That is one call per token the guard does not hold, not per request: per
guard instance, and again for a token pushed out by 1,000 newer ones. With
`introspectionClient`, size the introspection client's budget at the AS
(`INTROSPECT_CLIENT_RATE_LIMIT`, or the client's own `introspectionRateLimit`)
for the distinct tokens this resource sees; the
reference endpoint is under the AS's per-address rate limit. The claims stay
those of the verified JWT. A token revoked after its first request is accepted
until it expires, as every token is in `jwt` mode: the reference endpoint says
nothing about revocation.

A `404` from the reference endpoint refuses the token as missing its signature
(`post-quantum signature unavailable`). While the guard cannot read the
issuer's metadata, it asks `${authorizationServer}/pqc/signature`, and a `404`
from there refuses the request without being kept: the metadata may name
another endpoint. An endpoint that cannot be reached, that answers any other
status (a `5xx`, a `429`, a redirect) or a body without a signature, or that
takes more than 5 seconds, the metadata read included, throws an
`IntrospectionError`, as an introspection call that fails does: an outage of
the authorization server, not the token's fault. The error carries
`statusCode` 503 (ADR-022 §4), so the Fastify plugin's host answers `503`. An
introspection call that takes more than 5 seconds fails the same way, in
either mode.

In `introspection` mode the signatures come in the introspection answer the
guard asks for on every request, about 29 KB with a hash-based one, and the
`PQC-Signature` header is not read. The guard checks them once per token and
keeps the outcome, as in `jwt` mode, from an answer that carries every
signature the token asserts: an answer without one, as when the AS's signature
store did not answer, refuses that request only.

```ts
await app.register(resourceGuardPlugin, {
  resource: 'https://memory.mcp.example.com',
  authorizationServer: 'https://auth.example.com',
  pqc: 'required',
});
```

- `pqc: 'accept'` or `'required'` with `introspectionLocalCheck: false` does
  not start (`ResourceGuardConfigError`): the check reads the token's verified
  header and the JWKS.
- With `introspectionLocalCheck: false` the guard reads no JWKS, so with `pqc`
  unset it checks no post-quantum signature (`pqcVerified` stays `false`) and
  relies on the introspection verdict; QAuth's introspection checks the
  ML-DSA half itself before it answers `active`.
- The default reads the JWKS, not the issuer's switch. While the AS JWKS still
  names a key set for the classical key, a guard with `pqc` unset refuses the
  tokens that key signs alone, also after the issuer turns hybrid signing off.
  Before turning it off, set `pqc: 'accept'` on the guards, or retire the set
  from the JWKS.
- In introspection mode, a JWKS outage falls through to the introspection
  verdict only while the guard checks the classical signature alone: `pqc: 'off'`, or `pqc`
  unset before the JWKS was seen to publish an `AKP` key. Otherwise the token
  is refused, as in `jwt` mode.
- The ML-DSA signature, of either parameter set, is verified with
  [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum),
  the library QAuth's server verifies it with, behind one module
  (`src/lib/ml-dsa.ts`); the verify half of QAuth's post-quantum library
  replaces it there when it ships.
- The SLH-DSA signature is verified with `node:crypto` (OpenSSL) when the
  runtime has SLH-DSA, as Node.js 26 does, and with `@noble/post-quantum`
  otherwise, as on Node.js 22: about 3 ms against about 23 ms, once per
  token. One module holds it (`src/lib/slh-dsa.ts`).
- **Update the guard before the issuer's realms switch** to a key set with
  an SLH-DSA key: the default from #1195, or an operator's
  `SIGNING_ALGORITHM_MODE` ending in `+slh-dsa-sha2-128f` earlier. A guard
  of an earlier release refuses every `v1-rc.1` token as an unsupported
  carrier version. With `pqc` unset, a key of the earlier set whose
  `pqc_algs` names no SLH-DSA algorithm keeps its tokens passing without the
  hash-based signature until its retention ends; QAuth's
  [upgrade note](https://docs.qauth.dev/operate/upgrades/#hybrid-signing-is-on-by-default)
  says the rest.
- Get the JWKS and the introspection answer over a connection a quantum
  attacker cannot break, as the
  [PQC verifier guide](https://docs.qauth.dev/operate/pqc-verifier-guide/)
  says: whoever can swap the `AKP` key passes every check here. The source of
  a signature is no trust anchor: a signature counts only once it verifies
  under the JWKS key, so whoever serves a wrong one, by any source, only makes
  the guard refuse.

## DPoP-bound tokens

QAuth binds an access token to the client's key when the client sends a DPoP
proof to the token endpoint (RFC 9449; with `DPOP_ENABLED=true`, always for a
client marked `dpop_bound_access_tokens`). The token carries the key's
thumbprint in `cnf.jkt`, and the client presents it as `Authorization: DPoP
<token>`, with a fresh proof of the key in the `DPoP` header of every request.
A copy of the token is useless without the key.

The `dpop` option says what the guard does with them:

| `dpop`          | Bearer token, `Bearer` scheme | DPoP-bound token, `DPoP` scheme with a valid proof | DPoP-bound token, `Bearer` scheme |
| --------------- | ----------------------------- | -------------------------------------------------- | --------------------------------- |
| `off` (default) | accepted                      | refused (the scheme is not accepted)               | refused                           |
| `accept`        | accepted                      | accepted                                           | refused (RFC 9449 §7.2)           |
| `required`      | refused                       | accepted                                           | refused                           |

No mode accepts a bound token without a proof the guard verified, and every
mode refuses a certificate-bound token (`cnf["x5t#S256"]`, RFC 8705): the
guard sees no client certificate.

```ts
await app.register(resourceGuardPlugin, {
  resource: 'https://memory.mcp.example.com',
  authorizationServer: 'https://auth.example.com',
  requiredScopes: ['mcp:read'],
  dpop: 'accept',
});

app.get('/notes', { preHandler: app.requireBearer }, async (request) => {
  request.tokenClaims?.cnf; // { jkt } for a DPoP-bound token, absent for a bearer one
});
```

For a token under the `DPoP` scheme, the guard checks the proof as RFC 9449
§4.3 says, in this order: one `DPoP` header holding one compact JWS; `typ` is
`dpop+jwt`; `alg` is an asymmetric algorithm on the allowlist
(`dpopAlgorithms`, by default ES256, ES384, ES512, EdDSA, Ed25519 and PS256 to
PS512); the `jwk` header is a public key of that type, and the signature
verifies under it; no `sub`, `cnf` or `events` claim; `jti`; `htm` is the
request's method; `htu` is the resource's own origin, from `resource`, and the
request's path, query and fragment ignored, never the `Host` header; `iat` is
within 60 seconds of the guard's clock; `ath` is the hash of the access token;
the key's thumbprint is the token's `cnf.jkt`; the nonce, when the guard
requires one; and last, the replay store. The token itself is checked first,
as any other: signature, `iss`, `aud`, `exp`, `typ`, and in introspection mode
the answer's `cnf`, which must name the same key as the token.

The Fastify plugin hands the guard the request's `DPoP` header, method and
`request.url`. Behind a proxy that rewrites the path, the URL the client sent
is not the one the guard sees, and every proof is refused for its `htu`: serve
the resource at the path its `resource` names. With the core, pass them
yourself (see [Framework-agnostic core](#framework-agnostic-core)).

A refused proof is answered `401` with `WWW-Authenticate: DPoP
error="invalid_dpop_proof"`; the response never says which check failed, and
`DpopProofError.reason` tells the host. With `dpop: 'accept'` every challenge
names both schemes, the error on the one the request used; with `required`,
the `DPoP` one alone. The `DPoP` challenge lists the accepted algorithms in
`algs`, and the metadata document in `dpop_signing_alg_values_supported`,
with `dpop_bound_access_tokens_required: true` in `required` mode (RFC 9728
§2).

### Replayed proofs

A proof is accepted once: the guard records its key and `jti` for three
minutes and one second, the longest it could pass the `iat` check here or at
an instance whose clock is a minute behind, and refuses it again. The default
store is in this process's memory and holds up to 100,000 proofs; while it is
full of live ones it refuses new proofs rather than forget one. That is room
for about 550 DPoP requests a second, sustained: size it for the traffic with
`new MemoryDpopReplayStore({ maxEntries })` (requests a second × 181), and keep
a rate limit in front of the resource, since one client that floods it with
valid proofs fills the store for everyone. A resource
served by several instances shares one store, or a proof replayed at another
instance passes there. Give the guard a `DpopReplayStore`, whose `record` must
check and write in one step; with Redis, `SET … NX PX` does:

```ts
import type { DpopReplayStore } from '@qauth-labs/resource-guard';
import { Redis } from 'ioredis';

const redis = new Redis(process.env.REDIS_URL!);

const dpopReplayStore: DpopReplayStore = {
  // `key` is a SHA-256 hash, never the raw jti. `true` means first use.
  record: async (key, ttlMs) =>
    (await redis.set(`dpop-jti:${key}`, '1', 'PX', ttlMs, 'NX')) === 'OK',
};

await app.register(resourceGuardPlugin, {
  /* … */ dpop: 'required',
  dpopReplayStore,
});
```

A store that fails, or takes more than 250 ms, refuses the proof
(`replay-store-unavailable`): a replay can no longer be ruled out.

### Server-provided nonces

With `dpopNonces`, every proof must carry a nonce the resource handed out
(RFC 9449 §9). A proof without one, or with a stale one, is answered `401`
`use_dpop_nonce` with the nonce in a `DPoP-Nonce` header, and the client's
retry carries it. A nonce source that fails, takes more than 250 ms, or hands
out a value that is not a nonce refuses the proof
(`nonce-source-unavailable`). `createDpopNonceSource` derives each minute's nonce from a
secret of at least 32 bytes, so every instance with the same secret accepts the
others' nonces and nothing is stored:

```ts
import { createDpopNonceSource } from '@qauth-labs/resource-guard';

const dpopNonces = createDpopNonceSource({
  secret: Buffer.from(process.env.DPOP_NONCE_SECRET!, 'base64url'),
});
```

A nonce is accepted in its own minute and the next.

## Delegated tokens: the `act` chain

A token an agent obtained by token exchange on someone's behalf (RFC 8693)
names the agent in `act`, and each actor before it in a nested `act`. The
guard hands them over as `tokenClaims.actors`, the current actor first:

```ts
// act: { iss: 'https://auth.example.com', sub: 'agent-b', sub_profile: 'ai_agent', act: { sub: 'agent-a' } }
request.tokenClaims?.actors;
// [{ sub: 'agent-b', iss: 'https://auth.example.com' }, { sub: 'agent-a' }]
```

`sub` is the actor's `client_id` in QAuth's tokens; decide on the current
actor, `actors[0]`, and keep the rest for the audit trail (RFC 8693 §4.1). `iss`
is the issuer of that `client_id`. QAuth names it while its Authority Tree is on,
so an actor may come without one. An empty list means the token is not delegated.

The guard refuses (`401 invalid_token`) a chain deeper than `maxActDepth`, 4
by default, the most QAuth mints; any token with `act` when `allowDelegation`
is `false`, for a resource that acts only for the client that holds the
token; and a link that is not an object naming its actor in `sub`, rather than
skip it and name the wrong actor as current. QAuth's introspection answer
carries `act` only for a token of an Authority Tree, so in introspection mode the
chain is read from the token, and an answer that names one must name the same;
with `introspectionLocalCheck:
false`, or while the key set cannot be fetched, from the token too when it is
a JWS the authorization server answered active for, and from the answer alone
when it is not.

**`allowDelegation: false` refuses every token of an Authority Tree, the first one
too.** While the operator has `AUTHORITY_TREE_ENABLED` on, the token an agent gets
from a person's approval, and each refresh of it, names that agent in `act`. Before,
only an exchanged token had the claim. So a resource that agents call leaves the
option at `true`.

`readActChain(act)` reads a chain without refusing anything, by the rule of
QAuth's audit log and the shared `agent/act-chain` vectors.

## The authorization server's addresses

The guard trusts the signing keys it reads from the authorization server, and
sends it access tokens and its own client secret. So it sends them only to the
address you set, and that address should be `https`.

**No redirect is followed.** An introspection endpoint that answers with a
redirect, such as one from `http` to `https`, is a failed call: the guard throws
`IntrospectionError`, which the Fastify plugin answers with `503`, until you set
the final address. Take that from your own server's settings, or check that the
redirect points to `https` on a host of yours: what you set gets the client
secret. A `fetch` of your own must pass on the `redirect` option it is given, or
the guard cannot hold to this.

**Plain `http` is warned about.** The guard checks four options when it is made:
`authorizationServer`, `jwksUri`, `introspectionEndpoint` and
`securityEvents.jwksUri`. An address that is neither `https` nor `http` on
`localhost`, `127.0.0.1` or `[::1]` logs one warning, which names the option. The
guard still works, because inside a container network the server often is
`http://auth-server:3000`. Where you mean that, on a network that only you can
listen on, turn the warning off:

```ts
await app.register(resourceGuardPlugin, {
  resource: 'https://memory.mcp.example.com',
  authorizationServer: 'https://auth.example.com',
  jwksUri: 'http://auth-server:3000/.well-known/jwks.json',
  dangerouslyAllowPlainHttp: true,
});
```

`JwtValidator` checks its `jwksUri` and `IntrospectionValidator` its `endpoint`
the same way. Both take `dangerouslyAllowPlainHttp`, and a `logger`, `console` by
default.

A `pqc_signature_endpoint` that the server's metadata names is held to the same
rule, and an `https` server's must be `https` whatever the option says. The guard
does not use one that breaks it, and asks
`${authorizationServer}/pqc/signature` instead.

## Configuration

| Option                                      | Type                                                               | Default                                        | Notes                                                                                            |
| ------------------------------------------- | ------------------------------------------------------------------ | ---------------------------------------------- | ------------------------------------------------------------------------------------------------ |
| `resource`                                  | `string` (required)                                                | —                                              | Resource identifier; `aud` tokens must carry (RFC 8707)                                          |
| `authorizationServer`                       | `string` (required)                                                | —                                              | QAuth issuer identifier                                                                          |
| `requiredScopes`                            | `string[]`                                                         | `[]`                                           | Default scopes for any protected route                                                           |
| `scopesSupported`                           | `string[]`                                                         | `requiredScopes`                               | Every scope the resource understands; advertised, never required                                 |
| `validationMode`                            | `'jwt' \| 'introspection'`                                         | `'jwt'`                                        | Token-validation strategy                                                                        |
| `jwksUri`                                   | `string`                                                           | `${authorizationServer}/.well-known/jwks.json` | Both modes: introspection verifies locally first                                                 |
| `jwksCacheTtlMs`                            | `number`                                                           | `300000`                                       | JWKS cache lifetime; at most 5 minutes (see above)                                               |
| `jwksUnknownKidCooldownMs`                  | `number`                                                           | `60000`                                        | Least time between fetches for an unknown `kid`                                                  |
| `dangerouslyAllowJwksCacheAboveFiveMinutes` | `boolean`                                                          | `false`                                        | Allows `jwksCacheTtlMs` above 5 minutes, against the rule                                        |
| `dangerouslyAllowPlainHttp`                 | `boolean`                                                          | `false`                                        | Plain `http` to the authorization server is intended: no warning (see above)                     |
| `deniedKids`                                | `string[]`                                                         | `[]`                                           | `kid`s refused from the start                                                                    |
| `securityEvents`                            | `{ audience, jwksUri?, allowedAlgorithms?, authorizationHeader? }` | —                                              | Receive the key-retirement event; `allowedAlgorithms` defaults to `['EdDSA', 'RS256', 'ES384']`  |
| `introspectionEndpoint`                     | `string`                                                           | `${authorizationServer}/oauth/introspect`      | Introspection mode; in `jwt` mode with `introspectionClient`, the post-quantum signature         |
| `introspectionClient`                       | `{ clientId, clientSecret }`                                       | —                                              | **Required** in introspection mode; in `jwt` mode, asked for a signature before the endpoint     |
| `pqc`                                       | `'off' \| 'accept' \| 'required'`                                  | follows the issuer's JWKS                      | Post-quantum check of a hybrid token (see above)                                                 |
| `logger`                                    | `{ warn, error }`                                                  | `console` (Fastify: its logger)                | Where the guard reports a `pqc: 'accept'` downgrade or an address on plain `http`                |
| `introspectionLocalCheck`                   | `boolean`                                                          | `true`                                         | Verify locally before introspecting; `false` only for opaque tokens                              |
| `introspectionCacheTtlMs`                   | `number`                                                           | `60000`                                        | How long an introspection answer is kept; at most 60 seconds, never past `exp`; `0` keeps none   |
| `allowedAlgorithms`                         | `string[]`                                                         | `['EdDSA', 'ES384']`                           | Pinned to defend against alg-confusion; add `RS256` or an ML-DSA set for a resource that has one |
| `dpop`                                      | `'off' \| 'accept' \| 'required'`                                  | `'off'`                                        | DPoP-bound tokens (see above)                                                                    |
| `dpopAlgorithms`                            | `string[]`                                                         | all but `RS256`, `RS384`, `RS512`              | Algorithms a proof may use; refused while `dpop` is `'off'`                                      |
| `dpopReplayStore`                           | `DpopReplayStore`                                                  | in memory, 100,000 proofs                      | Share one across instances (Redis); refused while `dpop` is `'off'`                              |
| `dpopNonces`                                | `DpopNonceSource`                                                  | —                                              | Require a nonce of the resource's own; refused while `dpop` is `'off'`                           |
| `maxActDepth`                               | `number`                                                           | `4`                                            | Deepest delegation chain accepted, in actors                                                     |
| `allowDelegation`                           | `boolean`                                                          | `true`                                         | `false` refuses every token with `act`, so every token of an Authority Tree                      |
| `metadataCacheControl`                      | `string`                                                           | `public, max-age=3600`                         | `Cache-Control` for the PRM document                                                             |
| `securityEventsPath`                        | `string`                                                           | —                                              | Fastify: serve the security-event endpoint (`POST`) at this path                                 |
| `fetch`                                     | `FetchLike`                                                        | global `fetch`                                 | Injectable (tests / SSRF-guarded client); must pass on `redirect`                                |

## Framework-agnostic core

```ts
import {
  DpopProofError,
  ResourceGuard,
  ResourceGuardError,
} from '@qauth-labs/resource-guard';

const guard = new ResourceGuard({
  resource: 'https://memory.mcp.example.com',
  authorizationServer: 'https://auth.example.com',
  requiredScopes: ['mcp:read'],
});

try {
  const claims = await guard.authenticate(
    req.headers.authorization,
    ['mcp:write'],
    {
      pqcSignature: req.headers['pqc-signature'],
      // Read with `dpop` on, for a token under the DPoP scheme. `url` is the
      // request target as the request line gave it: path and query.
      dpop: req.headers['dpop'],
      method: req.method,
      url: req.url,
    }
  );
  // claims.sub, claims.scopes, claims.audience, claims.cnf, claims.actors, …
} catch (err) {
  if (err instanceof ResourceGuardError) {
    res.statusCode = err.statusCode; // 401 | 403
    res.setHeader('WWW-Authenticate', guard.challengeHeader(err));
    if (err instanceof DpopProofError && err.nonce !== undefined) {
      res.setHeader('DPoP-Nonce', err.nonce);
    }
    res.end();
  }
}
```

- `guard.getProtectedResourceMetadata()` — the RFC 9728 document to serve.
- `guard.getMetadataPath()` / `getMetadataUrl()` — well-known path / absolute URL.
- `guard.assertScopes(claims, ['mcp:write'])` — mid-handler step-up check.
- `guard.handleSecurityEventPush({ body, contentType, authorization })` — the
  security-event endpoint's answer (see [Retired keys](#retired-keys-and-the-deny-list)).
- `guard.denyKid(kid)` / `guard.isKidDenied(kid)` / `guard.deniedKids()` — the deny-list.
- `new DpopProofVerifier({ algorithms, replayStore, nonces }).verify(…)` — the
  proof check alone, for a host that wires the validators itself. At a
  resource, pass `accessToken` with `expectedThumbprint`, the token's
  `cnf.jkt` (the verifier refuses one without the other), and build `url`
  with `dpopRequestUrl(origin, target)` from the resource's own origin, never
  the `Host` header.

## Security model

- **Audience binding (RFC 8707).** Both validators reject any token whose `aud`
  does not include `resource`. This is the no-passthrough control: a token
  minted for another resource cannot be replayed here.
- **No upstream forwarding.** The core only validates and returns _claims_; it
  never returns the raw token to a call site or forwards it to upstream APIs.
- **Algorithm pinning.** JWT mode accepts `EdDSA` and `ES384` only by default,
  closing algorithm-confusion attacks: the JWKS key a token's `kid` and `alg`
  name must be of that algorithm's key type (`OKP` Ed25519 or `EC` P-384).
- **Sender-constrained tokens need their proof.** With `dpop: 'off'`, the
  default, a token bound to a key, DPoP-bound (`cnf.jkt`, RFC 9449) or
  certificate-bound (`cnf["x5t#S256"]`, RFC 8705), is refused with `401
  invalid_token` in both modes: JWT mode refuses any token that carries `cnf`,
  and introspection mode a response that carries `cnf` or whose `token_type`
  is present and is not `Bearer` (compared ignoring case). The `DPoP`
  authorization scheme then gets the same bare `Bearer` challenge as a request
  without a token (RFC 6750 §3.1). With `dpop: 'accept'` or `'required'`, a
  DPoP-bound token is accepted only under the `DPoP` scheme with a proof the
  guard verified under its `cnf.jkt`; sent as `Bearer`, it is refused, since
  accepting it as a plain bearer token would let anyone who copied it use it
  (RFC 9449 §7.2). Only a `cnf` whose one member is a SHA-256 `jkt` is read; any
  other `cnf`, and a `token_type` other than `Bearer` or `DPoP`, is refused in
  every mode.
- **Proofs are single-use and never logged.** A proof is recorded before the
  request is let through, in a store that refuses rather than forgets when
  full. The guard logs no token and no proof, and a refusal's
  `error_description` is fixed text that names no check.
- **Delegation is bounded.** A delegated token's chain is read whole or
  refused: deeper than `maxActDepth`, a link that names no actor, or any `act`
  with `allowDelegation: false`.
- **Exact scope matching.** Scopes are compared exactly and case-sensitively
  (RFC 6749 §3.3) — no prefix or wildcard semantics. QAuth's scope vocabulary
  declares no scope hierarchy (no scope implies another), so the MCP 2026-07-28
  requirement that servers account for hierarchies is satisfied by construction.
  A host whose own vocabulary _is_ hierarchical must list the implied scopes
  itself in `requiredScopes` / `requireScopes(...)`.
- **Retired keys.** The JWKS is cached by QAuth's rule, so a key the AS
  unpublishes stops verifying within 5 minutes, and a verified key-retirement
  event denies it at once. A denied `kid` is refused whatever a JWKS lists.
- **Introspection answers are kept briefly.** An answer is kept for at most 60
  seconds and never past the token's `exp`, keyed by a SHA-256 hash of the token
  (see [the introspection cache](#the-introspection-cache-and-the-ass-budget)):
  a revocation reaches an introspecting guard within that time.
- **No redirect followed.** No token goes on to an address you did not set, as
  long as a `fetch` of your own passes on `redirect`, and plain `http` is warned about
  (see [The authorization server's addresses](#the-authorization-servers-addresses)).
- **Fail closed.** Transport errors, non-2xx introspection responses, malformed
  tokens, unknown signing keys and a post-quantum signature that is missing or
  does not verify all fail validation. Error reasons are short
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
RFC 9449 (DPoP) · RFC 8693 §4.1 (the `act` claim) ·
RFC 8414 (AS Metadata) · RFC 9964 (ML-DSA for JOSE) · MCP Authorization 2026-07-28.

## Testing

```bash
pnpm nx test resource-guard
pnpm nx build resource-guard
```

`nx test resource-guard` first runs the shared test vectors this package claims in
`vectors/claims.json`: the RFC 9068 access token checks, Bearer challenges, RFC 9728 metadata,
scope checks, the DPoP proof checks, the `act` chain and the parallel hybrid JWS, every case of both carrier versions, the hash-based
signature verified with `node:crypto` and again with `@noble/post-quantum`, through
`vectors/adapter.ts`
([test-vectors/SDKS.md](../../../test-vectors/SDKS.md)).
