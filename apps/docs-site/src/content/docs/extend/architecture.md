---
title: Request lifecycle
description: A walk through apps/auth-server's bootstrap in execution order — which registration orders are load-bearing and which only look it, what the fail-closed boot checks refuse, and the two security invariants a contributor can silently undo.
sidebar:
  order: 2
lastVerified: '2026-12-23'
---

The auth server is assembled in two files, and reading them in the order they execute is the
fastest way to understand what a request meets on its way in:

- `apps/auth-server/src/main.ts` builds the Fastify instance, installs the Zod compilers,
  registers OpenAPI, then registers the app and listens.
- `apps/auth-server/src/app/app.ts` — one plugin function — registers everything else, in
  source order.

Both files carry unusually precise comments, and this page quotes them rather than paraphrasing
wherever they are exact. Where a comment states an ordering **requirement**, this page says
whether Fastify actually enforces it — because two of them do not, and one requirement that
nothing documents does.

## Part 1 — `main.ts`: the instance, before any route exists

`main.ts` does four things that `app.ts` cannot do, because they are properties of the root
Fastify instance rather than of a plugin.

### 1. The instance options (`apps/auth-server/src/main.ts:36`)

`logger` (pino with secret redaction), `requestIdHeader` / `logController` / `genReqId`
(an inbound request id is honoured when present and generated otherwise, then attached to the
request-scoped logger as `reqId`), and `routerOptions.ignoreTrailingSlash`.

What is **not** in that options object is the point — see
[HTTP/1.1 only](#security-invariant-1--http11-only) below.

### 2. The global Zod validator and serializer compilers (`apps/auth-server/src/main.ts:65`)

`setValidatorCompiler(validatorCompiler)` and `setSerializerCompiler(serializerCompiler)` from
`fastify-type-provider-zod`, applied to the root instance so they are inherited by every route
in every plugin below. This is what makes `schema: { body: someZodSchema }` work, and it is also
a security control — see
[the global Zod compiler](#security-invariant-2--the-global-zod-validator-compiler) below.

### 3. OpenAPI, before the app (`apps/auth-server/src/main.ts:107`)

`@fastify/swagger` is registered **before** `server.register(app)` at
`apps/auth-server/src/main.ts:116`, and the comment there says why: routes must be added after
swagger so they are collected into the generated spec. The Swagger **UI** at `/docs` is gated on
`ENABLE_SWAGGER`, which defaults to `true` outside production and `false` in production
(resolved at the bottom of `apps/auth-server/src/config/env.ts`). The spec itself is registered
either way; the flag only suppresses the `/docs` route.

If you add a route and it does not appear in `openapi.json`, check that it is reachable from
`app()` rather than registered directly on the server after `listen`.

### 4. Signal handling and `listen`

`SIGTERM` / `SIGINT` both call `shutdown`, which awaits `server.close()` before
`process.exit(0)`. Anything you add that holds a resource open should be closed by a Fastify
`onClose` hook rather than by extending this function.

## Part 2 — `app.ts` in execution order

Every line below is `await`ed except where noted, so the order in the file is the order at boot.

| #   | Registration                                                        | What it contributes                                   |
| --- | ------------------------------------------------------------------- | ----------------------------------------------------- |
| 1   | `databasePlugin`, `apps/auth-server/src/app/app.ts:718`             | Postgres pool + the `repositories` decorator          |
| 2   | `cachePlugin`, `apps/auth-server/src/app/app.ts:895`                | Redis (`lazyConnect: true`) as `fastify.redis`        |
| 3   | `passwordPlugin`, `apps/auth-server/src/app/app.ts:945`             | argon2id hasher + strength scoring                    |
| 4   | `pkcePlugin`, `apps/auth-server/src/app/app.ts:961`                 | PKCE challenge verification helpers                   |
| 5   | `assertTrustedIssuersUsable`, `apps/auth-server/src/app/app.ts:346` | **Boot check** — not a plugin                         |
| 6   | `federationPlugin`, `apps/auth-server/src/app/app.ts:472`           | The ADR-003 `providerRegistry` decorator              |
| 7   | `emailPlugin`, `apps/auth-server/src/app/app.ts:526`                | Resend / SMTP / mock provider                         |
| 8   | `jwtPlugin`, `apps/auth-server/src/app/app.ts:575`                  | Signing keys, JWKS, revocation callback               |
| 9   | `rateLimitPlugin`, `apps/auth-server/src/app/app.ts:1007`           | `@fastify/rate-limit` wiring                          |
| 10  | `securityHeadersPlugin`, `apps/auth-server/src/app/app.ts:1023`     | Helmet: CSP, HSTS, frame options                      |
| 11  | `requestIdPlugin`, `apps/auth-server/src/app/app.ts:877`            | Echoes the request id back on the response            |
| 12  | `metricsPlugin`, `apps/auth-server/src/app/app.ts:1030`             | Prometheus registry                                   |
| 13  | `corsPlugin`, `apps/auth-server/src/app/app.ts:1219`                | Fail-closed in production when `CORS_ORIGIN` is unset |
| 14  | `formbody`, `apps/auth-server/src/app/app.ts:1250`                  | Form-encoded body parsing                             |

Then three registrations whose **relative** order is the subject of the rest of this page, so this
table deliberately does not pin them to line numbers:

- `errorHandler` — the global error handler, which must be registered **before** the routes
  (issue [#365]).
- The route manifest's loop — every route module of the process's service roles, each
  `await`ed; see [below](#the-route-manifest).

[#365]: https://github.com/qauth-labs/qauth/issues/365

## Which orders are load-bearing, and why they differ

There is no single rule here, and "register it before the routes" is not one. Fastify binds
different extension points at different moments, and that is what decides whether a line's
position matters:

| Extension point                                | Bound when                                                                | Position relative to routes                                  |
| ---------------------------------------------- | ------------------------------------------------------------------------- | ------------------------------------------------------------ |
| Content-type parsers (`formbody`)              | Per encapsulation context, as each child plugin is created                | **Must precede routes**                                      |
| `onRoute` hooks (`@fastify/rate-limit`)        | Fire only for routes registered after the hook exists                     | **Must precede routes**                                      |
| The error handler                              | Captured into each route's context when that route's plugin finishes load | **Must precede routes** — see [below](#the-error-handler)    |
| Request/response hooks (`onRequest`, `onSend`) | Collected at Fastify's `preReady`, after every plugin has loaded          | Position does not change behaviour                           |
| Decorators (`fastify.repositories`)            | Resolved through the prototype chain at request time                      | Matters only for code that reads them at _registration_ time |

Steps 1–8 are ordinary dependency ordering of the last kind: `rateLimitPlugin` reads
`fastify.redis` while it is registering, so the cache plugin must already have decorated the
instance — and that specific dependency is enforced rather than assumed, by
`dependencies: [CACHE_PLUGIN_NAME]` in the plugin's own `fastify-plugin` options
(`apps/auth-server/src/app/plugins/rate-limit.ts`). Reach for that mechanism when you add a
plugin with a hard prerequisite; it turns a silent misordering into a boot failure that names
the missing plugin.

### `formbody` must precede routes — verified

`@fastify/formbody` at `apps/auth-server/src/app/app.ts:1250`, with its own comment:

> RFC 6749 §3.2 (token endpoint) and RFC 7662 §2.1 (introspection) both mandate
> `application/x-www-form-urlencoded` for request bodies. Fastify ships with a JSON parser by
> default — without formbody, every OAuth-spec-compliant client gets 415 Unsupported Media Type.
> Register before routes so /oauth/\* receives decoded form bodies.

This is real, and it has the widest blast radius of any ordering mistake in the file. Content-type
parsers belong to an encapsulation context: an encapsulated child plugin gets the parser set that
existed when it was created, so a parser registered on the parent afterwards never reaches that
child's routes. Move this line below the route sweep and the symptom is not a test failure — it is
`415 Unsupported Media Type` for every client that follows the spec, while any client that happens
to send JSON keeps working.

**The failure would be uniform, and that is the one merciful thing about it.** Every route file
under `apps/auth-server/src/app/routes/` exports a plain plugin function
(`export default async function (fastify: FastifyInstance)`), so the route manifest registers each
as its own encapsulated plugin and none would pick up a parser registered afterwards. Nothing in that tree is wrapped
in `fastify-plugin` — the one file without a default export,
`apps/auth-server/src/app/routes/clients/api-keys.ts`, is registered by hand from its sibling
`index.ts` and shares that directory's context, so it is covered too.

That uniformity is worth stating explicitly, because the alternative would be worse. If some route
files were `fp`-wrapped they would be un-encapsulated, would share the parent's parser set, and
would keep working — leaving `/oauth/token` healthy while `/oauth/introspect` returned 415, which
is a far harder thing to diagnose than a server that rejects every form-encoded request. If you are
adding a route and reaching for `fastify-plugin` to escape encapsulation, understand that you are
also opting that route out of this failure mode, and out of the uniformity that makes it obvious.

**Loud is not the same as safe.** This is the ordering constraint whose breakage is easiest to
notice — the first spec-compliant client to call `/oauth/token` gets a 415 — and it is the only one
of the three that announces itself. The other two are silent, which is what makes them more
dangerous despite affecting less of the surface.

The registration has a dedicated test at `apps/auth-server/src/app/plugins/formbody.test.ts`. It is
a test of the _plugin's behaviour_, deliberately built on a bare `Fastify()` instance: it pins the
parsing the OAuth endpoints rely on, such as a repeated parameter becoming an array in the order
sent. It does not check where `app.ts` registers the plugin. The ordering is guarded at runtime by
`apps/auth-server/src/app/error-handler-wiring.test.ts` instead: its form-encoded `/oauth/token`
tests answer `415` instead of `400` when the registration is moved below the route manifest
(verified by doing so).

### `rateLimitPlugin` must precede routes — verified, and undocumented

Nothing in `app.ts` flags this one, so it is the easiest to break by tidying.

`@fastify/rate-limit` reads each route's `config.rateLimit` through an **`onRoute` hook**, and
`onRoute` is the one Fastify hook that is not retroactive: it fires as routes are added, so a
route registered before the hook exists is never seen. Routes across the app set per-route limits
this way — `apps/auth-server/src/app/routes/oauth/token.ts:361` is one that matters — and
`/health` and `/ready` (`apps/auth-server/src/app/routes/health.ts`, `routes/ready.ts`) opt out
with `config: { rateLimit: false }`, counting in the process's memory instead.

Move step 9 below the route sweep and rate limiting stops applying to any of them. There is no
error, no warning, and no failing test: the endpoints simply answer every request. Treat this line
as being under the same "do not move" rule as `formbody`, even though it carries no comment saying
so.

### Security headers, request-id, metrics, CORS — the comments overstate this

`securityHeadersPlugin` at `apps/auth-server/src/app/app.ts:1023` carries a comment saying to
register before routes

> so every response — including the server-rendered login/consent pages and error responses —
> carries the CSP, HSTS, frame-options and related hardening headers.

and `apps/auth-server/src/app/app.ts:1025` says request-id propagation and the metrics registry
"must be available before routes are loaded".

**Fastify does not require this.** `onRequest` / `onSend` hooks are collected at `preReady`, after
every plugin in the boot has loaded, so a hook added to the parent instance applies to routes that
were registered before it. All four of these plugins are `fastify-plugin`-wrapped — so whatever
they add, hooks or decorators, lands on the app instance rather than in a private child scope — and
moving any of them after the route sweep changes nothing observable: the CSP header is still set,
`reply.cspNonce` is still populated on the pages the server draws, the request id is still echoed,
and CORS still applies. (`metricsPlugin` adds no hook at all; it only decorates.)

The intent behind the comments is sound and the current order is the right convention — a reader
should not have to reason about hook collection to be confident the headers are global. But the
comments describe a guarantee stronger than the framework gives, so **do not infer the converse**:
"it is before the routes" is not evidence that something is safe to move, and it is not evidence
that a plugin registered after routes is broken. Decide per extension point, using the table above.

What genuinely matters about the security headers plugin is inside it, not around it:

- **The nonce.** The server-rendered pages link the design system's stylesheet and fonts, which
  the auth server serves itself under `/assets/ui/` (`helpers/ui-assets.ts`): same-origin files
  that `style-src 'self'` and `font-src 'self'` allow. A page that adds rules of its own, such as
  the wallet and upstream pages, ships an inline `<style>` and stamps `reply.cspNonce.style` onto it
  rather than weakening the policy with `'unsafe-inline'`. Add an inline `<style>` without the
  nonce and the browser refuses it.
- **The `/docs` exception.** Swagger UI bundles its own inline scripts and cannot use the nonce,
  so that one prefix is served a relaxed policy. The exception is scoped to the prefix; every
  other route keeps the strict policy (`apps/auth-server/src/app/plugins/security-headers.ts`).

## The route manifest

```ts
// apps/auth-server/src/app/app.ts
for (const entry of routeModulesFor(roles)) {
  await fastify.register(async (scope) => {
    scope.addHook('onRoute', (route) => {
      route.config = { ...route.config, serviceRoles: entry.roles };
    });
    const { default: plugin } = await entry.load();
    await scope.register(
      plugin,
      entry.prefix === undefined ? {} : { prefix: entry.prefix }
    );
  });
}
```

`apps/auth-server/src/app/route-manifest.ts` lists every route module with the service roles
that register it ([#495], ADR-019 Decision 8), its URL prefix, the plugins its routes call and
the repositories they read. It replaced two `@fastify/autoload` sweeps, over `plugins/` and over
`routes/`: a module the manifest does not list is never registered, and a process registers only
the modules of the roles in `SERVICE_ROLES` (all of them by default). Each module is imported
only when its role is held. Every route is tagged with its roles in `config.serviceRoles`, and the
boot is refused for a route registered in the app without one. See
[Service roles](/operate/service-roles/) for the roles.

The prefix is the one the autoload used to derive: a module's **directory**, not its filename —
`routes/auth/mail-pass.ts` registering `'/pass'` serves `/auth/pass` — or, for a directory whose
entry file exports `autoPrefix`, that string (see
`apps/auth-server/src/app/routes/clients/index.ts`). `route-manifest.test.ts` pins that rule, the
completeness of the list, and each entry's plugins and repositories against what its import
graph reaches. If you add a route file and it 404s, check its manifest entry first.

[#495]: https://github.com/qauth-labs/qauth/issues/495

## The error handler

`apps/auth-server/src/app/plugins/error-handler.ts` is what turns the domain errors from
`@qauth-labs/shared-errors` into the wire shapes the rest of the docs describe: OAuth error codes,
RFC 6750 `WWW-Authenticate` challenges with a sanitized `error_description`, a `feedback` array for
weak passwords, `retryAfter` for rate limits, and — importantly — suppression of the message and
stack for unknown errors when `env.NODE_ENV === 'production'`. Routes throw
(`throw new InvalidGrantError(...)` and friends) and never build these bodies themselves.

> **⚠️ This registration must come before the routes, and it is load-bearing.** It is the
> third entry in the binding-time table above and the least obvious of the three, because a
> misordering here produces error responses rather than no response — so it looks like it works.
> [#365] found it misordered, fixed it, and left a guard behind; the section below records what
> it cost while it was wrong.

### The mechanism

A route does not look the error handler up when a request throws. In Fastify 5, each route's
context captures the error handler of its **enclosing instance** inside an `after()` callback that
runs when that route's plugin finishes loading — `node_modules/fastify/lib/route.js`, where
`context.errorHandler` is assigned from the instance's current handler — and
`node_modules/fastify/lib/error-handler.js` reads that already-captured `context.errorHandler` at
request time. There is no later re-resolution.

The capture is therefore a **snapshot**, taken per route plugin, at load time. A `setErrorHandler`
that runs after a route plugin has loaded does not reach that plugin's routes: they keep whichever
handler was in effect at the moment they loaded, which — if the application's handler has not been
registered yet — is Fastify's built-in default. Nothing throws, nothing warns, and the routes still
return an error response. Just the wrong one.

This is also why "register it last so it catches everything" is an appealing but wrong intuition.
It is the correct instinct for a `catch` block and the wrong one for Fastify: `register` enqueues
rather than executes, and the thing being ordered is not the moment errors are handled but the
moment each route decides who will handle them.

### What silently regresses when it is wrong

> **Fixed in [#365]; kept because the failure mode is the point.** `app.ts` now registers the
> error handler ahead of the routes, and `error-handler-wiring.test.ts` fails if it moves back.
> What follows is what the misordering actually cost, which is the argument for the guard.

`app.ts` used to register the error handler after both folder-autoload sweeps, under a comment
saying that is what makes it catch everything. It did the opposite — the plugin reached no route in
the application. Three consequences, all confirmed against the real assembled app in [#365]:

- **Validation failures returned `FST_ERR_VALIDATION`**, Fastify's raw internal error code, instead
  of the application's error shape.
- **`GET /oauth/userinfo` answered 401 with no `WWW-Authenticate` header at all** — an RFC 6750 §3
  violation, since a 401 rejecting a bearer token must carry the challenge.
- **A duplicate registration, at a route since removed (#711), returned the database constraint name** in its `message`.
  That is exactly the account-enumeration oracle `error-handler.ts` sanitizes — a control that
  shipped as security finding F-01, was reviewed, was merged, and had been inert ever since,
  because the sanitizing handler was never the one answering.

That third one is why this belongs in the same category as `formbody` rather than in a style guide.
An ordering mistake here does not break a feature; it disables a security control while leaving
every visible behaviour intact.

### The guard that landed with the fix

`apps/auth-server/src/app/error-handler-wiring.test.ts` builds the **real assembled app** — not a
hand-rolled Fastify instance — and asserts that the application's handler is the one answering. Its
`[#365 ORDERING GUARD]` cases are mutation-checked: moving the registration back below the routes
flips every one of them to Fastify's built-in envelope.

The same file also pins the two orderings that have **no** runtime signal at all — `rateLimitPlugin`
before the route sweep, and `errorHandler` before `cors` — by reading the registration order out of
`app.ts` itself. That is a blunt instrument used deliberately: breaking either produces no throw, no
warning and no failed boot, so a guard that reads the declaration beats no guard.

Regardless: if you are adding a route whose contract includes a specific error body, assert that
body end-to-end. A passing unit test proves the handler _can_ produce the shape, not that your
route reaches it.

### Why it went unnoticed for so long

Every test that exercises the handler's mapping —
`apps/auth-server/src/app/plugins/error-handler.test.ts`,
`apps/auth-server/src/app/routes/oauth/userinfo.test.ts`,
`apps/auth-server/src/app/routes/oauth/signature-verification.test.ts` — builds its own Fastify
instance and registers `errorHandler` **before** the routes under test. Each is a correct test of
the mapping logic against a correctly composed app, so none of them could ever observe how the
production app was composed. The wiring test [#365] added is the answer to that specific gap.

Generalise the lesson rather than the fix: a test that constructs its own wiring can only ever
verify the wiring it constructs. See [Testing](/extend/testing/#the-honest-limitation) for how much
of `apps/auth-server`'s suite is in that position.

## The fail-closed boot checks

Four things in the bootstrap answer configuration questions at startup rather than at request
time. They are not symmetrical, and the difference is worth getting right.

### `assertTrustedIssuersUsable` — refuses the boot, ungated

`assertTrustedIssuersUsable(env.OID4VP_TRUSTED_ISSUERS)` at
`apps/auth-server/src/app/app.ts:346`, implemented at
`libs/server/federation/src/trust/assert-trusted-issuers.ts:63`, throws
`InvalidConfigurationError` on an `OID4VP_TRUSTED_ISSUERS` map the runtime could not use.

**What it refuses, and why refusing is right.** The variable is validated twice by two different
rule sets that did not agree: `server-config`'s schema checks each entry is a syntactically valid
HTTPS URL and caps its length, while the runtime additionally reduces the same entry with
`canonicalizeIssuerIdentifier`, which refuses userinfo, a query string, and a fragment. Because
per-realm trust resolution is deliberately **all-or-nothing**, a single entry the canonicalizer
refuses collapsed that realm's entire allowlist to deny-all. The module's own comment names the
consequence precisely:

> The result was the worst shape a security control can take: no boot failure, no log, no signal of
> any kind, and every Verifiable Presentation to that realm rejected — indistinguishable, by design
> (`issuer-trust-rejection.ts`), from an untrusted issuer. The operator sees a realm that trusts
> nobody and a configuration that says otherwise.

So the check runs the runtime's own reduction at startup — the same function, not a second
implementation that could drift. It is **not** gated on `WALLET_FEDERATION_ENABLED`: a typo is a
typo whether or not those flows are on today. An absent or empty map is not a fault; it means no
realm trusts any issuer, which is the intended fail-closed default, and it starts.

### `assertCredentialStatusConfigUsable` — refuses the boot, ungated

`resolveStatusListTrustAnchorPems(env)` followed by `assertCredentialStatusConfigUsable(...)` in
`app.ts`, immediately after the issuer check. It validates the Token Status List revocation
configuration (#297/#378) — the trust anchors and the URI allowlist — and, like the issuer check,
is **ungated**: a malformed anchor bundle is malformed whether or not wallet flows are on today.

It exists for the same reason as its sibling. Revocation checking that cannot resolve its anchors
does not fail loudly at the point of use; it refuses credentials, and a refusal is
indistinguishable from a legitimately revoked credential. Catching it at boot converts a silent,
permanent deny-all into a startup error an operator can act on. The resolved anchors are then
passed into `federationPlugin` as `credentialStatusProvisioned`, which is what the wallet-provider
gate #5 below consults.

### `createConfiguredProviders` — refuses the boot, but only when the flag is on

`createConfiguredProviders`, `apps/auth-server/src/app/app.ts:473`, implemented at
`libs/fastify/plugins/federation/src/lib/configured-providers.ts:319`, is a **pure function of
config** — no I/O, no Fastify, no database — that returns the provider list the registry is seeded
with. `PasswordProvider` is unconditional
(`libs/fastify/plugins/federation/src/lib/configured-providers.ts:325`). Everything else is gated.

With `WALLET_FEDERATION_ENABLED` at its default of `false`, this function **cannot throw** — the
entire gate sits inside `if (options.walletFederationEnabled === true)` at
`libs/fastify/plugins/federation/src/lib/configured-providers.ts:340`. (Strict `=== true`, not
truthiness, because the string `'false'` — what an unparsed `process.env` value would hand it — is
truthy in JavaScript.) When the flag _is_ on, five questions must all be answered before a wallet
provider may exist:

1. **Is a `VerifierProfile` selected?** `resolveVerifierProfile` returns `undefined` when none
   usable is. The refusal that follows is built by probing every shipped profile with the real
   guards rather than describing them in prose, so the values it advertises as settable are
   exactly the ones that would actually start in this deployment.
2. **Is that profile's verifier identity provisionable here?** The same `resolveVerifierProfile`
   call throws for this case; the assertion is folded into the resolver, so there is no path that
   obtains a profile without it having been checked.
3. **Can this deployment's crypto layer honour the profile's mandates?** —
   `configured-providers.ts` (`assertCryptoCapabilities`), the first of three the resolver cannot
   make, because it is a property of this build rather than of the profile.
4. **Can we establish the key-storage assurance it requires (#308)?** —
   `assertKeyStorageAssuranceProvisioned`. Also a property of the deployment: it asks what the
   **operator** configured, not what the profile declares.
5. **Can we establish the credential status it requires (#297/#378)?** —
   `assertCredentialStatusProvisioned`, the same shape as the fourth. A profile whose
   `requireCredentialStatus` is true, with no status anchors and no URI allowlist, would boot
   cleanly and then refuse every single login — the worst possible place to discover a
   configuration mistake.

No profile is named in checks 3–5 by design: adding one must mean editing the profile table and
nothing else.

### `deriveCryptoCapabilities` — a descriptor, not an assertion

This is the subtle one, and the most common place to get the mental model wrong.

The capabilities are derived twice in `apps/auth-server/src/app/app.ts` (`cryptoCapabilities`):
while `app()` registers the plugins, with the EdDSA key the key boot step guarantees, and again in
an `onReady` hook after that step, from the token keys the default realm's key store holds (#491).
`deriveCryptoCapabilities`,
`apps/auth-server/src/app/crypto-capabilities.ts:61`, **never throws**. It answers a question; the
answer is then read by the gate in step 3 above. Calling it a boot assertion is shorthand — the
refusal lives in `configured-providers.ts`, and this function is what makes that refusal correct.

The question it answers is deliberately narrower than the obvious one. From the module's own
JSDoc:

> - `@qauth-labs/core-crypto` EXPORTING an algorithm means the code to compute it exists.
> - This deployment being able to SIGN WITH it means a key for it has been provisioned and there
>   is a code path that uses it.

`deriveCryptoCapabilities` answers the second. Concretely, at `HEAD`:

| Entry                | Value   | Why                                                                                                                                                                                                                      |
| -------------------- | ------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `EdDSA`              | derived | `true` when the default realm's key store holds an active EdDSA `token_signing` key, which the key boot step guarantees or refuses to start                                                                              |
| `RS256`              | derived | `true` only when the default realm's key store holds an active RS256 `token_signing` key: a fresh deployment's, an imported `JWT_RS256_PRIVATE_KEY` or one `auth-server:keys:create` made                                |
| `ES256`              | `false` | The crypto layer _can_ compute an ES256 signature. What is missing is provisioning: no env var, no schema field, no JWKS entry, no code path (`apps/auth-server/src/app/crypto-capabilities.ts:79`)                      |
| `responseEncryption` | `false` | The JWE primitives exist and nothing in the workspace calls them — no `direct_post.jwt` response mode, no published encryption JWK, no intake route to decrypt at (`apps/auth-server/src/app/crypto-capabilities.ts:95`) |

Two `false` entries for algorithms the crypto library implements is the whole point. Deriving them
from "does the library export it" would lift the gate: a profile mandating ES256 would boot on a
deployment that cannot produce an ES256 signature, and the misconfiguration would surface as every
wallet rejecting every request in production — the worst possible place to find it.

**If you are the contributor who provisions P-256 key material**, the corresponding entry flips to
a real predicate over that configuration in the same change. The inner record is pinned with
`satisfies Record<JwsAlgorithm, boolean>` at
`apps/auth-server/src/app/crypto-capabilities.ts:80`, so widening the crypto layer's algorithm
union stops the literal compiling until the new algorithm is given an answer. The descriptor
cannot go stale by silence.

## Security invariant 1 — HTTP/1.1 only

`apps/auth-server/src/main.ts:30`, immediately above the `Fastify({...})` call:

> **SECURITY INVARIANT — HTTP/1.1 only.** Do NOT add `http2: true` (or `http2SessionTimeout`, or
> an HTTP/2 `serverFactory`) here without first clearing the `find-my-way` advisory. Fastify's
> router is `find-my-way`, and CVE-2026-47219 (DoS) is HTTP/2-specific; serving HTTP/1.1 is the
> only reason it is inert.

The mitigation is a property of the _protocol this process serves_, not of a version constraint or
a configuration flag — which is exactly why it is easy to undo. Enabling HTTP/2 on this instance
reactivates the advisory.

There is a second, independent line of defence: `pnpm-workspace.yaml` pins
`find-my-way: '>=9.7.0'` under `overrides`, and the comment there is explicit that this is "a
floor against a future http2 switch, not a live fix". So an HTTP/2 switch is safe only as long as
that floor — or a later fixed version — is what actually resolves. Verify with:

```bash
pnpm why find-my-way
```

A reverse proxy that terminates HTTP/2 in front of the server and forwards HTTP/1.1 does not
reactivate anything; the router only ever sees HTTP/1.1 requests. The invariant is about what this
process serves.

## Security invariant 2 — the global Zod validator compiler

`apps/auth-server/src/main.ts:52`, immediately above the two `set*Compiler` calls:

> **SECURITY INVARIANT — this global Zod validator compiler is load-bearing beyond typing.** It
> replaces Fastify's default `ajv` compiler for _every_ route, and `ajv` is what pulls `fast-uri`,
> which carries two unfixed-in-tree host-confusion advisories (CVE-2026-13676, CVE-2026-16221).
> Because no request is ever parsed by ajv, those advisories are inert.

State the mitigation carefully, because its shape is what tells you how to avoid breaking it. The
defence is **not** that `fast-uri` has been removed from the dependency tree — it is still there,
reachable through `ajv`. The defence is that **no request is ever parsed by ajv**, so no
attacker-controlled string reaches `fast-uri`'s URI parser. That property holds because the
compiler is set once, on the root instance, and inherited by every route below it.

Three ways to break it, all named in the comment:

- **Removing the line.** Every route falls back to ajv.
- **Scoping it to a subset of routes** — for example calling `setValidatorCompiler` on a child
  instance instead of the root, leaving sibling contexts on the default.
- **Adding a route that opts back into ajv validation**, e.g. a raw JSON Schema `schema` on an
  instance without this compiler.

Each silently reactivates host confusion inside an OAuth server. Nothing fails; nothing logs.

**The version floors exist so this is not the only mitigation.** `pnpm-workspace.yaml` pins
`fast-uri: '>=3.1.8 <4'` under `overrides`, and its comment says so directly — the advisories are

> Inert today — main.ts sets a global Zod validator compiler so ajv never parses a request, and
> redirect_uri matching is an exact string comparison with no URI parser in the decision — but
> floored so that stops being load-bearing.

The upper bound is deliberate: a bare `>=3.1.8` resolves to 4.x, turning a security floor into an
unreviewed major bump. Treat the floor as defence in depth, not as permission to remove the
compiler.

`apps/auth-server/src/main.ts:62` names **the second leg of the same invariant**, and it lives
somewhere a contributor would not think to look: `redirect_uri` matching is an exact string
comparison (`client.redirectUris.includes(...)`, per RFC 9700) with **no URI parser in the
security decision** — see `apps/auth-server/src/app/helpers/oauth-redirect.ts`. Introducing a
parse-then-compare there would put a URI parser back into the one decision the invariant protects,
even with the Zod compiler intact.

## Before you change the bootstrap

- **Adding a plugin routes depend on:** register it before the route manifest's loop, `await` it,
  and if the dependency is hard, declare it with `dependencies:` in the plugin's `fastify-plugin`
  options rather than relying on line order. If only some roles need it, add it to
  `ROLE_PLUGINS` and register it under `plugins.has(...)`.
- **Adding a route:** add its module to the route manifest with its roles; nothing else in
  `app.ts` changes. The directory determines the prefix, and `route-manifest.test.ts` tells you
  which plugins and repositories the entry must name.
- **Adding a credential provider:** nothing in `app.ts` changes either — see
  [Adding a credential provider](/extend/adding-a-credential-provider/).
- **Moving anything:** check the binding-time table above first, and do not trust the comment above
  the line. Two of this file's comments claim an ordering requirement Fastify does not enforce; a
  third claimed one it does enforce but described it backwards ([#365]); and `rateLimitPlugin`,
  which has a real requirement, carries no comment at all and fails silently.
- **Touching `main.ts`:** re-read both `SECURITY INVARIANT` comments in full first. They are there
  because the code they protect looks removable.

## See also

- [Repository map](/extend/repo-map/) — where new code belongs, and the tag constraints that decide
  it.
- [Testing](/extend/testing/) — what each tier can and cannot catch, including why the route tests
  would not notice a bootstrap-ordering regression.
- [Adding a credential provider](/extend/adding-a-credential-provider/) — the ADR-003 extension
  point that `createConfiguredProviders` gates.
- [Frontmatter contract](/extend/frontmatter/) — the fields every page in this site sets.
- [Status](/reference/status/) — what has shipped and what is flag-gated, rendered from the single
  status source.
