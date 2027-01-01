# @qauth-labs/fastify-plugin-dpop

The auth server's way to the shared DPoP proof verifier
([`@qauth-labs/server-dpop`](../../../server/dpop/README.md), RFC 9449), issue #480. The app may
not import a `scope:server` library, so this plugin builds the verifier over the cache plugin's Redis
client and decorates `fastify.dpop`.

```typescript
await fastify.register(dpopPlugin, {
  enabled: env.DPOP_ENABLED, // off: fastify.dpop is null, and no route reads a DPoP header
  baseUrl: env.JWT_ISSUER, // htu is this URL, path included, and the request path
  nonces: (request) => nonceSourceOf(request), // one per issuer; asked only with requireNonce
});

if (fastify.dpop) {
  const { thumbprint, nextNonce } = await fastify.dpop.verifyRequest(request, {
    accessToken, // at a protected resource: the proof's ath must be its hash
    expectedThumbprint, // when the token, code or refresh token is bound to a key
    requireNonce, // refuse a proof without a nonce of this server (RFC 9449 §8)
  });
  // nextNonce is set only with requireNonce: the response's DPoP-Nonce header.
}
```

`verifyRequest` rejects with a `DpopProofError`, re-exported here with the types the app needs. Its
`error` is the code for the response and its `reason` is for logs and events only. With `error`
`use_dpop_nonce`, its `nonce` is the response's `DPoP-Nonce` header.

`verifySpawnAssertion`, the check of the other JWT a DPoP key signs for the token endpoint (ADR-014 §4,
#1694), is re-exported too. It needs no Redis and no plugin; its caller uses the assertion up.

Used proofs are recorded in Redis under `dpop-jti:` for the verifier's replay window. With Redis
unavailable, every proof is refused.

```bash
pnpm exec nx run fastify-plugin-dpop:test
```
