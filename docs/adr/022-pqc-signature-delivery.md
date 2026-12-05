# ADR-022: Delivering the Post-Quantum Signature of Hybrid Tokens

**Status:** Accepted
**Date:** 2026-12-05
**Authors:** QAuth Team

## Context

A hybrid token is an ordinary compact JWS signed with a classical algorithm. Its ML-DSA-65
signature covers the same JWS Signing Input but travels apart from the token
([ADR-005](./005-pqc-hybrid-signing.md), the #245 amendment). The token stays small: a user access
token is 1007 bytes. The detached signature is 3309 bytes, 4412 base64url characters, which is over
a 4 KB cookie and a 2 KB URL on its own (ADR-005, the #1194 amendment).

Until this record, one channel carried the detached signature: OAuth 2.0 Token Introspection
(RFC 7662), which needs client credentials. Three facts made that one channel too narrow.

- **A hybrid signature protects only where the verifier checks the post-quantum half.** The
  threat model of December 2026 (ADR-005, the #1190 amendment) treats RSA and elliptic-curve
  signatures as possibly forgeable within the life of today's keys. The server checks its own
  tokens (#1187). Every other verifier needs the signature.
- **`@qauth-labs/resource-guard` requires the post-quantum half by default** once the issuer's
  JWKS publishes an ML-DSA (`AKP`) key (#741), and it gets the signature from introspection only.
  #1195 turns hybrid signing on by default, so every realm will publish one. A guard with no
  introspection credentials would then refuse every token.
- **MCP clients send the bearer token and nothing else.** A resource server behind an MCP client
  gets no second header. The signature can only come from the authorization server.

Two earlier amendments left this open on purpose. The #875 amendment refused
`PQC_TOKEN_DELIVERY=self-contained` until a wire format and guard support existed, "decided in their
own record". The #1187 amendment kept ID tokens, logout tokens, Security Event Tokens and ID-JAG
assertions classical because no channel carried the signature to their verifiers. This is that
record.

The maintainer decided on 2026-12-05, in three steps (#1192):

1. The signature is delivered by reference, in bodies, and by introspection. All three are built.
   None of them is an interim step.
2. Every token the server signs is hybrid, not access tokens alone.
3. The Internet-Draft of the carrier defines every delivery way in its first revision, `-00`.

## Decision

### 1. Three ways to the signature, all of them permanent

| Way                       | Who uses it                                                                                    | Credentials |
| ------------------------- | ---------------------------------------------------------------------------------------------- | ----------- |
| **Reference endpoint**    | Every verifier: resource servers behind MCP clients, relying parties, logout and SSF receivers | None        |
| **Bodies and one header** | A client that received the token in a body and passes the signature on                         | None        |
| **Introspection**         | Resource servers that already introspect                                                       | Required    |

They return the same signature. A verifier uses whichever it can reach, and the verification rules
of the carrier do not change ([draft](#5-the-internet-draft), Verification).

### 2. The reference endpoint

- **What it is.** `GET /pqc/signature?digest=<d>` on the realm's issuer. `<d>` is the SHA-256
  digest of the token's JWS Signing Input (the ASCII bytes `BASE64URL(header).BASE64URL(payload)`),
  base64url-encoded without padding: 43 characters. Any other value is answered `400`.
- **No authentication.** The signature is not secret: anyone holding the token may verify it, and a
  party without the token cannot compute its digest. The digest reveals nothing of the token.
- **Every hybrid JWS carries a random `jti`** (a version 4 UUID, 122 random bits), ID tokens
  included, which carry none today. Without one, a party that can guess every claim of a token
  could compute its digest and learn from the endpoint that the token exists: that a given user
  signed in to a given client at a given second.
- **The answer.** `200` with `application/json` and the two members introspection already uses:
  `pqc_signature`, the detached signature, and `pqc_alg`, the token's `pqc_alg`. `404` when the
  server keeps no signature for that digest: the token was not signed hybrid here, or its signature
  has expired. Errors are problem documents (RFC 9457).
- **Caching.** `Cache-Control: public, max-age=<seconds until the signature expires>, immutable`. A
  signature never changes for its token, so a CDN or the verifier may keep it for that long.
- **Not a status endpoint.** The endpoint does not say whether a token is active. A revoked token's
  signature stays available until it expires; revocation is what introspection reports.
- **Discovery.** The authorization server metadata (RFC 8414), the OpenID Connect discovery document
  and the SSF configuration carry `pqc_signature_endpoint`, the endpoint's URL. A verifier takes it
  from there; `@qauth-labs/resource-guard` falls back to `<issuer>/pqc/signature` when the metadata
  lacks it.
- **Limits.** The per-address rate limit of the server's other public endpoints applies. A miss and
  a hit cost one store read each.
- **Size.** About 4.5 KB per answer for ML-DSA-65, nearly all of it the signature. Computed, not
  measured: the size bench (#1194) measures it once the endpoint is built.

### 3. Bodies and the request header

Where the server hands a token out in a JSON or form body, the body carries its detached signature
too, as a member named after the token's own member.

| Body                                                | Token member   | Signature member             |
| --------------------------------------------------- | -------------- | ---------------------------- |
| Token response: `/oauth/token`, `/auth/login`       | `access_token` | `access_token_pqc_signature` |
| Token response: `/oauth/token`                      | `id_token`     | `id_token_pqc_signature`     |
| Token exchange response (RFC 8693), ID-JAG included | `access_token` | `access_token_pqc_signature` |
| Back-channel logout request (form body to the RP)   | `logout_token` | `logout_token_pqc_signature` |

- **Always present** for a hybrid token while hybrid signing is on. A client that does not know the
  member ignores it (RFC 6749 §5.1). Each adds 4412 characters plus its name: a token response with
  a hybrid access token and a hybrid ID token grows by about 8.9 KB. A body has no header or cookie
  ceiling.
- **A pushed Security Event Token has no body member.** RFC 8935 push sends the SET itself as the
  body. SSF receivers use the reference endpoint.

A client that has the access token's signature may pass it to the resource server in one request
header field, **`PQC-Signature`**:

```http
GET /mcp HTTP/1.1
Authorization: Bearer eyJhbGciOiJFZERTQSIs...
PQC-Signature: :g0e4CKA...:
```

- **Its value** is a Structured Field Byte Sequence (RFC 9651): the raw signature in base64 between
  colons, 4414 characters for ML-DSA-65.
- **It signs one thing:** the access token in the `Authorization` field of the same request, under
  the `Bearer` or the `DPoP` scheme. It is never read for any other token. A request with no access
  token in `Authorization` has no use for it.
- **Size.** The field line is about 4.4 KB; with a 1 KB bearer token, about 5.5 KB of header lines.
  Each line stays under the 8 KB per-line limit of nginx (`large_client_header_buffers`) and the
  8190-byte field limit of Apache (`LimitRequestFieldSize`), and the whole stays under the 16 KB
  header limit of Node.js (`--max-http-header-size`). With ML-DSA-87 (#1198) the field is 6174
  characters, still under both per-line limits. It does not fit a cookie, and nothing puts it in
  one.
- **Optional.** A client that does not send it loses nothing: the verifier fetches the signature by
  reference, once per token.

### 4. The guard's order

`@qauth-labs/resource-guard` keeps its checks and their order (#741). The classical check runs
first, then the header decides whether the token asserts a post-quantum signature. For a token
that does, the guard takes the signature from the first of these that has it:

1. **The `PQC-Signature` field** of the request, in `jwt` mode. A field that does not verify
   refuses the request: the guard does not fall back to another source. A client that sends a wrong
   signature has made an error, and a fallback would hide it.
2. **The signature kept from an earlier request** with the same token, until the token expires
   (the guard's cache since #741, now keyed by the digest of §2).
3. **Introspection**, when the guard has introspection credentials. In `introspection` mode the
   guard introspects every request already, and the signature comes in that answer; there the
   field is not read.
4. **The reference endpoint** otherwise.

So a guard needs no credentials to check the post-quantum half. Each source is fetched at most once
per token. A `404` from the endpoint is a missing signature, which refuses the token; an endpoint
that cannot be reached is an outage of the authorization server, answered `503` like an
introspection outage.

The guard's SET receiver (`security-events.ts`) follows the same rule for SETs: it requires the
post-quantum half once the transmitter's JWKS publishes an ML-DSA key, and fetches the signature by
reference.

**The same rule binds QAuth when it verifies another issuer's token:** an ID-JAG it consumes
(ADR-011), an upstream provider's ID token (#601). When the issuer's JWKS publishes an ML-DSA key,
QAuth requires the post-quantum half, and takes the signature from the upstream token response's
`id_token_pqc_signature` when there is one, by reference otherwise.

### 5. Which tokens are hybrid

While hybrid signing is on, **every JWS the server signs with a `token_signing` or `event_signing`
key is hybrid**: access tokens, ID tokens, back-channel logout tokens, ID-JAG assertions and
Security Event Tokens, verification SETs included. This replaces the #1187 amendment's list of
tokens that stay classical: its reason was that no channel reached their verifiers, and §2 is that
channel.

- **Every classical key gets its own ML-DSA-65 partner.** A realm's RS256 `token_signing` key, which
  signs the realm's ID tokens when the realm has one (#309) and the access tokens of #1177, is paired
  like its EdDSA key: an RS256 + ML-DSA-65 pair. So are the `event_signing` keys, EdDSA or RS256. A pair
  is generated together, published ahead together and rotated together (ADR-005, the #1191
  amendment). An ML-DSA key is never shared between two classical keys and never paired with a
  classical key that already exists. The carrier allows any classical algorithm: what it fixes is
  the post-quantum half.
- **`pqc_kid` is always present**, because a realm JWKS then holds more than one `AKP` key. The SSF
  JWKS (`/ssf/jwks.json`) publishes the `event_signing` partners, so a token verifier still never
  accepts a SET key (d-1026-09).
- **JWKS size.** Each pair adds about 2.9 KB (ADR-005, the #1194 amendment). A realm with an EdDSA
  and an RS256 token key holds two pairs, four through a rotation's retention window: about 11.5 KB
  of JWKS. The bench measures it once the pairs exist.
- **The store.** The server keeps every detached signature under the digest of §2, from signing
  until the token's `exp`. A SET has no `exp`: each delivery attempt keeps its signature for 24
  hours. Entries written under the token's `jti` before this change are read until they expire,
  one access-token lifetime. An ID token adds one entry per sign-in.
- **`id_token_hint`.** The server reads its own ID token back as a hint at RP-Initiated Logout
  (`helpers/end-session.ts`). A hint whose post-quantum half verifies works as today. A hint that
  passes the classical check but not the post-quantum one (expired, so its signature is gone,
  signed before hybrid signing was on, or forged) counts only as naming its client, like a
  `client_id` parameter: the server picks among that client's registered return URIs, asks the
  user to confirm the logout, and selects no session from it. A forged hint can therefore do
  nothing that a `client_id` parameter cannot.

### 6. Refused, not deferred

- **A compound token** (the classical JWS and the ML-DSA signature in one string) is refused. A
  user token with an ML-DSA-65 signature inlined is 5419 bytes (#1194): over a cookie, over a URL,
  66% of an 8 KB header line; with ML-DSA-87, which CIRG's assessment recommends where it fits, about
  7.2 KB, so a DPoP proof in the same request leaves little room. It breaks every classical verifier,
  which is what the detached carrier exists to avoid. And it would be a second token format beside
  the carrier the 1.0 promise already holds (ADR-018 §3).
- **Post-quantum-only tokens on internal hops** (a gateway exchanging the hybrid token for an
  ML-DSA-only one) are refused. An ML-DSA-only signature rests on lattices alone, and CIRG expects
  the lattice attack of November 2026 to be improved; the policy of ADR-005 (#1190) is that a
  hybrid signature holds while either half holds. It would also add a token issuer at every edge
  and a signature format the carrier does not define. Pure post-quantum signing stays ADR-005's
  Phase 3, outside the plan.
- **`PQC_TOKEN_DELIVERY=self-contained`** stays refused. Nothing carries the signature inside the
  token. The setting no longer chooses anything, since all three ways are always on; the server
  change of §2 retires it under ADR-018's rules for removed settings.

### 7. The order of the work

1. The reference endpoint and the store under the digest (§2, §5 store).
2. The body members (§3).
3. The guard's order (§4).
4. #1195 turns hybrid signing on by default. It waits for 1 to 3, so that no guard without
   credentials refuses every token, and its upgrade note tells operators which way their verifiers
   take.
5. Every token hybrid (§5), after #1195. Its upgrade step reuses #1195's: new pairs for the RS256
   and `event_signing` keys, published ahead for the usual window.

### 8. The Internet-Draft

`draft-ayan-jose-parallel-hybrid-jws-00` defines the carrier (ADR-005, the #740 amendment). Its
first revision defines every way of this record: introspection, the reference endpoint and its
metadata member, the token response members and the request header field. It lists the IANA
registrations it would request if it advances: the OAuth parameters, the authorization server
metadata member and the HTTP field name. The names stay private to QAuth until IANA registers them,
as the #740 amendment says of the header members.

## Alternatives Considered

### Introspection only

Rejected. It needs credentials at every resource server, and an MCP client cannot help: once #1195
publishes an ML-DSA key, every guard without credentials would refuse every token. Introspection
stays as one of the ways.

### The reference endpoint only

Rejected. A verifier that must not call the authorization server at request time, or a client that
already holds the signature, would have no way to use it. The body members cost one member per body
and nothing at the endpoint.

### Keying the reference endpoint by `jti`

Rejected. Not every token carries a `jti` (an ID token need not), a `jti` is in the clear in the
token's payload, and the endpoint would then bind the answer to a claim, not to the bytes the
signature covers. The digest binds the answer to exactly one JWS, which is what the draft requires
of every delivery way.

### Sending the signature in the request header only

Rejected as the only way, for the reason MCP gives: most clients will never send it. It stays as an
option for clients that hold the signature.

### A compound token, and post-quantum-only internal hops

Refused: §6.

## Consequences

### Positive

- Every verifier can check the post-quantum half, with or without credentials, so hybrid signing on
  by default protects tokens beyond the server's own routes.
- #1195 can turn hybrid signing on without breaking guards that have no introspection credentials.
- ID tokens, logout tokens, SETs and ID-JAG assertions get the same protection as access tokens.
- The bearer token, cookies and URLs are unchanged in size.

### Negative

- A new public endpoint, a header field and four body members enter the 1.0 promise. Removing any
  of them later is a breaking change.
- More signing work and store memory: every token kind is signed twice and stored for its life.
- Up to four ML-DSA keys in a realm JWKS through a rotation, about 11.5 KB.
- Token responses grow by up to about 8.9 KB.
- An expired `id_token_hint` no longer skips the logout confirmation while hybrid signing is on.

### Neutral

- The carrier and its verification rules do not change. A classical verifier sees no difference.
- Introspection keeps returning the signature as it does today.

## Related

- [ADR-005: Post-Quantum Cryptography — Hybrid Signing Roadmap](./005-pqc-hybrid-signing.md) (the
  #245, #247, #875, #1187, #1190, #1191 and #1194 amendments)
- [ADR-011: Enterprise-Managed Authorization](./011-enterprise-managed-authorization.md)
- [ADR-018: QAuth 1.0 — Scope, Stability Promise and Release Path](./018-1-0-scope-and-stability.md)
  §3, §5
- Issues #1192 (this record), #741 (the guard's check), #1187, #1194, #1195, #1198, #740
- [RFC 6749 §5.1](https://www.rfc-editor.org/rfc/rfc6749#section-5.1) ·
  [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662) ·
  [RFC 8414](https://www.rfc-editor.org/rfc/rfc8414) ·
  [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693) ·
  [RFC 8935](https://www.rfc-editor.org/rfc/rfc8935) ·
  [RFC 9651](https://www.rfc-editor.org/rfc/rfc9651) ·
  [RFC 6265](https://www.rfc-editor.org/rfc/rfc6265)
- [nginx `large_client_header_buffers`](https://nginx.org/en/docs/http/ngx_http_core_module.html#large_client_header_buffers) ·
  [Apache `LimitRequestFieldSize`](https://httpd.apache.org/docs/2.4/mod/core.html#limitrequestfieldsize) ·
  [Node.js `--max-http-header-size`](https://nodejs.org/api/cli.html#--max-http-header-sizesize)
