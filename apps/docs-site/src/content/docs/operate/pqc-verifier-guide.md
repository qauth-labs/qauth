---
title: PQC Verifier Guide
description: How token verifiers behave when hybrid post-quantum signing (ADR-005) is enabled — what changes, what doesn't, and what to do if you validate the PQC signature.
sidebar:
  order: 6
lastVerified: '2026-12-06'
---

This guide explains how token **verifiers** behave with QAuth's post-quantum
hybrid-signing feature (ADR-005): what changes, what doesn't, and what — if
anything — you need to do. The operator of the QAuth server has the
[PQC Operator Runbook](/operate/pqc-runbook/): how to turn hybrid signing on
and off, what to size and what to watch.

> **TL;DR for existing integrators: nothing is required.** A classical,
> Ed25519-only verifier keeps working **unchanged**. Hybrid signing is designed
> so the bearer token stays an ordinary `EdDSA` JWS that stock JOSE libraries
> validate byte-for-byte. Read on only if you want to _additionally_ validate
> the post-quantum signature.
>
> **On `@qauth-labs/resource-guard`, the guard validates it for you** once the
> issuer publishes an ML-DSA key, with no credentials: it fetches the signature
> by reference when no other source has it. See
> [Verifying with `resource-guard`](#5-verifying-with-resource-guard).

## Current status (read this first)

Hybrid (Ed25519 + ML-DSA-65, or ML-DSA-87 where a realm chooses it) signing has **shipped** and is wired into the live
token routes: `POST /oauth/token` and `POST /auth/login` issue hybrid-signed
access tokens whenever it's on, each with its detached PQC signature beside it
in the response (`access_token_pqc_signature`), and `POST /oauth/introspect`
returns the detached PQC component for a hybrid token (see
[OAuth 2.1 Flow → Introspection](/integrate/oauth-flow/#token-introspection-rfc-7662)).
It is a **capability that is OFF by default** (`HYBRID_SIGNING_ENABLED=false`),
so a fresh deployment issues classical Ed25519 access/ID tokens and serves an
EdDSA-only JWKS until an operator opts in. ID tokens are always classical
Ed25519 (or RS256, when configured) — only access tokens can carry the PQC
signature. [ADR-022](/reference/records/adr/022-pqc-signature-delivery/)
decides that every token the server signs becomes hybrid; that is not built
yet. This guide describes the behavior you will observe **once an
operator enables hybrid signing**.

With hybrid signing on, the server checks the post-quantum half of its own
access tokens wherever it checks one: introspection, revocation, logout, token
exchange, userinfo, the admin API and every other API it guards. It reads the
ML-DSA-65 signature it stored under the token's `jti`. A token with no valid
stored signature is refused, and introspection reports it `active: false`.
That covers a token signed with Ed25519 alone, one issued before hybrid
signing was turned on, and one whose stored signature is gone. So
introspection hands out a `pqc_signature` only beside an `active: true` that
has checked it.

[`@qauth-labs/resource-guard`](https://github.com/qauth-labs/qauth/blob/main/libs/sdk/resource-guard/README.md),
QAuth's own resource-server SDK, performs the PQC signature check for you
(#741): its `pqc` option is described in
[section 5](#5-verifying-with-resource-guard). Another verifier follows the
"If you want to validate the post-quantum signature" checklist below.

> The linked [Security Gate Review](/reference/records/security/005-pqc-hybrid-signing-review/)
> was re-checked against the code on 2026-12-04 (#1193). Its checklist says,
> item by item, what is done and what still stands before hybrid signing can
> be on by default.

## The design in one paragraph

QAuth uses a **detached parallel** hybrid signature, deliberately _not_ the
strict concatenated composite of the JOSE/LAMPS drafts. A hybrid token **is** an
ordinary Ed25519 compact JWS: the JWS `alg` stays `EdDSA`, and a stock verifier
validates it with no changes. The ML-DSA (FIPS 204) post-quantum signature,
ML-DSA-65 (NIST Level 3) or, for a realm whose pair has that partner,
ML-DSA-87 (Level 5, #1198), covers the **identical** JWS signing-input and is carried
**alongside** the token — never inside the compact string — and delivered
out-of-band: by introspection, by reference, and beside the token in the
response that hands it out. Three non-critical protected-header members
advertise the PQC signature to verifiers that care: `pqc_ver`, the version of
the construction (`urn:qauth:jws:parallel-hybrid:v1-rc.0`), `pqc_alg` and
`pqc_kid`. A classical verifier ignores them. This is why existing verifiers
need no changes. The carrier's next version, `urn:qauth:jws:parallel-hybrid:v1-rc.1`,
adds a hash-based second post-quantum signature beside the ML-DSA one
([below](#v1-rc1-the-hash-based-second-signature)); the server signs none yet.

The construction is written up as an individual JOSE Internet-Draft,
`draft-ayan-jose-parallel-hybrid-jws-00` (#740), with the verification rules
below and test vectors.

## 1. JWKS: mixed key types (`OKP` + `AKP`)

When hybrid signing is configured, `GET /.well-known/jwks.json` publishes the
ML-DSA public key **alongside** the Ed25519 key:

```jsonc
{
  "keys": [
    {
      // Ed25519 signing key — RFC 8037. Verifies the bearer token.
      "kty": "OKP",
      "crv": "Ed25519",
      "x": "…",
      "use": "sig",
      "alg": "EdDSA",
      "kid": "ed-2026",
    },
    {
      // ML-DSA-65 public key — the post-quantum half. Public material only.
      "kty": "AKP",
      "pub": "…", // base64url raw ML-DSA-65 public key (1952 bytes)
      "use": "sig",
      "alg": "ML-DSA-65",
      "kid": "mldsa-2026",
    },
  ],
}
```

**Classical-only verifiers: no action required.** RFC 7517 requires a verifier
to **ignore** JWK entries whose `kty` it does not understand. Every mainstream
JOSE library already does this — it selects the `OKP`/`EdDSA` key by `alg`/`kid`
and skips the `AKP` entry. The `AKP` entry never affects Ed25519 verification.

The `AKP` entry carries **only** the public key (`pub`); it never contains
private material (no `priv`, no `d`).

> The `AKP` entry is the realm's ML-DSA-65 key, the second key of its token
> key pair. A realm gets the pair only while `HYBRID_SIGNING_ENABLED` is on:
> generated, or imported from `JWT_MLDSA_PRIVATE_KEY` with `JWT_PRIVATE_KEY`.
> Turning hybrid signing off does not remove the entry at once. It stays
> published until a rotation retires the pair and the retired key's retention
> ends.
>
> A realm may pair its Ed25519 key with an ML-DSA-87 key instead (#1198). Its
> `AKP` entry then has `alg: "ML-DSA-87"` and a 2592-byte `pub` (3456
> base64url characters), and its tokens' signed `pqc_alg` is `ML-DSA-87`. A
> realm changes its partner only by a new pair, so while the old pair's
> retention runs its JWKS holds one key of each. Pick the key by the signed
> `pqc_kid`, and refuse it unless its `alg` is the signed `pqc_alg`.
>
> A realm may sign with a P-384 key in place of the Ed25519 one (#1245, under
> an `ecdsa-p384` value of `SIGNING_ALGORITHM_MODE`). Its JWKS entry is
> `"kty": "EC"`, `"crv": "P-384"`, `"alg": "ES384"`, with `x` and `y`, and its
> tokens' `alg` is `ES384`; the carrier, the `pqc_*` members and the detached
> signature are the same. Select the classical key by `kid` and refuse it
> unless it fits the header `alg`: an `OKP` Ed25519 key for `EdDSA`, an `EC`
> P-384 key for `ES384`. The shared test vectors hold both.

## 2. Token delivery: reference-token / introspection is the default

The post-quantum signature is large. Measured on 2026-12-04 on representative
tokens signed by a realm's own keys, with hybrid signing on
(`apps/auth-server/src/app/token-size.bench.test.ts`, #1194), and on
2026-12-05 for a realm whose pair has an ML-DSA-87 partner (#1198):

| Artifact                                    | Bytes    | Fits a 4 KB cookie? | Fits a 2 KB URL? |
| ------------------------------------------- | -------- | ------------------- | ---------------- |
| User access **bearer** JWS                  | **1007** | ✅                  | ✅               |
| Agent access **bearer** JWS, `act` chain    | **970**  | ✅                  | ✅               |
| ID token (classical, EdDSA)                 | **704**  | ✅                  | ✅               |
| Detached **ML-DSA-65** signature            | **4412** | ❌                  | ❌               |
| Detached **ML-DSA-87** signature            | **6170** | ❌                  | ❌               |
| Compound (bearer + signature), if inline    | **5419** | ❌                  | ❌               |
| Introspection response with `pqc_signature` | **4747** | —                   | —                |
| The same, ML-DSA-87 partner                 | **6505** | —                   | —                |
| Realm JWKS, one active and one retired pair | **5742** | —                   | —                |
| The same, ML-DSA-87 partner                 | **7448** | —                   | —                |

Because the signature is detached, the **bearer token stays about 1 KB** in
every channel — it never balloons. The ML-DSA signature, 4412 bytes for
ML-DSA-65 and 6170 for ML-DSA-87, is delivered out-of-band: in the
introspection response, by the reference endpoint, and beside the token in the
token response. ADR-005 (the #1194
amendment, and for ML-DSA-87 the #1245/#1198 one) gives the full tables, the store's memory per live token and the budgets the
bench holds each number to. Accordingly:

- **Introspection.** The bearer token is validated normally; the PQC component
  is retrieved through **RFC 7662 introspection** (a POST body, with no
  header/cookie size ceiling). QAuth's own `/oauth/introspect` serves it as
  `pqc_signature`. It needs the resource server's client credentials.
- **By reference.** `GET /pqc/signature?digest=<d>` on the realm's issuer, where
  `<d>` is the base64url SHA-256 digest of the token's JWS Signing Input (the
  token up to its last `.`), 43 characters. It needs no credentials and answers
  `pqc_signature` and `pqc_alg`, with
  `Cache-Control: public, max-age=<seconds until the token expires>, immutable`.
  An unknown or expired digest answers `404`, a malformed one `400`, and a
  store that cannot be read `503`, never a `404`. It is not a status endpoint:
  a revoked token's signature stays available until the token expires. The AS
  metadata, the OpenID Connect discovery document and the SSF configuration name
  it `pqc_signature_endpoint` while hybrid signing is on
  ([API reference](/integrate/api-reference/#get-pqcsignature)).
- **In the token response.** The response that hands out a hybrid access token
  carries its signature beside it as `access_token_pqc_signature` (ADR-022 §3,
  #1233): the token endpoint for every grant, token exchange (RFC 8693)
  included, and `POST /auth/login`. It is the signature the reference endpoint
  serves for the token, base64url without padding. A classical token's
  response has no such member, and a client that does not know it ignores it
  (RFC 6749 §5.1). The member is for the client, which does not verify its
  access token: it may pass the signature on to a resource server in the
  `PQC-Signature` request header (below).

The server keeps each signature under that digest for the token's lifetime
(`apps/auth-server/src/app/helpers/pqc-signature-store.ts`). No setting chooses
how a verifier gets it: `PQC_TOKEN_DELIVERY`, whose only value was `reference`,
was removed in 0.3.0, and `PQC_SELF_CONTAINED_ACK` in 0.2.4. Either one, set,
stops the boot. Before 0.2.4 both were accepted and ignored: the signature was
delivered by introspection whatever they said.

### The `PQC-Signature` request header

A client that holds an access token's `access_token_pqc_signature` may send it
to a resource server with the token, so the resource server need not fetch the
signature itself (ADR-022 §3):

```http
GET /mcp HTTP/1.1
Authorization: Bearer eyJhbGciOiJFZERTQSIs...
PQC-Signature: :g0e4CKA...:
```

- **The value** is a Structured Field Byte Sequence
  ([RFC 9651](https://www.rfc-editor.org/rfc/rfc9651) §3.3.5): the raw
  signature in standard base64, with its padding, between colons. The member
  is base64url without padding, so decode it and encode the bytes again:
  `` `:${Buffer.from(signature, 'base64url').toString('base64')}:` `` in
  Node.js. The field value is 4414 characters for ML-DSA-65 and 6174 for
  ML-DSA-87.
- **It signs one token:** the access token in the `Authorization` field of the
  same request, under the `Bearer` or the `DPoP` scheme. Send it with no
  other token, and never in a cookie, a query string or any other part of a
  URL. The server never puts it in one either.
- **Send it only to resource servers that accept the larger header section.**
  The field line is about 4.4 KB for ML-DSA-65 and 6.2 KB for ML-DSA-87; with a
  1 KB bearer token, about 5.5 KB or 7.3 KB of header lines. That fits under
  nginx's 8 KB per-line limit (`large_client_header_buffers`), Apache's
  8190-byte field limit (`LimitRequestFieldSize`) and the 16 KB Node.js allows
  for all header lines together (`--max-http-header-size`), but a server or a
  proxy on the way that is configured lower refuses the request, typically
  with `431` or `400`. Send it to a resource server only when you know that
  it, and every proxy in front of it, accepts it.
- **Optional.** A client that does not send it loses nothing: the resource
  server fetches the signature by reference or by introspection, once per
  token.

A resource server that reads the field verifies it like a signature from any
other source (section 4); a field that does not verify refuses the request,
with no fallback to another source (ADR-022 §4). `@qauth-labs/resource-guard`
reads the field first, in `jwt` mode (section 5).

### Decided, planned: the ID token and logout token signatures, every token hybrid (ADR-022)

Introspection needs client credentials, and an MCP client sends a resource
server the bearer token and nothing else. So
[ADR-022](/reference/records/adr/022-pqc-signature-delivery/) (#1192) adds ways
beside introspection. The reference endpoint and the access token's signature
in the token response above ship; the rest is planned:

- **In bodies, for the other tokens** (planned, in #1235). Once ID tokens and
  logout tokens are hybrid, the token response carries
  `id_token_pqc_signature` beside the ID token, and the back-channel logout
  request `logout_token_pqc_signature` beside the logout token, named by the
  same rule as `access_token_pqc_signature`.
- **Every token hybrid.** ID tokens, logout tokens, ID-JAG assertions and
  Security Event Tokens become hybrid too, each classical key (EdDSA or RS256)
  with its own ML-DSA-65 key, so `pqc_kid` is always present.

A compound token, with the signature inside it, is refused for good: at 5419
bytes it is over a cookie and a URL, and it breaks every classical verifier.

## 3. Draft revision implemented, and churn risk

Post-quantum JOSE is still standardizing. QAuth pins the identifiers it emits so
a draft revision cannot silently change the wire shape:

- **ML-DSA public key in JWKS** (`kty: "AKP"`, `pub` member) and the
  **`ML-DSA-65` algorithm spelling** follow **[RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html)**
  ("ML-DSA for JOSE and COSE", Standards Track, May 2026 — the published
  successor to `draft-ietf-cose-dilithium`, final revision `-11`). `ML-DSA-65`
  is IANA-registered in the JOSE "JSON Web Signature and Encryption Algorithms"
  registry, and is a _fully-specified_ identifier per
  **[RFC 9864](https://www.rfc-editor.org/rfc/rfc9864.html)** — `alg` alone
  determines the operation, with no companion parameter member.
- The `pqc_ver` / `pqc_alg` / `pqc_kid` protected-header members are **private,
  unregistered JOSE header parameters**, kept **non-critical** so classical
  verifiers ignore them. `pqc_ver` carries the versioned identifier of the
  construction, `urn:qauth:jws:parallel-hybrid:v1-rc.0` (ADR-018 §5: a release
  candidate until 1.0). The Internet-Draft `draft-ayan-jose-parallel-hybrid-jws-00`
  defines all three, and the introspection members `pqc_signature` and `pqc_alg`.
  The names stay private to QAuth until IANA registers them, which happens only
  if the draft advances.
- **Which version an issuer speaks.** While hybrid signing is on, the AS
  metadata (`/.well-known/oauth-authorization-server`) and the OpenID Connect
  discovery document list the `pqc_ver` values of the server's hybrid tokens in
  `pqc_ver_values_supported`, today
  `["urn:qauth:jws:parallel-hybrid:v1-rc.0"]` (#1199). A verifier learns there,
  before its first token, whether it implements the version the issuer signs.
  An issuer that moves to a new version lists both while tokens of the earlier
  one are valid. The member is absent while hybrid signing is off. It does not
  say that every token is hybrid, and it is not in the SSF configuration: ID
  tokens, logout tokens and Security Event Tokens are still classical.

> ✅ **Pin corrected (#274, the first half of review checklist item 1; the
> second half, #1201, has a verifier that shares no code with QAuth, Go's
> `crypto/mldsa`, check a running server's JWKS and hybrid tokens in CI: the
> reader in `tools/pqc-interop` follows this page).** The in-code
> constant was previously named `PQC_JOSE_COMPOSITE_DRAFT` and pointed at
> `draft-prabel-jose-pq-composite-sigs-02` — a draft describing the
> _concatenated composite_ construction QAuth deliberately does **not**
> implement. The emitted wire shape was always correct (there was no interop
> break); only the citation was wrong. The constant is now
> `PQC_JOSE_MLDSA_SPEC = 'RFC 9964'`, with `PQC_JOSE_ALG_POLICY_SPEC = 'RFC 9864'`
> for alg-identifier policy. See the
> [security review](/reference/records/security/005-pqc-hybrid-signing-review/).

### `v1-rc.1`: the hash-based second signature

[ADR-022](/reference/records/adr/022-pqc-signature-delivery/) (the 2026-12-05
amendment) gives every hybrid token a second detached post-quantum signature,
SLH-DSA-SHA2-128f (FIPS 205), over the same JWS signing-input. SLH-DSA rests on
its hash function alone, so a token holds while either post-quantum signature
holds. `@qauth-labs/core-crypto` signs and verifies it since #1247; the server
signs none yet.

- **The header.** Two more non-critical protected-header members name it:
  `pqc_hbs_alg`, the hash-based algorithm (`SLH-DSA-SHA2-128f`, the only one
  the carrier takes), and `pqc_hbs_kid`, the key id of the SLH-DSA key in the
  JWKS. A header that carries either also carries the ML-DSA members: the
  hash-based signature is added to the ML-DSA one, never in place of it.
- **The version.** A token with the hash-based signature carries `pqc_ver`
  `urn:qauth:jws:parallel-hybrid:v1-rc.1`; one without it keeps
  `urn:qauth:jws:parallel-hybrid:v1-rc.0`. A verifier of `v1-rc.0` alone would
  ignore the new members, so it refuses a `v1-rc.1` token as an unknown version,
  and never reads it as classical.
- **The signature.** Pure SLH-DSA (`slh_sign`, FIPS 205 §10.2.1) with the empty
  context string, never HashSLH-DSA: 17088 raw bytes, 22784 base64url
  characters. Signing is randomized.
- **The key.** An RFC 9964 `AKP` JWK with `alg` `SLH-DSA-SHA2-128f` and `pub`
  the 32-byte public key (`PK.seed` followed by `PK.root`), 43 characters, with
  the same members as an ML-DSA key. The algorithm name is FIPS 205's set in the
  spelling of `draft-ietf-cose-sphincs-plus-11`, which registers only the small
  sets; it stays unregistered until IANA registers it.
- **Delivery.** The ways that hand a verifier the hash-based signature, and the
  server's key sets that make it, come with #1248. No QAuth server issues a
  `v1-rc.1` token before then, and none by default before #1195.

**The AKP key members are stable**: RFC 9964 is a published Standards Track
RFC, so `kty`/`alg`/`pub` will not change under you. The `pqc_*` header members
are unregistered, but their names and the identifier are fixed by the draft: a
change to the rules they stand for gets a new `pqc_ver` value, so a verifier
sees it rather than misreads it. Hybrid tokens signed before #740 carry
`pqc_alg` and `pqc_kid` without `pqc_ver`.

If QAuth ever adds a true composite path, that is a _separate_ specification —
[`draft-ietf-jose-pq-composite-sigs`](https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/)
("PQ/T Hybrid Composite Signatures for JOSE and COSE", the WG-adopted successor
to the individual `-prabel-` draft) — and would be pinned under its own constant.

## 4. Migration checklist

### If you are a classical, Ed25519-only verifier

**Nothing is required.** Concretely, confirm only that:

- [ ] You fetch keys from `GET /.well-known/jwks.json` and **select by `kid` /
      `alg`** (as every JOSE library does), rather than assuming a single-entry
      JWKS. You will simply skip the `AKP` entry.
- [ ] You pin the accepted algorithms (you should already — it blocks `alg`
      confusion). The bearer token's `alg` stays the realm's classical one
      under hybrid: `EdDSA`, or `ES384` for a realm that signs with P-384
      (#1245). Add `ES384` to your list before a realm you trust moves to
      P-384 (#1195); `@qauth-labs/resource-guard` accepts both by default.

That's it. Your integration is unaffected by the rollout.

### If you want to validate the post-quantum signature

Opt-in, for verifiers that want forward-secure assurance. On
`@qauth-labs/resource-guard`, the guard does all of this
([section 5](#5-verifying-with-resource-guard)). For any other verifier, this
is a checklist for building it yourself:

- [ ] Check, when you configure the issuer, that you implement a version its
      `pqc_ver_values_supported` lists. A token of a version you do not
      implement is refused (next item), so a verifier that implements none of
      them would refuse every hybrid token. Never set your downgrade policy
      from the member: it is the issuer's description, not your requirement.
- [ ] Treat a token whose signed header carries **any** of `pqc_ver`,
      `pqc_alg`, `pqc_kid`, `pqc_hbs_alg` and `pqc_hbs_kid` as asserting a PQC
      signature, and check all of the rest. Reject it when `pqc_ver` is neither
      `urn:qauth:jws:parallel-hybrid:v1-rc.0` nor
      `urn:qauth:jws:parallel-hybrid:v1-rc.1`, when a `v1-rc.0` header carries
      `pqc_hbs_alg` or `pqc_hbs_kid`, or when `pqc_alg` is neither `ML-DSA-65`
      nor `ML-DSA-87`, or names one your library does not verify: an unknown
      version or algorithm is not a classical token.
- [ ] Ignore a detached signature you receive for a token whose signed header
      carries none of the five: nothing the issuer signed vouches for it, so
      it never satisfies a policy that requires a PQC signature.
- [ ] Read the `AKP` public key whose `alg` is the signed `pqc_alg` from
      JWKS, selecting it by the token's signed `pqc_kid` header (not any
      unsigned transport field). Reject a `pqc_kid` that names a key of
      another `alg`. With no `pqc_kid`, use the set's only key of that `alg`;
      with two, reject.
- [ ] Get that key over a channel a quantum attacker cannot break: pin it,
      configure it, or fetch it over a connection authenticated with a
      post-quantum or hybrid algorithm. A JWKS fetched over TLS with an ECDSA or
      RSA certificate can be swapped by an attacker who breaks that
      certificate, AKP key included, and then every check here passes on a
      forged token. The same holds for the introspection call below.
- [ ] Obtain the detached ML-DSA signature via **introspection**, the
      **reference endpoint** named `pqc_signature_endpoint`, or, at a resource
      server, the **`PQC-Signature` field** of the request (section 2). A
      field that does not verify refuses the request: do not fall back to
      another source. Reject the token when the response's `pqc_alg` differs from the signed
      `pqc_alg`; never use the response's value in its place.
- [ ] Recompute the JWS signing-input — `base64url(header) + "." +
  base64url(payload)` — and verify the ML-DSA signature, under the parameter
      set the signed `pqc_alg` names, over those exact bytes with the `AKP`
      public key. (This is the same preimage the Ed25519
      signature covers, so tampering breaks both.)
- [ ] When the signed header carries `pqc_hbs_alg` or `pqc_hbs_kid`, check the
      hash-based signature after the ML-DSA one, in this order: both members
      are present and `pqc_hbs_alg` is `SLH-DSA-SHA2-128f`; the signature is
      present, unpadded base64url and 17088 bytes long; an algorithm the transport reports with it
      equals the signed `pqc_hbs_alg`; exactly one `AKP` key of that `alg` has
      the signed `pqc_hbs_kid`, and its `pub` is a 32-byte key; and the
      signature verifies with it, pure
      SLH-DSA with the empty context (`slh_verify`), over the same signing
      input. Any failure refuses the token, whatever your policy. A
      hash-based signature beside a header without these members is ignored,
      like an unvouched ML-DSA one.
- [ ] Decide your **downgrade policy**, per issuer, in your configuration.
      Verifying the Ed25519 signature is the classical floor; require the PQC
      component wherever you expect post-quantum assurance. Never infer that
      requirement from the tokens you receive: an attacker who can forge
      Ed25519 sends a token whose header carries none of the five members, and
      only a configured requirement rejects it. Treat a missing signature as a
      rejection rather than a silent downgrade — a token whose signed header
      carries any of `pqc_ver`, `pqc_alg`, `pqc_kid`, `pqc_hbs_alg` and
      `pqc_hbs_kid` but whose detached
      signature you cannot retrieve is unverifiable, not a degraded-but-valid
      token, whatever your policy.
- [ ] Once the issuer's JWKS publishes an SLH-DSA key, **require the
      hash-based signature** too: refuse a token whose signed header carries no
      `pqc_hbs_alg`. Otherwise an attacker who can forge the classical and the
      ML-DSA signatures simply leaves the hash-based members out. The version
      does not decide this: a `v1-rc.1` header without the members passes
      where your policy allows it. In `@qauth-labs/core-crypto`, `verifyHybrid`
      takes this policy as its `requirePqcHbs` option, which implies
      `requirePqc`.
- [ ] Test your verifier against the shared vectors,
      [`test-vectors/pqc/parallel-hybrid-jws.json`](https://github.com/qauth-labs/qauth/blob/main/test-vectors/pqc/parallel-hybrid-jws.json):
      72 cases, each with the outcome the rules above give, 30 of them on the
      hash-based signature of `v1-rc.1` (#1247), whose new input members make
      the file name the format `qauth-vectors/1-rc.1`. The file's
      `description` states the rules step by step. Its neighbour
      [`akp-jwk.json`](https://github.com/qauth-labs/qauth/blob/main/test-vectors/pqc/akp-jwk.json)
      checks how you read the `AKP` key itself.

## 5. Verifying with `resource-guard`

[`@qauth-labs/resource-guard`](https://github.com/qauth-labs/qauth/blob/main/libs/sdk/resource-guard/README.md#hybrid-post-quantum-tokens)
runs the checklist above itself. Its `pqc` option sets the downgrade policy:

| `pqc`        | A token whose signed header asserts a PQC signature | A token signed with Ed25519 alone |
| ------------ | --------------------------------------------------- | --------------------------------- |
| `'required'` | verified; refused unless the signature is valid     | refused                           |
| `'accept'`   | verified; refused unless the signature is valid     | accepted                          |
| `'off'`      | accepted on its Ed25519 signature                   | accepted                          |

**Left unset, `pqc` follows the issuer**: `'required'` while the issuer's JWKS
publishes an `AKP` key, and `'off'` only while it publishes none. The guard
reads this from the JWKS it already fetches for the Ed25519 key, so a guard
pointed at a classical issuer validates exactly as before, and the same guard
starts requiring the PQC signature once the issuer turns hybrid signing on and
publishes its ML-DSA key.

**The hash-based signature follows the issuer too** (#1249). With `pqc` unset
or `'required'`, the guard also requires the SLH-DSA signature of `v1-rc.1`
once the issuer's JWKS publishes an SLH-DSA key, and refuses a token whose
header names none, a `v1-rc.0` token included; `'accept'` does not require it.
A header that names one, by `pqc_hbs_alg` or `pqc_hbs_kid`, binds in every
mode but `'off'`: the guard checks it after the ML-DSA signature, in the order
of the shared vectors, and refuses a `v1-rc.0` header that carries either
member. Update the guard before a realm switches to a key set with an SLH-DSA
key (#1195): a guard of an earlier release refuses every `v1-rc.1` token as an
unknown version.

The rule reads the JWKS, not the issuer's switch: while the JWKS still
publishes the ML-DSA key, a guard with `pqc` unset keeps refusing tokens
signed with Ed25519 alone, also after the issuer turns hybrid signing off.
Before turning it off, set `pqc: 'accept'` on the resource servers' guards, or
retire the ML-DSA key from the JWKS.

**`'accept'` is a downgrade.** It accepts a token signed with Ed25519 alone, so
anyone able to forge Ed25519 sends a token without the three header members
and is accepted. It exists for a migration window: while tokens issued before
hybrid signing was turned on are still in flight, which is one access token
lifetime (`ACCESS_TOKEN_LIFESPAN`, 900 seconds by default). The guard logs the
choice once, at start. A token that does assert a PQC signature is held to it
in `'accept'` mode as in `'required'` mode.

**The guard needs no credentials** to check the PQC signature (ADR-022 §4,
#1234). In `jwt` mode, for a token whose signed header asserts one, it takes
each signature from the first of these that has it:

1. **The request's `PQC-Signature` field** (section 2), for the ML-DSA
   signature only. The Fastify plugin
   reads it; another host passes it to `guard.authenticate` as
   `{ pqcSignature }`. A field that does not parse or does not verify refuses
   the request, with no fallback to another source.
2. **The outcome the guard keeps** for the token, under the SHA-256 digest of
   its JWS Signing Input, until the token expires (up to 1,000 tokens per
   guard): whether each signature verified and with which key, not the
   signatures (#1249). On every request the guard checks those keys again
   against its deny-list and the JWKS of that moment, so a retired or
   replaced key refuses the token at once.
3. **Introspection**, when the guard has `introspectionClient` and its answer
   carries every signature the header asserts. A token the introspection
   reports inactive is refused.
4. **The reference endpoint**: `pqc_signature_endpoint` from the issuer's
   authorization server metadata, else `<issuer>/pqc/signature`. It answers
   both signatures, about 29 KB with the hash-based one, which a guard that
   received the ML-DSA one in `PQC-Signature` still fetches, once per token.

Each source is asked once per token, and concurrent requests with a new token
share one call. What its answer comes to is kept until the token expires, and
its keys checked on every request: a signature that does not verify, or none,
refuses the token without asking again. A `404` from the endpoint refuses the token as missing
its signature; while the guard cannot read the issuer's metadata, a `404` from
`<issuer>/pqc/signature` refuses the request but is not kept. An endpoint that
cannot be reached, a `5xx` or a timeout (5 seconds) is an outage of the
authorization server: the guard throws an `IntrospectionError`, as for an
introspection call that fails, which the Fastify plugin's host answers with
`503`, never a `401`. With `introspectionClient`,
size the server's introspection rate limit (`INTROSPECT_RATE_LIMIT`, 30 per
minute per caller by default) for the distinct hybrid tokens the resource
server sees.

- In `introspection` mode, the response the guard already asks for carries
  `pqc_signature` and `pqc_hbs_signature`, and the `PQC-Signature` field is not
  read. The guard checks the signatures once per token and keeps the outcome.
- With `introspectionLocalCheck: false`, the guard reads no JWKS: with `pqc`
  unset it checks no PQC signature itself and relies on the server's
  introspection verdict, which QAuth gives only after checking the ML-DSA
  half. `pqc: 'accept'` or `'required'` with it does not start.
- The guard's security-event receiver requires the PQC half of a Security
  Event Token once the transmitter's JWKS publishes an ML-DSA key, its
  hash-based signature too once it publishes an SLH-DSA key, and fetches its
  signatures by reference.

The guard takes the ML-DSA key from the JWKS by the token's signed `pqc_kid`,
and the SLH-DSA key by its `pqc_hbs_kid`, under the same cache rule and
deny-list as the Ed25519 key: at most 5 minutes old, fetched again for an
unknown key id at most once a minute. A validated token's `pqcVerified` is
`true` exactly when the guard verified every post-quantum signature the header
asserts. It verifies the SLH-DSA signature with `node:crypto` where the runtime
has SLH-DSA, and with `@noble/post-quantum` otherwise (Node.js 22). It passes
the shared vectors, `test-vectors/pqc/parallel-hybrid-jws.json`, both carrier
versions, in both validation modes and, with no credentials, by reference,
and by reference again with `@noble/post-quantum` checking the hash-based
signature.

## References

- [ADR-005: Post-Quantum Hybrid Signing](/reference/records/adr/005-pqc-hybrid-signing/) — the
  roadmap and the #243–248 implementation amendments.
- [Security Gate Review](/reference/records/security/005-pqc-hybrid-signing-review/) — the
  reviewed behavior and the pre-default-on checklist.
- [OAuth 2.1 Flow → Introspection](/integrate/oauth-flow/#token-introspection-rfc-7662) — the introspection endpoint
  used as the PQC delivery channel.
- [`@qauth-labs/resource-guard`](https://github.com/qauth-labs/qauth/blob/main/libs/sdk/resource-guard/README.md) —
  the resource-server SDK, which validates the Ed25519 and, with `pqc`, the
  ML-DSA-65 signature.
- [Keys](/operate/keys/) — generating the ML-DSA seed this feature needs.
- [PQC Operator Runbook](/operate/pqc-runbook/) — turning hybrid signing on
  and off on the server, and the resource servers' policy through it.
