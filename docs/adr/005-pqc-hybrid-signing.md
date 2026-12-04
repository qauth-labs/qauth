# ADR-005: Post-Quantum Cryptography - Hybrid Signing Roadmap

**Status:** Accepted
**Date:** 2026-03-18
**Authors:** QAuth Team

> **Implementation status (2026-06-24):** Accepted as design; not implemented. Phase 1 signs JWTs with Ed25519; the hybrid ML-DSA transition is Phase 5 (long-term per [ADR-007](./007-mcp-first-positioning.md)). **[Partly superseded — see the #243/#244 amendments below: ML-DSA-65 backends have since shipped, and PQC (T4) is now the active track per the [ADR-007](./007-mcp-first-positioning.md) Activation note (#304, 2026-07-21). QAuth still emits Ed25519-signed tokens — no ML-DSA-signed token yet.]**
>
> **Correction (2026-07-31): the "no ML-DSA-signed token yet" clause above, and the identical clause in the #243 amendment below, are superseded.** #245–#247 landed the JWS carrier, mixed `AKP`+`OKP` JWKS and the introspection-first posture, and **#275 wired live hybrid issuance into the auth-server** — `apps/auth-server/src/app/helpers/hybrid-token.ts` (`issueAccessToken`) is called from `/oauth/token`, `/auth/login` and `/oauth/introspect`. A deployment that sets `SIGNING_ALGORITHM_MODE=ed25519+ml-dsa-65` and `HYBRID_SIGNING_ENABLED=true` **does** emit ML-DSA-65-signed material today. What remains true: both flags default **off**, so a default deployment is still Ed25519-only, and turning hybrid on by default is gated on the pre-default-on checklist in the [security gate review](../security/005-pqc-hybrid-signing-review.md).
>
> **Correction (2026-08-08): the call sites named in the 2026-07-31 note above are slightly wrong.** `issueAccessToken` is imported and called only by `/oauth/token` (`routes/oauth/token.ts`) and `/auth/login` (`routes/auth/login.ts`). `/oauth/introspect` does not call it — it imports `getPqcSignature` from the same helper and uses it to attach the detached `pqc_signature` / `pqc_alg` members to the introspection response. The substance of that note is unaffected: hybrid issuance is live, and introspection is the delivery channel for the PQC component under the default `reference` posture. Only the named call site was inaccurate.
>
> **Amendment (2026-07-18, #243):** The crypto-agile abstraction (`libs/core/crypto`, #242) now has a byte-level `SignatureBackend` seam with a pure-TypeScript **ML-DSA-65** (FIPS 204) backend over `@noble/post-quantum` — shipped _before_ the napi-rs native binding (#244), reversing this ADR's "native primary" framing to prioritize lower release risk. `SIGNING_ALGORITHM_MODE` is the runtime algorithm-selection flag (default `ed25519`, PQC opt-in). This delivers the ML-DSA-65 primitive _capability_ only: QAuth still issues Ed25519-signed JWTs — there is no finalized JOSE `alg` for ML-DSA, so the JWS carrier (#245), JWKS/AKP publication (#246), and introspection-first token posture (#247) remain future work. No ML-DSA-signed token is emitted yet.
>
> **Amendment (2026-07-18, #244):** A native `aws-lc-rs` ML-DSA-65 backend (`libs/core/crypto-native`, napi-rs) now implements the _same_ `SignatureBackend` interface — byte-for-byte interoperable with the noble backend (shared 32-byte seed; cross-verified signatures) and ~30–40× faster. The local binding + benchmark + interop tests ship here; the **per-platform CI prebuild-matrix is the explicitly deferred half** of #244. Backends are swappable with zero business-logic change — the epic's central promise, now proven end-to-end.
>
> **Amendment (2026-07-18, #245) — HYBRID CONSTRUCTION & DELIBERATE DRAFT DEVIATION (for the #248 review):** Hybrid signing uses a **detached PARALLEL** signature, NOT the strict single-alg-id + concatenated-signature composite of the LAMPS/prabel drafts. A hybrid token IS an ordinary Ed25519 compact JWS (JWS `alg` stays `EdDSA`); a stock JOSE verifier validates it unmodified and ignores the non-critical `pqc_alg`/`pqc_kid` protected-header members — QAuth's hard compatibility requirement (AC#2). The ML-DSA-65 signature covers the **identical JWS signing-input** (`base64url(header).base64url(payload)`) and is carried alongside as a separate `pqcSignature` field, never inside the compact string. **Why deviate:** a strict composite is unparseable by an unmodified classical verifier, breaking every existing Ed25519 integration during rollout. **For the security review:** downgrade resistance within a single bearer token is a _verifier-policy_ control (`requirePqc`), not cryptographic, because `pqc_alg` must be non-critical; and a bare bearer token does not carry the detached PQC signature to a resource server, so full PQC verification needs an out-of-band channel (introspection, #247/#249). Key substitution and tamper-with-strip are prevented by the Ed25519 signature covering `pqc_kid` and the shared signing-input. `PQC_JOSE_MLDSA_SPEC` is pinned for the ML-DSA JOSE alg spelling + AKP JWK shape only (**corrected in #274** to `RFC 9964`, from a stale composite-signature draft pin — the emitted wire shape did not change). The whole feature is `HYBRID_SIGNING_ENABLED` (default off) until #248 signs off.
>
> **Amendment (2026-07-18, #247) — TOKEN SIZE (MEASURED) & REFERENCE-TOKEN DEFAULT:** Sizes are now measured, not estimated (`libs/server/jwt/src/lib/token-size.bench.test.ts`), on a representative user-context token:
>
> | Artifact                                     | Bytes    | 4 KB cookie | 2 KB URL | 8 KB header     |
> | -------------------------------------------- | -------- | ----------- | -------- | --------------- |
> | Access bearer JWS (`.token`)                 | **802**  | ✅          | ✅       | ✅              |
> | ID-token bearer JWS                          | **658**  | ✅          | ✅       | ✅              |
> | Detached ML-DSA-65 sig (`.pqcSignature`)     | **4412** | ❌ over     | ❌ over  | fits (54%)      |
> | Compound if inlined (`token`+`pqcSignature`) | **5214** | ❌ over     | ❌ over  | fits (reckless) |
>
> **[Measured 2026-07-18 with the JWT library's hybrid helpers and fixed test keys, a path no route uses since the realm signer (#491). The 2026-12-04 amendment (#1194) below measures the per-realm signer path again; this table stays as it was measured.]**
>
> The bearer figures include the `pqc_ver` member that #740 added (66 bytes; the 2026-12-03 amendment below). The detached design (#245) keeps the **bearer token a plain ~800 B Ed25519 JWS** in every channel; the fixed ~4412 B ML-DSA-65 signature (3309 raw bytes) is the only large artifact and alone overflows a cookie and a URL. **Decision:** `PQC_TOKEN_DELIVERY` selects delivery when hybrid is on; **`reference` (introspection-first, RFC 7662) is the DEFAULT**, so the PQC material travels in an introspection POST body with no header/cookie ceiling. `self-contained` is permitted only with an explicit `PQC_SELF_CONTAINED_ACK=true` (large-buffer, header-only deployments) — enforced fail-fast in `cryptoEnvSchema`, so **no deployment can silently ship tokens that break header/cookie limits** (AC#3). **[Superseded in part — see the 2026-11-12 amendment (#875): `self-contained` was never built, and is refused until it is.]** Introspection is confirmed as the correct PQC-delivery channel; wiring live hybrid issuance + returning the PQC component from `/introspect` is the #248/#249 integration, gated on the security review.
>
> **Amendment (2026-07-18, #248) — SECURITY-GATE OUTCOME (VERDICT: CONDITIONAL PASS):** A three-dimension `auth-specialist` security review of the merged PQC surface (#243–247) — construction/downgrade/tamper/confusion, key-lifecycle/backend-swap, and supply-chain/standards/config-gate, with adversarial re-verification of every high/critical claim — found **zero confirmed HIGH/CRITICAL defects**. Independently verified: both signatures cover a byte-identical JWS signing-input that includes the Ed25519-signed `pqc_alg`/`pqc_kid`; `requirePqc=true` provably rejects a stripped PQC signature; private seeds are non-extractable by default and never reach a public path (JWKS is public-only, type-guarded); verify is fail-closed with a single error vocabulary; `aws-lc-rs` is exact-pinned (`=1.17.3`, committed `Cargo.lock`) with no download-and-execute vector; and the config gate genuinely fails fast (default OFF, PQC opt-in). The capability is cryptographically sound, but **`HYBRID_SIGNING_ENABLED` stays default-OFF everywhere pending the pre-default-on checklist** in [`docs/security/005-pqc-hybrid-signing-review.md`](../security/005-pqc-hybrid-signing-review.md). 13 non-blocking findings (4 MEDIUM, 4 LOW, 5 INFO) are logged there; the load-bearing ones before default-on: ~~**correct the JOSE draft pin**~~ (**DONE, #274** — re-pinned to `PQC_JOSE_MLDSA_SPEC = 'RFC 9964'`, the published successor to `draft-ietf-cose-dilithium`, plus `PQC_JOSE_ALG_POLICY_SPEC = 'RFC 9864'`; no wire change); **make downgrade resistance issuer-signed** (treat the signed `pqc_alg` as binding when live verification is wired, #249); **route the PQC backend through the operator `getSignatureBackend` allowlist**; **unify `MlDsaKey.material()` across the noble/native backends**; and **establish a reproducible/attested native-build channel** before enabling the native backend anywhere. None block merging the surface; each gates the first default-on deployment.
>
> **Amendment (2026-10-09): hybrid signing enters the 1.0 stability promise, and its default stays off.** [ADR-018](./018-1-0-scope-and-stability.md) records the 1.0 scope.
>
> - ML-DSA-65 per RFC 9964 is stable.
> - The detached-parallel hybrid carrier is stable under a versioned QAuth identifier. The version lets a future standard sit beside it without breaking 1.x.
> - The IETF composite construction (`draft-ietf-jose-pq-composite-sigs`) stays experimental until it is an RFC.
> - The [pre-default-on checklist](../security/005-pqc-hybrid-signing-review.md) from #248 must be cleared before 1.0. This holds even though the default stays off.
> - Plan, first step: an individual JOSE Internet-Draft for the backward-compatible parallel hybrid JWS scheme.
> - Plan, second step: a vendor-neutral library with shared test vectors. It implements the parallel profile, and the composite draft as experimental.
> - The library has a Rust core over audited primitives, with WASM and PyO3 bindings.
> - Where a JOSE library lacks ML-DSA support, the plan is to contribute that support upstream.
>
> **Amendment (2026-11-12, #875): `PQC_TOKEN_DELIVERY=self-contained` is refused until it is built.** The #247 amendment permitted `self-contained` behind `PQC_SELF_CONTAINED_ACK=true`, but it defined no way to carry the ML-DSA-65 signature with the token, and nothing built one: the auth server stored the signature under the token's `jti` and returned it from introspection whatever the setting said, so an operator who chose `self-contained` got `reference` delivery with no warning. `reference` is now the only value the configuration accepts. Any other value stops the boot, and `PQC_SELF_CONTAINED_ACK` is a removed key (0.2.4), which stops the boot when it is set. Carrying the signature with the token needs a wire format of its own (a token-response member, a request header, or a compound token) and support in the resource-guard SDK; the value comes back only with both, decided in their own record.
>
> **Amendment (2026-12-03, #1179): the LAMPS composite draft is RFC 10073.** `draft-ietf-lamps-pq-composite-sigs` `-19` was published as RFC 10073 in November 2026 ([spec pin log](../spec-pin-log.md), 2026-12-03 pass). Related now links the RFC. Nothing else changes: QAuth still signs in parallel and implements no composite construction, and the JOSE composite draft (`draft-ietf-jose-pq-composite-sigs`) is still a draft.
>
> **Amendment (2026-12-03, #740): the parallel carrier gets its versioned identifier, and an Internet-Draft defines it.** The 2026-10-09 amendment puts the carrier in the 1.0 promise "under a versioned QAuth identifier". #740 fixes that identifier and the header member names before the draft fixes them on the wire.
>
> - **The identifier** is `urn:qauth:jws:parallel-hybrid:v1-rc.0` (`PQC_PARALLEL_HYBRID_ID` in `libs/core/crypto/src/lib/hybrid-constants.ts`). It names the rules a hybrid token follows: what the detached signature covers, how it is encoded, and how a verifier binds it. It has the release-candidate form of ADR-018 §5: a breaking change to those rules before 1.0 raises the `rc` number, and the 1.0.0 release drops the suffix.
> - **Every hybrid token carries it** in a third non-critical protected-header member, `pqc_ver`, beside `pqc_alg` and `pqc_kid`. Both signatures cover it, as they cover the other two.
> - **Why a separate member, and why a URN.** Putting the version inside `pqc_alg` would make `pqc_alg` something other than the IANA `alg` value of RFC 9964. A URN in the QAuth namespace cannot collide with another party's value, so a standard identifier can later sit beside it, and verifiers can accept both, without a break in 1.x. `pqc_alg` and `pqc_kid` keep their names: they are deployed, short, and the names the draft asks IANA to register.
> - **The binding rule.** Any of the three members makes a post-quantum assertion, and the assertion binds as a whole. `verifyHybrid` refuses a header with a missing or unknown `pqc_ver`, or a missing or unsupported `pqc_alg`, instead of reading it as classical. It sees no assertion only when all three are absent; then `requirePqc` decides. Against an attacker who can forge Ed25519, only that policy protects: the forged header omits all three.
> - **Cost:** 66 bytes per bearer token. The #247 table above is updated (736 to 802 bytes).
> - **Tokens signed before #740** carry `pqc_alg` and `pqc_kid` only. `verifyHybrid` now refuses them. No QAuth route calls it, and QAuth ships no PQC-checking verifier, so nothing in QAuth breaks; a verifier built from the guide must expect the new member. Introspection still returns the detached signature of such a token, for as long as it lives.
> - **The draft** is `draft-ayan-jose-parallel-hybrid-jws-00`, an individual JOSE Internet-Draft. Its source lives in the `qauth-labs/ietf-drafts` repository, branch `draft/parallel-hybrid-jws`: the maintainer chose that repository as the home of its source, its build and its `idnits` check. A script there fills the draft's test-vector appendix from this repository's vector file. This repository keeps the code, the header names and the vectors. The maintainer posts it to the Datatracker and the JOSE list. A draft expires 185 days after posting; the [spec pin log](../spec-pin-log.md) carries its row.
> - **The names stay private to QAuth until IANA registers them.** `pqc_ver`, `pqc_alg`, `pqc_kid` and the introspection members `pqc_signature` and `pqc_alg` are private names in the sense of RFC 7515 §4.3. The draft asks for nothing yet. It lists the registrations it would request if it advances, and it would then define a value of its own for `pqc_ver`.
> - **Shared vectors.** `test-vectors/pqc/parallel-hybrid-jws.json` holds the draft's test vectors: 22 cases, signed by `libs/core/crypto` from fixed-seed throwaway keys. `verifyHybrid` runs them, OpenSSL's ML-DSA-65 checks them through `node:crypto`, and the native backend checks them where it is built. The library of the second step of the 2026-10-09 plan, not built yet, is to use the same file.
> - Hybrid signing stays default-off. Nothing here changes that.
>
> **Amendment (2026-12-04, #1187): the server checks the ML-DSA-65 half of its own tokens.** Hybrid signing protects a token only where the verifier checks the post-quantum half. Until #1187, no route of the auth server did: introspection, revocation, logout, token exchange and the admin API's authority check verified the server's own access tokens with the classical check. With hybrid signing on, an attacker who can forge Ed25519 could mint a token with a fresh `jti` and no `pqc_alg` that all of them accepted, the admin API included.
>
> - **One check for the server's own tokens.** `jwtUtils.verifyOwnAccessToken(realm, token)` is the classical check while hybrid signing is off. While it is on, the check reads the ML-DSA-65 signature the server stored under the token's `jti` and verifies both halves with `requirePqc: true`. The server is the issuer and holds the signature, so this needs no new wire format. A token with no stored signature is not one this server issued in hybrid mode, and is refused. That covers a token issued while hybrid signing was off, one whose stored signature has expired, and one forged under Ed25519.
> - **Where it applies.** Introspection, revocation, logout, token exchange (`subject_token` and `actor_token`) and the admin API's authority check call it. So do `requireJwt` and `verifyRequestAccessToken` in the JWT plugin, which guard userinfo and every API family. A test (`apps/auth-server/src/app/own-token-verification.test.ts`) fails if production code outside the JWT library and the JWT plugin names the classical check, or `verifyHybridAccessToken`, whose caller supplies the signature and the policy.
> - **A store outage fails closed.** When the signature store cannot be read, the token is refused. It is never checked under Ed25519 alone. Introspection answers `active: false`, and every other route answers `503` with `Retry-After`. Each refused check writes an error-level log line with `event: pqc_signature_store_unavailable`. Where the route records a failure event (introspection, logout, userinfo), the event carries the reason `pqc_signature_unavailable`.
> - **Logout takes no expired token while hybrid signing is on.** The stored signature lives exactly as long as the token. So the post-quantum half of an expired token cannot be checked, and an answer on Ed25519 alone would let a forged expired token end any user's sessions.
> - **ID tokens, logout tokens and Security Event Tokens stay classical.** #1187 asked for each of them to be signed hybrid, or for this record to say why not. They stay classical for these reasons:
>   - **The server checks only one of them itself.** That one is the ID token sent back as `id_token_hint` (`helpers/end-session.ts`). A hint grants no access. It names a client, whose registered return URIs are the only places the browser is sent, and a session, which ends only if its `sid` and account match the browser's own session, or a logout-only session of the account (#1144). A forged hint therefore does no more than a real ID token does in the hands of someone who knows a session's `sid`: it ends that session at once, without the confirmation step, and a logout-only session's refresh tokens with it. That is a loss of availability, not of access. RP-Initiated Logout also accepts an expired hint, and an expired token's stored signature is gone, so its post-quantum half could not be checked anyway.
>   - **Logout tokens and Security Event Tokens are never checked by the server.** It signs them for back-channel logout receivers and SSF receivers. The forged-token argument of #1187 is about the server accepting its own forged token, so it does not apply to them.
>   - **ID-JAG assertions (ADR-011) stay classical too.** The server signs them for other authorization servers, and a realm never redeems one that it signed itself (ADR-011 gate 5). A realm that trusts an identity provider's ID-JAGs accepts that provider's classical signature by design. Another realm of the same deployment, if an operator lists its issuer, is such a provider, and its assertions carry no post-quantum protection.
>   - **Nothing could check a hybrid signature on them.** Relying parties, back-channel logout receivers and SSF receivers verify these tokens themselves, with the JWKS. No channel carries the detached signature to them, and an ID token may be RS256, which has no hybrid construction here. Carrying the signature needs a wire format of its own, as the #875 amendment says for access tokens.
>
>   Signing them hybrid is decided in its own record, together with a way to deliver the signature.
>
> - **Correction to the #740 amendment.** It says that no QAuth route calls `verifyHybrid`, so nothing in QAuth breaks. That no longer holds. With hybrid signing on, the server's own routes refuse a hybrid token signed before #740, as they refuse any token without `pqc_ver`. Such a token lives for one access-token lifetime, and a client with a refresh token gets a new one.
> - **The review's checklist item 2** said #275 had done this. #275 wired issuance and the verify function, not the routes. Item 2's row in the review's checklist says so, and #1193 re-checks the whole list.
> - Hybrid signing stays default-off. This check was a precondition for turning it on by default: without it, hybrid on by default protects nothing.
>
> **Amendment (2026-12-04, #1189): the crypto inventory.** This record plans the post-quantum move for token signing alone. QAuth uses RSA and elliptic curves in many other places: TLS, OID4VP response encryption, the OpenID Federation and OID4VP verifier keys, client and upstream assertions, DPoP, passkeys, wallet credentials and release signing. The [crypto inventory](../security/crypto-inventory.md) lists every use, with its code location, its exposure, its replacement and that replacement's standard, what blocks it, and its issue. Retroactive confidentiality comes first: traffic recorded today can be decrypted once its key exchange breaks. Long-lived signing keys follow, then short-lived tokens, then the uses QAuth does not control. Nothing in this record's decisions changes.
>
> **Amendment (2026-12-04, #1193): the pre-default-on checklist is re-checked.** The [security gate review](../security/005-pqc-hybrid-signing-review.md) §8 now gives each item its code and its test on `main`: items 2 to 7, 9 and 10 are done, and items 1 (an independent verifier, #1201), 8 (native builds and an attestation run on a release tag, #1196) and 11 (the operator runbook, #1202) stay open. Its §11 reviews the per-realm keys and the signer, and hybrid signing stays default-off.
>
> **Amendment (2026-12-04, #1194): the sizes, measured again on the per-realm signer path.** The #247 table above was measured on 2026-07-18. Since then every token is signed by the realm signer with the realm's own keys and issuer (#491), a hybrid token carries `pqc_ver` (#740), an access token carries `client_name` (#1148) and `auth_time` and `amr` (#662), and the JWKS publishes a retired key until its retention ends (#492). Turning hybrid signing on by default (#1195) needs the numbers of that path, for the upgrade note, the operator runbook (#1202) and the request-header question.
>
> - **The bench** is now `apps/auth-server/src/app/token-size.bench.test.ts`; it was `libs/server/jwt/src/lib/token-size.bench.test.ts`. It signs through the realm signer and the JWT plugin, stores the signature with `issueAccessToken`, asks the `/oauth/introspect` route, and reads the realm JWKS before and after a rotation. It moved because the key custody guard (ADR-019 Decision 9) keeps the in-process signer out of the JWT library.
> - **The tokens.** A user token from the authorization code grant, with email, `client_name`, six scopes, `auth_time` and `amr`; an agent token from token exchange, with `client_name` and an `act` chain of depth 2; and the ID token of the user's sign-in, with `name`, `nonce`, `auth_time`, `amr` and `sid`. The realm's issuer is `https://acme.auth.example.com`.
>
> Measured 2026-12-04, hybrid signing on. What travels with a request (bytes):
>
> | Artifact                                     | Bytes              | Budget | 4 KB cookie | 2 KB URL | 8 KB header |
> | -------------------------------------------- | ------------------ | ------ | ----------- | -------- | ----------- |
> | User access token (bearer JWS)               | **1007**           | 1280   | ✅          | ✅       | ✅          |
> | Agent access token, `act` chain of depth 2   | **970**            | 1280   | ✅          | ✅       | ✅          |
> | ID token, EdDSA (classical)                  | **704**            | 896    | ✅          | ✅       | ✅          |
> | ID token, RS256 (classical)                  | **960**            | 1280   | ✅          | ✅       | ✅          |
> | Detached ML-DSA-65 signature                 | **4412**           | fixed  | ❌ over     | ❌ over  | fits (54%)  |
> | Detached ML-DSA-87 signature (#1198)         | 6170, not measured | —      | ❌ over     | ❌ over  | fits (75%)  |
> | User token + ML-DSA-65 signature, if inlined | **5419**           | —      | ❌ over     | ❌ over  | fits (66%)  |
>
> What the server answers and keeps (bytes):
>
> | Artifact                                               | Bytes     | Budget |
> | ------------------------------------------------------ | --------- | ------ |
> | Introspection response, user token                     | **4747**  | 5120   |
> | Introspection response, agent token                    | **4728**  | 5120   |
> | Realm JWKS, one active hybrid pair                     | **2876**  | 3584   |
> | Realm JWKS, one active and one retired hybrid pair     | **5742**  | 7168   |
> | Store entry per live access token (key 50, value 4452) | **4502**  | 5120   |
> | Store entries for 10 000 live access tokens            | 42.9 MiB  | —      |
> | Store entries for 100 000 live access tokens           | 429.3 MiB | —      |
>
> - **The bearer token** grew from 802 to 1007 bytes and is still a plain Ed25519 JWS under every ceiling. The agent token is smaller than the user token: it carries no email and no sign-in claims. Each further `act` level adds about 70 bytes, so the deepest chain token exchange issues (`MAX_DELEGATION_DEPTH`, 4) stays inside the budget.
> - **ID tokens stay classical** (the #1187 amendment), so they carry no `pqc_*` member. The 658 bytes of the #247 table were a hybrid ID token, which no route signs.
> - **Introspection.** A resource server that checks the post-quantum half receives about 4.7 KB per call, almost all of it the signature. It travels in a response body, which no header or cookie ceiling limits.
> - **The JWKS.** Each hybrid pair adds about 2.9 KB: the ML-DSA-65 public key is 1952 bytes, 2603 base64url characters. Through a rotation's retention window (14 days by default) the realm JWKS holds two pairs.
> - **The store.** Each live hybrid access token keeps one entry, `pqc-signature:<jti>`, for as long as the token lives. The memory above is for the entries alone: Redis adds its own overhead per key and rounds each allocation up to a size class of its allocator. An operator sizes Redis with `MEMORY USAGE` on a sample key of their own instance. A deployment with hybrid signing off writes no such entry.
> - **ML-DSA-87 (#1198).** Its signature is 4627 bytes (FIPS 204, Table 2), 6170 base64url characters: 1758 bytes more than ML-DSA-65 in every introspection response and every store entry. The row is computed, not measured: the realm signer cannot sign with ML-DSA-87 until #1198, and the bench measures it then.
> - **The budgets.** The bench prints every number above and fails when one passes its budget. A change that passes one measures again and adds a dated table here; the earlier tables stay as they were measured.
> - Hybrid signing stays default-off. Nothing in this record's decisions changes.

## Context

Post-quantum cryptography (PQC) standardization has materially advanced. NIST finalized FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA) in August 2024, and FIPS 206 (FN-DSA) is expected to finalize in the 2026-2027 period.

For signatures, the practical migration challenge in identity systems is not only algorithm security but protocol and ecosystem readiness:

- The JOSE/JWT ecosystem is still draft-driven for PQC signatures.
- No major identity provider currently ships PQC-signed OAuth/OIDC tokens in production.
- PQC signatures are substantially larger than Ed25519 signatures, which creates immediate transport and storage constraints (header limits, cookies, and JWKS size).

QAuth signs access tokens and ID tokens as a core function. The roadmap must preserve backward compatibility with existing verifiers while building for rapid standards convergence and future pure-PQC operation.

## Decision

QAuth adopts a three-phase PQC roadmap with crypto-agility requirements effective immediately.

### Phase 1 (2026 MVP): Ed25519 with crypto-agile architecture

Use Ed25519 (`alg: EdDSA`) as the production default while implementing algorithm-agnostic crypto interfaces:

- `sign()`
- `verify()`
- `generateKeyPair()`

Additional Phase 1 requirements:

- Runtime-configurable algorithm selection (no compile-time lock-in).
- JWKS support for mixed key types.
- Reference-token support with RFC 7662 introspection as a first-class path.
- No cryptographic business logic in service-layer TypeScript; only through the dedicated crypto abstraction library.

### Phase 2 (Target: 2027): Hybrid signatures (ML-DSA-65 + Ed25519)

Adopt hybrid/composite signing as JOSE/LAMPS drafts mature:

- Classical signature for compatibility (Ed25519).
- PQC signature for forward security (ML-DSA-65, NIST Level 3).

Key compatibility principles:

- Existing consumers that only verify Ed25519 continue to function during migration.
- PQC-capable consumers can validate ML-DSA signatures.
- Hybrid operation is transitional, not the final target.

Implementation expectations:

- JWKS publishes both classical and PQC-capable key material.
- JWS/JWT representation follows the active JOSE composite draft direction at implementation time.
- Token profiles must be reviewed for size impact before enabling hybrid by default.

### Phase 3 (Target: 2028+): Pure-PQC evaluation and cutover planning

Evaluate pure-PQC token signing based on finalized standards and ecosystem support:

- ML-DSA-first path.
- FN-DSA as a candidate where smaller signatures materially improve token transport and storage constraints.

Final cutover timing depends on:

- JOSE RFC finalization and broad library support.
- Operational viability (token/header/cookie budgets).
- Migration readiness of downstream verifiers.

### Crypto Implementation Strategy

QAuth standardizes on a stable TypeScript crypto abstraction library (`libs/core/crypto`) and permits multiple backends behind it:

- Primary production path: native Node.js bindings (for example via napi-rs).
- Secondary/dev fallback: pure TypeScript implementation when needed for portability or test environments.

The architecture decision is backend-agnostic by design: business logic must not depend on specific cryptographic libraries or implementation technology (native vs WASM).

## Alternatives Considered

### Wait for full ecosystem maturity before starting PQC work

Rejected. This postpones crypto-agility and increases migration risk. Architecture changes required for token size and key agility must start in the 2026 MVP.

### Pure PQC immediately

Rejected. Current OAuth/OIDC verifier ecosystems are not ready for an immediate PQC-only cutover, and compatibility would break for existing integrations.

### Keep self-contained JWTs as the only token model

Rejected. PQC signatures can make token size operationally expensive. Reference tokens with introspection must be available to avoid header and cookie limits becoming blockers.

### Commit to a single crypto backend technology

Rejected. The abstraction layer should allow backend evolution as standards, audits, and performance profiles change.

## Consequences

### Positive

- Preserves compatibility while enabling incremental PQC rollout.
- Reduces architectural risk by introducing crypto-agility now.
- Keeps token strategy viable under larger PQC signature sizes.
- Positions QAuth to adopt finalized JOSE PQC standards quickly.

### Negative

- Additional engineering complexity in dual-algorithm and dual-token-mode support.
- Larger tokens and keys increase pressure on network/header/storage budgets.
- More operational testing required across verifier compatibility matrices.

### Neutral

- Ed25519 remains the classical baseline during migration.
- Existing JWKS and key rotation processes remain, but expand to additional key types.

## Related

- [ADR-001: JWT Key Management Strategy](./001-jwt-key-management.md)
- [NIST FIPS 203 - ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST FIPS 204 - ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [NIST FIPS 205 - SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final)
- [RFC 7662 - OAuth 2.0 Token Introspection](https://datatracker.ietf.org/doc/html/rfc7662)
- [RFC 9964 — ML-DSA for JOSE and COSE](https://www.rfc-editor.org/rfc/rfc9964.html) (published successor to `draft-ietf-cose-dilithium`; governs the `AKP` JWK shape and the `ML-DSA-65` alg spelling QAuth emits)
- [RFC 9864 — Fully-Specified Algorithms for JOSE and COSE](https://www.rfc-editor.org/rfc/rfc9864.html) (alg-identifier policy)
- [IETF draft-ietf-jose-pq-composite-sigs](https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/) (WG-adopted successor to `draft-prabel-…`; the composite construction QAuth does NOT implement)
- [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html) (published in November 2026 from `draft-ietf-lamps-pq-composite-sigs` `-19`; a composite construction QAuth does NOT implement)
