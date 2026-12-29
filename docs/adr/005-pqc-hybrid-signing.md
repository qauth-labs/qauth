# ADR-005: Post-Quantum Cryptography — Hybrid Signing Roadmap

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
> **Amendment (2026-10-09): hybrid signing enters the 1.0 stability promise, and its default stays off.** [ADR-018](./018-1-0-scope-and-stability.md) records the 1.0 scope. **[Superseded in part — see the 2026-12-05 amendment (#1191): hybrid signing goes on by default from the release that lands #1195, before 1.0.]**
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
> **Amendment (2026-11-12, #875): `PQC_TOKEN_DELIVERY=self-contained` is refused until it is built.** The #247 amendment permitted `self-contained` behind `PQC_SELF_CONTAINED_ACK=true`, but it defined no way to carry the ML-DSA-65 signature with the token, and nothing built one: the auth server stored the signature under the token's `jti` and returned it from introspection whatever the setting said, so an operator who chose `self-contained` got `reference` delivery with no warning. `reference` is now the only value the configuration accepts. Any other value stops the boot, and `PQC_SELF_CONTAINED_ACK` is a removed key (0.2.4), which stops the boot when it is set. Carrying the signature with the token needs a wire format of its own (a token-response member, a request header, or a compound token) and support in the resource-guard SDK; the value comes back only with both, decided in their own record. **[That record is [ADR-022](./022-pqc-signature-delivery.md) (#1192): the token response and a request header carry the signature beside the token, a compound token is refused, and `self-contained` stays refused.]**
>
> **Amendment (2026-12-03, #1179): the LAMPS composite draft is RFC 10073.** `draft-ietf-lamps-pq-composite-sigs` `-19` was published as RFC 10073 in November 2026 ([spec pin log](../spec-pin-log.md), 2026-12-03 pass). Related now links the RFC. Nothing else changes: QAuth still signs in parallel and implements no composite construction, and the JOSE composite draft (`draft-ietf-jose-pq-composite-sigs`) is still a draft.
>
> **Amendment (2026-12-03, #740): the parallel carrier gets its versioned identifier, and an Internet-Draft defines it.** The 2026-10-09 amendment puts the carrier in the 1.0 promise "under a versioned QAuth identifier". #740 fixes that identifier and the header member names before the draft fixes them on the wire.
>
> - **The identifier** is `urn:qauth:jws:parallel-hybrid:v1-rc.0` (`PQC_PARALLEL_HYBRID_ID` in `libs/core/crypto/src/lib/hybrid-constants.ts`). It names the rules a hybrid token follows: what the detached signature covers, how it is encoded, and how a verifier binds it. It has the release-candidate form of ADR-018 §5: a breaking change to those rules before 1.0 raises the `rc` number, and the 1.0.0 release drops the suffix. **[A token with the hash-based signature carries `v1-rc.1`; one without it keeps `v1-rc.0`. See the ADR-022 amendment of 2026-12-05 (#1247).]**
> - **Every hybrid token carries it** in a third non-critical protected-header member, `pqc_ver`, beside `pqc_alg` and `pqc_kid`. Both signatures cover it, as they cover the other two.
> - **Why a separate member, and why a URN.** Putting the version inside `pqc_alg` would make `pqc_alg` something other than the IANA `alg` value of RFC 9964. A URN in the QAuth namespace cannot collide with another party's value, so a standard identifier can later sit beside it, and verifiers can accept both, without a break in 1.x. `pqc_alg` and `pqc_kid` keep their names: they are deployed, short, and the names the draft asks IANA to register.
> - **The binding rule.** Any of the three members makes a post-quantum assertion, and the assertion binds as a whole. `verifyHybrid` refuses a header with a missing or unknown `pqc_ver`, or a missing or unsupported `pqc_alg`, instead of reading it as classical. It sees no assertion only when all three are absent; then `requirePqc` decides. Against an attacker who can forge Ed25519, only that policy protects: the forged header omits all three.
> - **Cost:** 66 bytes per bearer token. The #247 table above is updated (736 to 802 bytes).
> - **Tokens signed before #740** carry `pqc_alg` and `pqc_kid` only. `verifyHybrid` now refuses them. No QAuth route calls it, and QAuth ships no PQC-checking verifier, so nothing in QAuth breaks; a verifier built from the guide must expect the new member. Introspection still returns the detached signature of such a token, for as long as it lives.
> - **The draft** is `draft-ayan-jose-parallel-hybrid-jws-00`, an individual JOSE Internet-Draft. Its source lives in the `qauth-labs/ietf-drafts` repository, branch `draft/parallel-hybrid-jws`: the maintainer chose that repository as the home of its source, its build and its `idnits` check. A script there fills the draft's test-vector appendix from this repository's vector file. This repository keeps the code, the header names and the vectors. The maintainer posts it to the Datatracker and the JOSE list. A draft expires 185 days after posting; the [spec pin log](../spec-pin-log.md) carries its row.
> - **The names stay private to QAuth until IANA registers them.** `pqc_ver`, `pqc_alg`, `pqc_kid` and the introspection members `pqc_signature` and `pqc_alg` are private names in the sense of RFC 7515 §4.3. The draft asks for nothing yet. It lists the registrations it would request if it advances, and it would then define a value of its own for `pqc_ver`.
> - **Shared vectors.** `test-vectors/pqc/parallel-hybrid-jws.json` holds the draft's test vectors: 22 cases, signed by `libs/core/crypto` from fixed-seed throwaway keys. `verifyHybrid` runs them, OpenSSL's ML-DSA-65 checks them through `node:crypto`, and the native backend checks them where it is built. The library of the second step of the 2026-10-09 plan, not built yet, is to use the same file.
> - Hybrid signing stays default-off. Nothing here changes that. **[Until the release that lands #1195: see the 2026-12-05 amendment (#1191).]**
>
> **Amendment (2026-12-04, #1187): the server checks the ML-DSA-65 half of its own tokens.** Hybrid signing protects a token only where the verifier checks the post-quantum half. Until #1187, no route of the auth server did: introspection, revocation, logout, token exchange and the admin API's authority check verified the server's own access tokens with the classical check. With hybrid signing on, an attacker who can forge Ed25519 could mint a token with a fresh `jti` and no `pqc_alg` that all of them accepted, the admin API included.
>
> - **One check for the server's own tokens.** `jwtUtils.verifyOwnAccessToken(realm, token)` is the classical check while hybrid signing is off. While it is on, the check reads the ML-DSA-65 signature the server stored under the token's `jti` and verifies both halves with `requirePqc: true`. The server is the issuer and holds the signature, so this needs no new wire format. A token with no stored signature is not one this server issued in hybrid mode, and is refused. That covers a token issued while hybrid signing was off, one whose stored signature has expired, and one forged under Ed25519.
> - **Where it applies.** Introspection, revocation, logout, token exchange (`subject_token` and `actor_token`) and the admin API's authority check call it. So do `requireJwt` and `verifyRequestAccessToken` in the JWT plugin, which guard userinfo and every API family. A test (`apps/auth-server/src/app/own-token-verification.test.ts`) fails if production code outside the JWT library and the JWT plugin names the classical check, or `verifyHybridAccessToken`, whose caller supplies the signature and the policy.
> - **A store outage fails closed.** When the signature store cannot be read, the token is refused. It is never checked under Ed25519 alone. Introspection answers `active: false`, and every other route answers `503` with `Retry-After`. Each refused check writes an error-level log line with `event: pqc_signature_store_unavailable`. Where the route records a failure event (introspection, logout, userinfo), the event carries the reason `pqc_signature_unavailable`.
> - **Logout takes no expired token while hybrid signing is on.** The stored signature lives exactly as long as the token. So the post-quantum half of an expired token cannot be checked, and an answer on Ed25519 alone would let a forged expired token end any user's sessions.
> - **ID tokens, logout tokens and Security Event Tokens stay classical.** **[Superseded by [ADR-022](./022-pqc-signature-delivery.md) §5 (#1192): every token the server signs is hybrid, and a reference endpoint carries the signature to their verifiers.]** #1187 asked for each of them to be signed hybrid, or for this record to say why not. They stay classical for these reasons:
>   - **The server checks only one of them itself.** That one is the ID token sent back as `id_token_hint` (`helpers/end-session.ts`). A hint grants no access. It names a client, whose registered return URIs are the only places the browser is sent, and a session, which ends only if its `sid` and account match the browser's own session, or a logout-only session of the account (#1144). A forged hint therefore does no more than a real ID token does in the hands of someone who knows a session's `sid`: it ends that session at once, without the confirmation step, and a logout-only session's refresh tokens with it. That is a loss of availability, not of access. RP-Initiated Logout also accepts an expired hint, and an expired token's stored signature is gone, so its post-quantum half could not be checked anyway.
>   - **Logout tokens and Security Event Tokens are never checked by the server.** It signs them for back-channel logout receivers and SSF receivers. The forged-token argument of #1187 is about the server accepting its own forged token, so it does not apply to them.
>   - **ID-JAG assertions (ADR-011) stay classical too.** The server signs them for other authorization servers, and a realm never redeems one that it signed itself (ADR-011 gate 5). A realm that trusts an identity provider's ID-JAGs accepts that provider's classical signature by design. Another realm of the same deployment, if an operator lists its issuer, is such a provider, and its assertions carry no post-quantum protection.
>   - **Nothing could check a hybrid signature on them.** Relying parties, back-channel logout receivers and SSF receivers verify these tokens themselves, with the JWKS. No channel carries the detached signature to them, and an ID token may be RS256, which has no hybrid construction here. Carrying the signature needs a wire format of its own, as the #875 amendment says for access tokens.
>
>   Signing them hybrid is decided in its own record, together with a way to deliver the signature.
>
> - **Correction to the #740 amendment.** It says that no QAuth route calls `verifyHybrid`, so nothing in QAuth breaks. That no longer holds. With hybrid signing on, the server's own routes refuse a hybrid token signed before #740, as they refuse any token without `pqc_ver`. Such a token lives for one access-token lifetime, and a client with a refresh token gets a new one.
> - **The review's checklist item 2** said #275 had done this. #275 wired issuance and the verify function, not the routes. Item 2's row in the review's checklist says so, and #1193 re-checks the whole list.
> - Hybrid signing stays default-off. This check was a precondition for turning it on by default: without it, hybrid on by default protects nothing. **[Until the release that lands #1195: see the 2026-12-05 amendment (#1191).]**
>
> **Amendment (2026-12-04, #1189): the crypto inventory.** This record plans the post-quantum move for token signing alone. QAuth uses RSA and elliptic curves in many other places: TLS, OID4VP response encryption, the OpenID Federation and OID4VP verifier keys, client and upstream assertions, DPoP, passkeys, wallet credentials and release signing. The [crypto inventory](../security/crypto-inventory.md) lists every use, with its code location, its exposure, its replacement and that replacement's standard, what blocks it, and its issue. Retroactive confidentiality comes first: traffic recorded today can be decrypted once its key exchange breaks. Long-lived signing keys follow, then short-lived tokens, then the uses QAuth does not control. Nothing in this record's decisions changes.
>
> **Amendment (2026-12-04, #1193): the pre-default-on checklist is re-checked.** The [security gate review](../security/005-pqc-hybrid-signing-review.md) §8 now gives each item its code and its test on `main`: items 2 to 7, 9 and 10 are done, and items 1 (an independent verifier, #1201), 8 (native builds and an attestation run on a release tag, #1196) and 11 (the operator runbook, #1202) stay open. Its §11 reviews the per-realm keys and the signer, and hybrid signing stays default-off. **[Until the release that lands #1195: see the 2026-12-05 amendment (#1191).]**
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
> - **The store.** Each live hybrid access token keeps one entry, `pqc-signature:<jti>`, for as long as the token lives. **[Since #1232 the entry is `pqc-signature:<digest>`, under the SHA-256 digest of the token's JWS Signing Input, and also names the realm and the token's `exp` (ADR-022 §2).]** The memory above is for the entries alone: Redis adds its own overhead per key and rounds each allocation up to a size class of its allocator. An operator sizes Redis with `MEMORY USAGE` on a sample key of their own instance. A deployment with hybrid signing off writes no such entry.
> - **ML-DSA-87 (#1198).** Its signature is 4627 bytes (FIPS 204, Table 2), 6170 base64url characters: 1758 bytes more than ML-DSA-65 in every introspection response and every store entry. The row is computed, not measured: the realm signer cannot sign with ML-DSA-87 until #1198, and the bench measures it then. **[Measured since #1198: see the table in the #1245/#1198 amendment below.]**
> - **The budgets.** The bench prints every number above and fails when one passes its budget. A change that passes one measures again and adds a dated table here; the earlier tables stay as they were measured.
> - Hybrid signing stays default-off. Nothing in this record's decisions changes. **[Until the release that lands #1195: see the 2026-12-05 amendment (#1191).]**
>
> **Amendment (2026-12-05, #1190): the threat model of December 2026.** This record planned the post-quantum move for one threat, a quantum computer that may come, on a 2027–2028 timeline. Between 30 November and 3 December 2026 three things happened that it did not foresee. Each claim below links its source; the sources were read on 2026-12-05.
>
> - **30 November: a quantum algorithm against structured lattices.** Four papers and a Lean 4 formalization of their results were published in Anthropic's `formal-math` repository ([`lattices/`](https://github.com/anthropics/formal-math/tree/main/lattices)). The repository says that "one quantum program solves search Module-LWE in quasi-polynomial time, for every fixed rank", and that "The results are asymptotic, and the algorithms are not practical for the parameter sets of ML-KEM and ML-DSA."
> - **30 November: the CIRG assessment.** The Cryptography Incident Review Group assessed the result the same day, in ["Initial Assessment of Anthropic's Findings on Lattice Cryptography"](https://cirg.org/statements/1/).
>   - It found that "the reported attack falls far short of compromising the current NIST standards", that "the scale of the new attack is galactic", and that "It is reasonable to expect that the attack will be improved in the near future."
>   - It recommends: "We recommend that those adopting the current NIST standards choose the highest security level each application can support." The reason is in its third footnote: the speedup grows with the degree n of each structured component, while "ML-KEM and ML-DSA reach higher security levels by increasing the number of components (the rank k)" "while keeping n=256 fixed."
>   - It also says: "We recommend continuing the transition to post-quantum cryptography", and "We also encourage hybrids that combine schemes based on different mathematical foundations."
>   - It reports no improvement in classical attacks on any mainstream lattice cryptosystem, and no improvement in quantum attacks on unstructured lattices.
> - **2 December: the U.S. government.** The Office of the National Cyber Director, the NSA and CISA issued a [joint statement](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities). It says: "Recently, American SI companies have disclosed discoveries that impact the security of some cryptography currently in use." SI is its abbreviation for Super Intelligence. Its assessment: "recent SI advances do not present an immediate and widespread threat to that cryptography." It asks industry and government to "expeditiously upgrade our digital infrastructure and cybersecurity capabilities". The NSA also published a [press release](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/) and a [cybersecurity advisory](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF), "Immediate Actions to Push Toward Post-Quantum", telling owners, operators and vendors of National Security Systems to accelerate their move to post-quantum cryptography at once. Those two NSA documents refuse automated readers, so this record did not read them: their description here follows [press coverage](https://postquantum.com/security-pqc/nsa-post-quantum-advisory/), and nothing of them is quoted. **[The ES384 amendment below quotes two lines of the advisory as a third party's post quotes them.]**
> - **2 December: the platform operators.** A joint statement of large platform operators, which its signatories published on their own sites ([one copy](https://www.anthropic.com/news/joint-statement-post-quantum-cryptography), [another](https://openai.com/index/joint-statement-post-quantum-cryptography/)), says they "strongly support the guidance issued by the U.S. government urging organizations to move to the algorithms in the National Institute of Standards and Technology (NIST) Post-Quantum Cryptography (PQC) standards" and "to accelerate the migration as soon as possible."
> - **3 December: a chief executive's post.** This source is a social-media post, not a statement. The chief executive of one platform operator wrote [on X](https://x.com/eastdakota/status/2128381823898337691): "The best advice right now is to follow the NSA guidelines and move to post-quantum cryptographic algorithms." The same post says "this is no longer a drill." An earlier reply of his, [reported](https://www.techmeme.com/261203/p7) as telling operators to "assume anything that uses RSA or Elliptic Curve cryptography", is not quoted here, because the reply itself could not be found.
>
> **What is not known.** The discoveries that the government statement refers to are not public. None of the sources above says which algorithms, key sizes or systems they affect, or that RSA or elliptic-curve cryptography is broken today. The government's assessment is that they are no immediate and widespread threat. Whether, when and by how much the lattice attack will be improved is not known; CIRG expects that it will be.
>
> **The policy QAuth takes from it.**
>
> - **RSA and elliptic curves may break within the life of today's keys.** QAuth treats RSA and elliptic-curve signatures and key exchange as possibly breakable within the lifetime of the keys in use today and of traffic recorded today. Hybrid signing stays: a hybrid signature holds while either of its halves holds, and it combines two different mathematical foundations, as CIRG encourages.
> - **A hybrid signature protects only where the verifier requires the post-quantum half.** The server requires it in its own checks (#1187, the amendment above). `@qauth-labs/resource-guard` requires it by default once the issuer publishes an ML-DSA key (#741). How every other verifier gets the signature is #1192.
> - **The highest ML-DSA level each use can carry**, as CIRG recommends: ML-DSA-87 for long-lived keys, and as an option for token signing (#1198). The #1194 amendment above gives its cost in bytes. **[ML-DSA-87 becomes the default for token signing: see the #1245 amendment below.]**
> - **Long-lived trust anchors do not rest on lattices alone.** A hash-based signature (SLH-DSA, [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)) is planned for them (#1204). **[Tokens too: a hybrid token gets an SLH-DSA-SHA2-128f signature beside its ML-DSA one by default. See the ADR-022 amendment of 2026-12-05 (#1247).]**
> - **Key exchange first for data in transit**, because only it protects what is recorded today. #1188 pins X25519MLKEM768 on QAuth's internal traffic and prefers it on every other TLS connection QAuth makes.
> - **The inventory.** The [crypto inventory](../security/crypto-inventory.md) (#1189, the amendment above) lists every RSA and elliptic-curve use and what replaces it.
>
> **Phase 2 is now.** Phase 2 below targeted 2027. Hybrid signing has shipped (#275), the server checks its post-quantum half (#1187), and it goes on by default with #1195 (the amendment below). An order of work replaces the date: the amendment below sets it, and the pre-default-on checklist gates it. Phase 3, pure post-quantum signing, keeps its target.
>
> **Watched.** The [spec pin log](../spec-pin-log.md) watches the `lattices/` repository and CIRG's statements, and re-checks them by 2027-01-07, because CIRG expects the attack to be improved.
>
> **Amendment (2026-12-05, #1191): hybrid signing goes on by default.** On 2026-12-03 the maintainer put the post-quantum work first in QAuth's plan and decided that hybrid signing goes on by default. The amendment above (#1190) gives the reason: RSA and elliptic-curve signatures may become forgeable within the life of today's keys, and a hybrid signature holds while either of its halves holds. [ADR-018](./018-1-0-scope-and-stability.md) §3 is amended the same day.
>
> - **When.** Hybrid signing is on by default from the release that lands #1195. Until that release the default is off, and the lines of the amendments above that say hybrid signing stays default-off describe the code as it is. The 2026-10-09 amendment kept the default off in 1.0; that part no longer holds.
> - **The order of the work.**
>   1. The server requires the post-quantum half of its own tokens (#1187, done 2026-12-04; its amendment above). Without that check, hybrid on by default protects nothing.
>   2. The pre-default-on checklist of the [security gate review](../security/005-pqc-hybrid-signing-review.md) §8 is re-checked (#1193, done 2026-12-04) and cleared. Items 1 (an independent verifier, #1201), 8 (native builds and an attestation run on a release tag, #1196) and 11 (the operator runbook, #1202) are open, and the review's rule stands: the default stays off until they close. The checklist was a gate for 1.0; it is now the gate for the default-on release.
>   3. The sizes on the per-realm signer path are measured, for the upgrade note (#1194, done 2026-12-04; its amendment above).
>   4. #1195 turns hybrid signing on by default.
> - **A fresh deployment** with no post-quantum settings signs hybrid: `HYBRID_SIGNING_ENABLED` defaults to `true` and `SIGNING_ALGORITHM_MODE` to `ed25519+ml-dsa-65`, and each realm's token key is a hybrid pair from its first key on. **[The default mode is `ecdsa-p384+ml-dsa-87`: see the amendment below (#1245, #1198).]**
> - **An upgraded deployment** has realms whose active token key is an Ed25519 key with no ML-DSA-65 partner. With hybrid signing on, the key boot step refuses such a realm today (`HYBRID_PAIR_INCOMPLETE`). #1195 replaces the refusal: the realm gets a new hybrid pair, a new Ed25519 key with a new ML-DSA-65 key, which is published ahead for the usual window and then becomes active. A new ML-DSA-65 key is never paired with an existing Ed25519 key. A realm whose keys are imported or held outside QAuth is refused, with a message that says what to do. The realm stays usable during the window: today the server's own check requires the post-quantum half whenever hybrid signing is on (the #1187 amendment), so #1195 has to keep it from refusing the realm's classical tokens until the switch. **[The new pair's classical key is P-384, not Ed25519, and a realm already on an Ed25519 hybrid pair moves too: see the amendment below (#1245).]**
> - **The opt-out.** `HYBRID_SIGNING_ENABLED=false` stays, as an explicit opt-out, and gives the classical behaviour of today. `HYBRID_SIGNING_ENABLED=true` with `SIGNING_ALGORITHM_MODE=ed25519` still stops the boot.
> - **Resource servers.** `@qauth-labs/resource-guard` requires the ML-DSA-65 half by default once the issuer's JWKS publishes an `AKP` key (#741), and it gets the detached signature from introspection only. So once a realm publishes its hybrid pair, a guard with no introspection credentials refuses every token of that realm. A guard with introspection credentials refuses the realm's classical tokens too: an upgraded realm's pair is published ahead of the switch, and the guard refuses a token that carries no post-quantum signature before it introspects. #1195 has to keep such a guard accepting the realm's classical tokens for as long as the server's own check accepts them. How is not decided here; setting `pqc: 'accept'` is not the answer, because the PQC Verifier Guide counts it as a downgrade. How a verifier gets the signature is the subject of #1192 and is not decided here. #1195's upgrade note tells a guard's operator what to do. **[Decided in [ADR-022](./022-pqc-signature-delivery.md): a reference endpoint that needs no credentials, the token response and a request header, and introspection. #1195 waits for them.]**
> - **Not changed.** `PQC_TOKEN_DELIVERY` stays `reference`. ID tokens, logout tokens, Security Event Tokens and ID-JAG assertions stay classical (the #1187 amendment). Pure post-quantum signing (Phase 3) stays outside the plan. **[The token list is superseded by the amendment below (#1192).]**
>
> **Amendment (2026-12-05, #1192): how every verifier gets the signature.** [ADR-022](./022-pqc-signature-delivery.md) records it.
>
> - **Three ways, all permanent.** A reference endpoint, `GET /pqc/signature?digest=<SHA-256 of the JWS Signing Input>`, which needs no credentials and is named in the metadata as `pqc_signature_endpoint`. The token response and the back-channel logout request, which carry `access_token_pqc_signature`, `id_token_pqc_signature` and `logout_token_pqc_signature` beside each token, and a `PQC-Signature` request header a client may send with the access token. And introspection, unchanged.
> - **Every token is hybrid.** Access tokens, ID tokens, logout tokens, ID-JAG assertions and Security Event Tokens, each classical key (EdDSA and RS256, `token_signing` and `event_signing`) with its own ML-DSA-65 partner. This replaces the #1187 amendment's list of tokens that stay classical. **[The partner is ML-DSA-87 by default, and the EdDSA key becomes P-384: see the amendment below (#1245, #1198).]**
> - **Refused, not deferred:** a compound token, and post-quantum-only tokens on internal hops. `self-contained` stays refused.
> - **Order.** The endpoint, the body members and the guard's order land before #1195; every token kind turns hybrid after it.
> - **The store** keeps each signature under the digest instead of the `jti`.
> - **The draft's `-00`** defines all of it.
>
> **Amendment (2026-12-05, #1245, #1198): the classical half moves from Ed25519 to P-384, and the post-quantum half from ML-DSA-65 to ML-DSA-87.** Where QAuth generates an Ed25519 key for `token_signing` or `event_signing` today, alone or in a hybrid pair, it generates an ECDSA P-384 key (`ES384`, [RFC 7518 §3.4](https://www.rfc-editor.org/rfc/rfc7518#section-3.4)) instead. The RS256 keys stay RS256 (below). The post-quantum half of every new pair is ML-DSA-87 (FIPS 204, category 5, #1198) instead of ML-DSA-65. The CIRG statement of the #1190 amendment advises "those adopting the current NIST standards [to] choose the highest security level each application can support", and CNSA 2.0 names ML-DSA-87 for signatures. CIRG's reason, in the footnote the #1190 amendment quotes, is that the attack's speedup grows with the degree n of each structured component, while ML-DSA reaches its higher levels by raising the number of components with n fixed at 256: FIPS 204 gives (k, ℓ) as (6, 5) for ML-DSA-65 and (8, 7) for ML-DSA-87. The default chosen here is what deployments carry into the 2030s, so it is the highest level. ML-DSA-65 stays available as a realm's explicit choice. The same holds for every new post-quantum partner, the one #1235 gives the RS256 key included. The sources below were read on 2026-12-05.
>
> - **The NSA advisory** of the #1190 amendment above asks owners to "Record which algorithms each system uses for key establishment, signatures, and certificates, particularly checking for algorithms not approved in CNSA 2.0 or CNSA 1.0". Its examples include "elliptic curves other than P-384 or P-521 for ECDH or ECDSA, EdDSA". This record still has not read the advisory itself (the #1190 amendment says why). Both quotes are as Filippo Valsorda's post quotes them.
> - **Filippo Valsorda's reading** ([What to Make of the NSA Advisory](https://words.filippo.io/nsa-advisory/), 2 December): "256-bit elliptic curves (P-256 and Curve25519/X25519/Ed25519) are likely broken or significantly weaker than we thought", and "RSA and P-384 _might_ be fine as an interim solution, but attacks only get better and quantum computers are still coming, so they can only be a stopgap". This is his reading of the advisory's wording. The NSA has not said which algorithms are affected.
> - **The Chrome Root Program** ([its post to the CCADB public list](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o), dated 4 December, on points it sent CA owners on 3 December): from 00:00 UTC on 15 March 2027, Chrome plans to block TLS server certificates whose chain includes a CA certificate with an ECDSA P-256 key. It says: "Aligned with CNSA 1.0, we recommend P-384, or RSA with a modulus of at least 3072 bits." It also says: "The change above is an interim step. P-384 and larger RSA keys do not protect against quantum computers."
>
> **What P-384 buys, and what it does not.**
>
> - **The classical half is the only signature some verifiers check.** A relying party or library that cannot check the post-quantum half accepts a token on its classical signature alone. If only the 256-bit curves fall, a P-384 classical half keeps those verifiers safe and an Ed25519 half does not.
> - **If every classical algorithm falls, P-384 protects nothing.** The policy of the #1190 amendment stands: a classical signature alone is never enough where the post-quantum half can be checked. The server's own check requires the post-quantum half (#1187), and so does `@qauth-labs/resource-guard` by default (#741). P-384 is cover for the narrower case. It is not a post-quantum measure.
> - **Why P-384 and not RSA-3072.** Both are the interim choices named by CNSA 1.0 and by the Chrome post. A P-384 signature is 96 bytes, an RSA-3072 signature 384. `ES384` has been in JOSE since RFC 7518 (2015), two years before `EdDSA` (RFC 8037).
> - **Whether each token also gets a hash-based signature** (SLH-DSA, FIPS 205), so that it no longer rests on lattices and classical curves alone, is a separate question. It is still open, and nothing here decides it. **[Decided on 2026-12-05: a hybrid token gets an SLH-DSA-SHA2-128f signature by default. See [ADR-022](./022-pqc-signature-delivery.md), the #1247 amendment.]**
>
> **The setting.** `SIGNING_ALGORITHM_MODE` gains three values, named like the ones it has: `ecdsa-p384`, `ecdsa-p384+ml-dsa-87` and `ecdsa-p384+ml-dsa-65`. From the release that lands #1195, the default is `ecdsa-p384+ml-dsa-87`, so a fresh deployment's realms get a P-384 and ML-DSA-87 hybrid pair from their first key on. `ecdsa-p384+ml-dsa-65` is an operator's explicit choice of the smaller signature. The opt-out stays `HYBRID_SIGNING_ENABLED=false`, and the classical key is P-384 with it too. `ed25519` and `ed25519+ml-dsa-65` stay accepted, so that today's configurations still boot, but they no longer hold a realm on Ed25519: every hybrid deployment of today sets `ed25519+ml-dsa-65`, because hybrid signing requires it, and its realms move like any other (below). The boot logs a warning that names the value and points here. Removing them follows ADR-018's rules for removed settings and is decided on its own. One case is open: with `HYBRID_SIGNING_ENABLED` defaulting to `true`, a configuration that sets `SIGNING_ALGORITHM_MODE=ed25519` and leaves the flag unset meets the boot refusal of the #1191 amendment's opt-out bullet. Whether such a configuration signs hybrid, stays classical or stops is decided for #1195, not here, and until then the promise that today's configurations boot does not cover it. **[Decided on 2026-12-08: such a configuration stops the boot. See the #1195 amendment below.]** **[The default gains the hash-based signature: `ecdsa-p384+ml-dsa-87+slh-dsa-sha2-128f`. See the ADR-022 amendment of 2026-12-05 (#1247).]**
>
> **The migration happens once per realm, in #1195's key boot step.**
>
> - **The order.** #1245 adds `ES384` to the key factory, the signer, every verifier QAuth ships and the discovery document. It changes no default and moves no key. #1198 adds ML-DSA-87 to the key factory, both backends and every verifier the same way. #1195 lands after both and moves each realm once.
> - **A realm whose active `token_signing` key is Ed25519,** alone or in a hybrid pair, gets a new pair: a new P-384 key with a new ML-DSA-87 key (ML-DSA-65 where the operator chose `ecdsa-p384+ml-dsa-65`), or a P-384 key alone while hybrid signing is off. The new pair is published ahead for the usual window, then becomes active. The Ed25519 key, and its post-quantum partner if it has one, retire like any rotated key: they stay in the JWKS for verification until their retention ends (#492), then leave it. A new key is never paired with a key that already exists. A realm whose keys are imported or held outside QAuth is refused with a message that says what to do, as the #1191 amendment says.
> - **The `event_signing` key** moves when it gets its post-quantum partner (ADR-022 §7, step 5), with the same boot step. So it moves once too.
> - **The RS256 `token_signing` key stays RS256.** It signs ID tokens for clients that ask for RS256 and the access tokens of #1177. It does not move to P-384, but it does rotate: ADR-022 §7 gives it a new RS256 pair with its own post-quantum partner (#1235), and never adds a partner to the existing key.
> - **Not changed:** the RS256 federation, trust anchor and upstream keys, and the ES256 keys of OID4VP, which HAIP requires. The [crypto inventory](../security/crypto-inventory.md) lists each of them, with what replaces it.
>
> **Verifiers and discovery.**
>
> - **Every verifier QAuth ships accepts `ES384` and ML-DSA-87 before any realm signs with them.** That means the server's own check (#1187), the JWT plugin, the `id_token_hint` check, `verifyHybrid` in `libs/core/crypto`, and `@qauth-labs/resource-guard`. Today the guard's default `allowedAlgorithms` is `['EdDSA']`, and `['EdDSA', 'RS256']` for Security Event Tokens, so a guard of today's release refuses every `ES384` token. The guard's default gains `ES384` in the release of #1245. #1195's upgrade note tells a guard's operator to update the guard before the realm switches, and to add `ES384` to `allowedAlgorithms` if they set it themselves. `EdDSA` stays accepted for as long as a realm can hold an Ed25519 key. The guard's post-quantum check takes ML-DSA-87 in the release of #1198, so the same upgrade note covers both.
> - **The JWKS** publishes the new key as `kty: EC`, `crv: P-384`, `alg: ES384`. The discovery members that name the algorithms QAuth signs with, `id_token_signing_alg_values_supported` among them, add `ES384`. The members that name what QAuth accepts from clients, such as `dpop_signing_alg_values_supported`, are not changed by this.
> - **The carrier does not change.** It allows any classical algorithm ([ADR-022](./022-pqc-signature-delivery.md) §5). `pqc_alg`, `pqc_kid`, `pqc_ver` and the identifier `urn:qauth:jws:parallel-hybrid:v1-rc.0` keep their meaning: what the identifier names (what the detached signature covers, how it is encoded, how a verifier binds it) does not depend on the classical algorithm. ADR-022 is unchanged: where it names the EdDSA key, read the realm's classical key, and where it names an ML-DSA-65 partner, read the realm's post-quantum key, ML-DSA-87 by default. The shared test vectors gain `ES384` cases. New cases do not change the file's format. `ML-DSA-87` is another value of `pqc_alg`, registered for JOSE by RFC 9964. A verifier that does not support it refuses the token under the #740 binding rule, and never reads it as classical. The Internet-Draft lists further `pqc_alg` values as an open question; this decision answers it for `ML-DSA-87`. **[The hash-based signature of the ADR-022 amendment of 2026-12-05 (#1247) changes the carrier's rules: a token that carries it has the identifier `v1-rc.1`.]**
> - **Size.** A P-384 signature is 96 bytes, 128 base64url characters, against 86 for Ed25519. A bearer token grows by 42 bytes. The bench of the #1194 amendment measures again once the keys exist, and a dated table follows here. The ML-DSA-87 signature is 4627 bytes, 6170 base64url characters: 1758 more than ML-DSA-65 in every introspection response, reference-endpoint response and store entry. The token itself does not carry it (ADR-022). The ML-DSA-87 public key in the JWKS is 2592 bytes, against 1952. So the introspection response, the store entry and the JWKS outgrow their #1194 budgets; #1198 measures them and records the new budgets in a dated table here.
>
> **Measured 2026-12-05 (#1198): a realm whose pair has an ML-DSA-87 partner.** The bench of the #1194 amendment now runs once for each partner, on the same tokens and the same path. The classical half is Ed25519 in both runs. The tokens do not change with the partner: 1007 bytes for the user access token, 970 for the agent token, 704 and 1130 for the EdDSA and RS256 ID tokens. What changes (bytes):
>
> | Artifact                                                | ML-DSA-65 partner | ML-DSA-87 partner | ML-DSA-87 budget |
> | ------------------------------------------------------- | ----------------- | ----------------- | ---------------- |
> | Detached signature, base64url                           | 4412              | **6170**          | fixed            |
> | User token and signature, if inlined                    | 5419              | **7177**          | —                |
> | Introspection response, user token                      | 4747              | **6505**          | 6912             |
> | Introspection response, agent token                     | 4728              | **6486**          | 6912             |
> | Reference endpoint answer (`GET /pqc/signature`, #1232) | 4454              | **6212**          | 6912             |
> | Realm JWKS, one active hybrid pair                      | 2876              | **3729**          | 4608             |
> | Realm JWKS, one active and one retired hybrid pair      | 5742              | **7448**          | 9216             |
> | Store entry per live access token (key 57, value 6276)  | 4575              | **6333**          | 6912             |
> | Store entries for 10 000 live access tokens             | 43.6 MiB          | 60.4 MiB          | —                |
> | Store entries for 100 000 live access tokens            | 436.3 MiB         | 604.0 MiB         | —                |
>
> - **The signature** is 1758 characters longer, and every answer and entry that carries it grows by exactly that: their other members do not change.
> - **The JWKS** grows by 853 bytes per pair: the ML-DSA-87 public key is 2592 bytes, 3456 base64url characters against 2603.
> - **Inlined,** the bearer token and the signature would take 7177 bytes, 88% of an 8 KB request header. The signature travels apart from the token (ADR-022), as for ML-DSA-65.
> - **The budgets.** ML-DSA-87 gets its own, by the rule of the #1194 amendment: the signature and 708 bytes, rounded up to a multiple of 256, for the answers and the store entry, and about a quarter of headroom for the JWKS. The ML-DSA-65 budgets stay as they were. The ML-DSA-65 column is the bench's run of the same day; the #1194 table stays as it was measured.
>
> **Measured 2026-12-06 (#1245): a realm whose classical key is P-384.** The bench runs a third time, for a realm that signs with `ES384`, on the same tokens and the same path, once for each partner. What changes against the Ed25519 runs above (bytes):
>
> | Artifact                                           | Ed25519, either partner | P-384, ML-DSA-65 | P-384, ML-DSA-87 | Budget (ML-DSA-65 / 87) |
> | -------------------------------------------------- | ----------------------- | ---------------- | ---------------- | ----------------------- |
> | User access token                                  | 1007                    | **1049**         | **1049**         | 1280                    |
> | Agent access token                                 | 970                     | **1012**         | **1012**         | 1280                    |
> | ID token                                           | 704                     | **746**          | **746**          | 896                     |
> | Introspection response, user token                 | 4747 / 6505             | 4747             | 6505             | 5120 / 6912             |
> | Realm JWKS, one active hybrid pair                 | 2876 / 3729             | **2965**         | **3818**         | 3584 / 4608             |
> | Realm JWKS, one active and one retired hybrid pair | 5742 / 7448             | **5920**         | **7626**         | 7168 / 9216             |
>
> - **The tokens** grow by exactly 42 bytes, the difference between the signatures' 128 and 86 base64url characters. Every bearer token still fits a URL, a cookie and a header.
> - **The detached signature, the introspection response, the reference endpoint's answer and the store entry** do not change: the classical signature is not in them.
> - **The JWKS** grows by 89 bytes per pair: a P-384 key has `y` beside `x`, each 64 characters, against Ed25519's one `x` of 43.
> - **The budgets** stay those of the Ed25519 runs: every number stays under its budget, so a P-384 realm needs none of its own. The closest is the ML-DSA-87 introspection response, 6505 bytes against 6912, which the classical signature does not touch; of the numbers a P-384 key changes, the closest is the ID token, 746 bytes against 896.

> **Amendment (2026-12-05, #1251): new RSA keys have 3072 bits.** The amendment above leaves the RS256 keys as they are, and its sources name RSA with a modulus of at least 3072 bits as the interim classical choice beside P-384. QAuth generated RSA keys of 2048 bits, the default of `jose`. The maintainer decided on 2026-12-05:
>
> - **Every RSA key QAuth generates has 3072 bits** (`RSA_SIGNING_KEY_MODULUS_BITS` in `libs/core/crypto`). That covers the RS256 `token_signing` key of a fresh realm, the new RS256 pair of #1235, and the RS256 `event_signing`, `federation_entity`, `trust_anchor`, `upstream_client_assertion` and `agent_upstream_identity` keys when QAuth makes them.
> - **A configured or imported RSA key of 2048 bits or more is still accepted,** and so is every key an earlier release generated. `MIN_RSA_MODULUS_BITS` stays 2048. At every boot the signer logs one warning for each published RSA key shorter than 3072 bits that is `active` or `next`, in every realm. The line names the realm, the purpose, the `kid` and the length, and the variables when a key variable set the key. After 20 such lines, one more line counts the rest. The warning reads the published keys, so it does not cover `agent_upstream_identity`, the one RSA purpose that is never published: its length is only in the sealed private key, and nothing uses that purpose yet (#721).
> - **Refusing them** follows in a later release, under ADR-018's rules for removed behaviour. That is a separate decision.
> - **3072 bits is no post-quantum measure,** any more than P-384 is. The policy of the #1190 amendment stands.

> **Amendment (2026-12-05, #1197): the native backend signs, and what is machine-checked about each backend.** The Crypto Implementation Strategy below names native bindings the primary production path. Since #1196 the image ships the native binding and the boot registers it, but a host without it still signed hybrid tokens with `@noble/post-quantum`, and only a log line said so.
>
> - **The native binding signs wherever it loads.** A process that signs ML-DSA-65, one that holds the `signer` role while `SIGNING_ALGORITHM_MODE` enables ML-DSA-65, refuses to start without it (`MlDsaBackendBootError`). The exception is named by the operator: `ML_DSA_BACKEND=typescript` lets such a process start and sign with `@noble/post-quantum`, and it then warns at every boot. The configuration page and the operator runbook call it the weaker choice. Where the binding loads, it signs whichever value is set. The commands that make keys (`keys:create`, `keys:retire` and break-glass `retire-key`) choose the backend the same way.
> - **The TypeScript backend stays** for verification-only contexts: a process without the `signer` role keeps it where no binding is installed, without any setting, and so does `@qauth-labs/resource-guard`, which verifies with `@noble/post-quantum` in the resource server. A binding that is present and refused still stops every boot, whatever the setting.
> - **Where it shows.** QAuth has no operator status page yet; until the admin console reads the node list (ADR-019 Decision 8), the boot log and the metrics are where an operator sees the backend. The boot log names it (#1196). The metrics name it too (`qauth_ml_dsa_backend_info`) and count the signatures each backend made (`qauth_ml_dsa_signatures_total`). The independent verifier's CI job reads that count after it checks a live server's hybrid tokens: every signature under the native backend on the image as built, and under the TypeScript one, with `ML_DSA_BACKEND=typescript`, once the binding is removed; without the setting, that server must refuse to start.
> - **The pin stays at `aws-lc-rs` 1.18.2.** Its sys crate, `aws-lc-sys` 0.46.0, carries AWS-LC 5.11.0 (released 2026-10-01) and compiles ML-DSA from `mldsa-native` v2.0.0 (commit `834a90d5`, imported on 2026-08-17): read from the crate's sources on 2026-12-05 and recorded in `libs/core/crypto-native/README.md` ("What the pinned crate compiles"). The Linux and macOS builds compile `mldsa-native`'s AVX2 and Neon assembly; the Windows build, and x86_64 without AVX2, run its C code. Keccak is AWS-LC's own, not `mldsa-native`'s. **[2026-12-28: the pins are `aws-lc-rs` 1.20.0 (`aws-lc-sys` 0.48.0, AWS-LC 5.16.0), which compiles the same `mldsa-native` commit, and `@noble/post-quantum` 0.8.0. What is said below about each was read at the versions it names.]**
>
> **What is machine-checked about each backend, as their sources state it (read 2026-12-05):**
>
> - **Native: `mldsa-native` v2.0.0 inside AWS-LC 5.11.0.** Its README at that tag (Formal Verification): CBMC proves the absence of classes of undefined behaviour, out-of-bounds memory access and integer overflow among them, in all of its C code that runs with the C backend; HOL-Light, with the s2n-bignum infrastructure, proves all of its AArch64 and x86_64 assembly functionally correct and memory-safe at the object-code level, and proves secret-independent timing for every routine but two: `rej_uniform`, which works on public data and is variable-time by design, and `rej_uniform_eta{2,4}`, whose secret-independent timing is not yet backed by proof. Its `SOUNDNESS.md` states the proofs' assumptions and residual risks. What the proofs do not cover in QAuth's build: AWS-LC's own Keccak and the glue AWS-LC sets in `mldsa_native_config.h` (randomness, copies, zeroization, CPU detection), and the Rust and napi-rs layers above them. Timing on the C path, which Windows runs, is tested (valgrind), not proved.
> - **FIPS 140-3.** Certificates #5595 and #5596 (2026-11-19, the "AWS-LC 4 Cryptographic Module", dynamic and static) list ML-DSA key generation, signing and verification. They validate AWS-LC's separately built FIPS module, not the non-FIPS `aws-lc-sys` build QAuth compiles. QAuth claims no FIPS validation.
> - **TypeScript: `@noble/post-quantum` 0.7.1** (released 2026-08-27). Its README (Security, at 0.7.1): "The library has not been independently audited yet"; version 0.6.1 was self-audited in April 2026. It "does not claim constant-time execution": ML-DSA signing uses rejection loops, early-exit norm checks and conditional arithmetic that depend on secret-key and per-signature state. It tests against ACVP and Wycheproof vectors. Nothing about it is machine-checked.
> - **What QAuth checks itself,** by test, not proof: the two backends verify each other's signatures on random keys and on the shared vectors (`test-vectors/pqc/parallel-hybrid-jws.json`, both ways since #1197); OpenSSL checks the vectors through `node:crypto`; and the independent verifier checks a live server's tokens under each backend.
>
> Sources: [noble-post-quantum, Security](https://github.com/paulmillr/noble-post-quantum/blob/0.7.1/README.md#security); [mldsa-native v2.0.0, Formal Verification](https://github.com/pq-code-package/mldsa-native/blob/v2.0.0/README.md#formal-verification) and [SOUNDNESS.md](https://github.com/pq-code-package/mldsa-native/blob/v2.0.0/SOUNDNESS.md); [AWS-LC v5.11.0, `crypto/fipsmodule/ml_dsa/META.yml`](https://github.com/aws/aws-lc/blob/v5.11.0/crypto/fipsmodule/ml_dsa/META.yml); [aws-lc-rs releases](https://github.com/aws/aws-lc-rs/releases) (1.18.0: ML-DSA stable); CMVP certificates [#5595](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5595) and [#5596](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5596).
>
> **Amendment (2026-12-05, #1199): discovery names the carrier's version, and one check keeps the names the same.** ADR-018 §3 promises the carrier "under a versioned QAuth identifier". The #740 amendment put that identifier in the signed header of every hybrid token, as `pqc_ver`. A verifier could learn it only from a token.
>
> - **The metadata member.** While hybrid signing is on, the authorization server metadata (RFC 8414) and the OpenID Connect discovery document carry `pqc_ver_values_supported`: a JSON array of the `pqc_ver` values of the hybrid tokens the issuer signs, today `["urn:qauth:jws:parallel-hybrid:v1-rc.0"]` (`PQC_VERSIONS_METADATA_MEMBER` in `libs/core/crypto/src/lib/hybrid-constants.ts`). A verifier reads there which version of the carrier the issuer speaks before its first token, and so knows in advance whether it implements it. An issuer that moves to a new version lists both while tokens of the earlier one are valid. With hybrid signing off the member is absent, as `pqc_signature_endpoint` is.
> - **The name** follows RFC 8414's `*_values_supported` members, after the header member whose values it lists, as `dpop_signing_alg_values_supported` lists the `alg` values of DPoP proofs. It is a private name until IANA registers it, like the carrier's other names (the #740 amendment). The draft `-00` does not define it yet; adding it to the draft's metadata section and to the registrations the draft would request is the maintainer's step, in the drafts repository.
> - **One list, not one per token type.** The version names the construction: what the detached signature covers, how it is encoded and how a verifier binds it. Those rules are the same for every kind of token, so the list does not depend on which kinds are hybrid. When ADR-022 §5 makes ID tokens, logout tokens and Security Event Tokens hybrid, they carry the same versions and the list does not change; which tokens are hybrid, and how each one's signature travels, is ADR-022's matter (its per-token delivery members). A name per token type, such as `access_token_` in front, would be a second list of the same values.
> - **What it does not say.** It names the rules the issuer's hybrid tokens follow. It does not say that every token is hybrid: ID tokens, logout tokens and Security Event Tokens stay classical until ADR-022 §5 is built. A verifier never lowers its requirement of a post-quantum signature on what it reads there: the downgrade policy stays the verifier's own, set in its configuration.
> - **Not in the SSF configuration.** The SSF configuration names `pqc_signature_endpoint`, but no version: the realm's Security Event Tokens are not hybrid yet. It gains the member when they are (ADR-022 §5).
> - **No member is renamed.** #740 kept `pqc_alg` and `pqc_kid` and added `pqc_ver`, and the introspection members `pqc_signature` and `pqc_alg` keep their names. So no old name is read for a release and refused after it. The breaking part, the binding `pqc_ver`, shipped in 0.2.10 (#740).
> - **One list of names.** `hybrid-constants.ts` holds every name the carrier puts on the wire as the server builds it: the three header members, `pqc_signature`, `pqc_signature_endpoint` and `pqc_ver_values_supported`, and the rule that names a body's signature member after its token's member (`pqcSignatureMemberOf`, ADR-022 §3, #1233), which gives the token response `access_token_pqc_signature`. The discovery builder, the introspection response, the reference endpoint and the token responses take their names from it; the SSF configuration's `pqc_signature_endpoint`, built in `libs/server/ssf`, is held to the same name by the discovery route's tests. A docs check (`apps/docs-checks/src/parallel-hybrid-names.test.ts`) fails when this record or the verifier guide misses one of them or the code's identifier, names another carrier identifier, or names in inline code a `pqc` member the code does not define and no record decides. The draft's test-vector appendix is made from the vector file, which the check reads too; its prose and its IANA lists live outside this repository and are kept in step by hand.
> - **The unknown-version vectors.** `unassigned-pqc-ver-pqc-required` is new: an unknown version at a verifier whose policy requires the post-quantum signature, refused with reason `version`. Both it and `unassigned-pqc-ver` carry a `pqc_ver` whose last part is `unassigned`, a version that is never assigned. `unassigned-pqc-ver` replaces `unknown-pqc-ver` (#740), whose `v1-rc.1` the 2026-12-05 amendment of ADR-022 assigns to the carrier with the hash-based signature (#1247): that case would have become wrong. The vector file has 30 cases.

> **Amendment (2026-12-06, #1241): a client or a resource may choose a plain ML-DSA token.** Phase 3 below, pure post-quantum signing, stays outside the plan as a default. A client may now register an ML-DSA algorithm for its ID tokens, and a registered resource for its access tokens: those tokens are signed by an ML-DSA key alone, of their own purpose, and every other token is signed as before. [ADR-022](./022-pqc-signature-delivery.md), the 2026-12-06 amendment, records the decision and its trade-off. Nothing else in this record changes.
>
> **Amendment (2026-12-07, #1248): the sizes of a set of three keys, and the signing pool.** The ADR-022 amendment of 2026-12-05 gives every hybrid token an SLH-DSA-SHA2-128f signature beside its ML-DSA one. #1248 builds it: a realm's hybrid set gets a third key, the SLH-DSA key, and its signatures are made on a pool of worker threads (`PQC_HBS_SIGNING_THREADS`), not on the event loop. The bench (`apps/auth-server/src/app/token-size.bench.test.ts`) measures a P-384 set with each ML-DSA partner, as #1195 moves each realm to the ML-DSA-87 one.
>
> Measured 2026-12-07, hybrid signing on, a P-384 + ML-DSA-87 + SLH-DSA-SHA2-128f set (bytes):
>
> | Artifact                                           | Bytes      | Budget | 4 KB cookie | 2 KB URL | 8 KB header |
> | -------------------------------------------------- | ---------- | ------ | ----------- | -------- | ----------- |
> | User access token (bearer JWS)                     | **1175**   | 1280   | ✅          | ✅       | ✅          |
> | Agent access token, `act` chain of depth 2         | **1138**   | 1280   | ✅          | ✅       | ✅          |
> | Detached SLH-DSA-SHA2-128f signature               | **22784**  | fixed  | ❌ over     | ❌ over  | ❌ over     |
> | Introspection response, user token                 | **29346**  | 29952  | —           | —        | —           |
> | Introspection response, agent token                | **29327**  | 29952  | —           | —        | —           |
> | Reference endpoint answer                          | **29053**  | 29952  | —           | —        | —           |
> | Realm JWKS, one active set                         | **3974**   | 4608   | —           | —        | —           |
> | Realm JWKS, one active and one retired set         | **7938**   | 9216   | —           | —        | —           |
> | Store entry per live access token                  | **29170**  | 29952  | —           | —        | —           |
> | The same entry, its SLH-DSA signature as raw bytes | 23474      | —      | —           | —        | —           |
> | Store entries for 10 000 live access tokens        | 278.2 MiB  | —      | —           | —        | —           |
> | Store entries for 100 000 live access tokens       | 2781.9 MiB | —      | —           | —        | —           |
>
> With an ML-DSA-65 partner every number that carries the ML-DSA signature or key is smaller by the 1758 characters of the signature (introspection 27588, reference answer 27295, store entry 27412) or by the public key (JWKS 3121 and 6232); the bearer tokens are the same.
>
> - **The bearer token** grows by about 80 bytes over a pair's: its header names `pqc_hbs_alg` and `pqc_hbs_kid`, and its version is `v1-rc.1`. It keeps the pair's budget and every ceiling.
> - **The hash-based signature travels only in response bodies**: the reference endpoint and introspection (ADR-022). At 22784 characters it is over every header ceiling, so no request header carries it, and the access-token body member does not either.
> - **The store keeps base64url**, in one JSON entry with the ML-DSA signature. Raw bytes would save about 5.7 KB an entry (a fifth of the entry, a quarter of the signature), but each read would encode the signature again for its answer, and entries written before #1248 would need a second reader. Redis sizing follows the store rows: about 29 KB per live hybrid access token, plus Redis's own overhead.
> - **The JWKS** grows by the SLH-DSA public key, 32 bytes: the pair's budgets hold a set.
> - **The pool.** Two threads made 41 to 53 signatures a second (21 to 27 a thread) on a shared host under load 10 on 12 cores; a free core makes about 40 (25 ms a signature). Issuing access tokens at once through the pool, with their ML-DSA and P-384 signatures and the store write, gave 21 to 25 tokens a second on the same host. The bench fails under 2 signatures a second, a floor that catches a stalled pool, not a slow one: run beside every other suite under load 36, the same two threads made 9. With the per-realm queue full (threads × 32 signatures), the signer refuses at once, and a signature that waits more than 1 s for a thread is refused too, under a split `api` node's 2 s signer call timeout: the token endpoint answers `503` with `Retry-After`, and no token is issued without the signature its set makes.
> - **The budgets.** The new rows' budgets are a pair's plus the SLH-DSA signature and 256 bytes; the bench fails when one passes.
> - The default does not change here. Hybrid signing stays as the release sets it, and a set without an SLH-DSA key signs as before.
>
> **Amendment (2026-12-08, #1195): hybrid signing is on by default, and each realm moves once.** #1195 turns on the default of the #1191 amendment, with the algorithms of the #1245 and #1198 amendment and the hash-based key of [ADR-022](./022-pqc-signature-delivery.md)'s 2026-12-05 amendment. It decides what those amendments left to it:
>
> - **The mode follows the switch.** `SIGNING_ALGORITHM_MODE`, unset, is `ecdsa-p384+ml-dsa-87+slh-dsa-sha2-128f` while `HYBRID_SIGNING_ENABLED` is on, and `ecdsa-p384` while it is off. The opt-out is one setting, not two. A mode that is set is used as set.
> - **The values of before are read as values of now.** `ed25519` is read as `ecdsa-p384`, and `ed25519+ml-dsa-65` as the default hybrid mode. The boot logs a warning for each that points here. A hybrid mode without the hash-based set boots with a warning that points to ADR-022. The maintainer decided on 2026-12-08 the case the #1245 amendment left open: `SIGNING_ALGORITHM_MODE=ed25519` with `HYBRID_SIGNING_ENABLED` unset stops the boot, as every mode that names no ML-DSA set does while hybrid signing is on. The message names both ways out.
> - **The move.** The key boot step plans it for the default realm, and the hourly key rotation for every realm. A realm whose active `token_signing` key is not of the mode's set gets a whole new set as `next`. The set is published at once and activated after `KEY_PREPUBLISH_DAYS`, and the old keys retire like rotated keys. An old key outside any set is the exception: it stays published only as long as the tokens it signed live (a day), not for the 14-day retention, because a verifier takes its tokens on the classical signature alone for as long as it is published. A later boot finds the planned set and plans nothing more. The event key and the RS256 key do not move here (the #1245 amendment).
> - **Until the switch.** With hybrid signing on, a realm whose active classical key belongs to no set signs classical access tokens. The server's own check (the #1187 amendment) accepts a token whose key belongs to no set, and it still requires every signature of a token whose key belongs to one. The signer refuses a hybrid signature for a key without a set (`NO_HYBRID_SET`), and the token endpoint then issues a classical token. On 2026-12-08 the maintainer asked for a way to end the wait in an emergency. Retiring the old key (`keys.retire`, #551) activates the waiting set at once.
> - **Resource servers.** This answers the #1191 amendment's open question. The realm JWKS names the set of each classical token key in a `pqc_algs` member: `[]` for a key outside any set. With `pqc` unset, `@qauth-labs/resource-guard` requires the signatures of the set of the key that verified the token. That means no post-quantum signature for `[]`, and the ML-DSA one for a pair. It requires the hash-based one too when the set has an SLH-DSA key. A JWKS without the member keeps the rule of #741 and #1249. `pqc: 'required'` stays strict, and `'accept'` stays a downgrade. The maintainer chose this rule on 2026-12-08 over a guard that takes classical tokens for a fixed time: the key the token names says which signatures it must carry, so the classical tokens of the wait pass, and no token of a set passes without its signatures.
> - **Keys a variable holds.** QAuth moves only the keys it holds itself. With hybrid signing on, a `JWT_PRIVATE_KEY` that holds the realm's classical key without an ML-DSA partner stops the boot. The message says to remove the variable, so that the realm moves to a set it generates, or to set `HYBRID_SIGNING_ENABLED=false`. Two other cases are kept, with a warning at every boot: a pair imported through both key variables, and a classical key a variable holds while hybrid signing is off. That is narrower than the "refused" of the #1191 and #1245 amendments, because refusing those cases too would break two things:
>   - every deployment that opts out but still sets `JWT_PRIVATE_KEY` would stop booting;
>   - a direct upgrade from 0.1 would be impossible, since its key exists only in the variable at the first boot.
>
> The upgrade note in `CHANGELOG.md` and the [upgrade guide](https://docs.qauth.dev/operate/upgrades/#hybrid-signing-is-on-by-default) say what an operator does.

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

### Phase 2 (now; the target was 2027): Hybrid signatures (ML-DSA-65 + Ed25519)

_Amended 2026-12-05 (#1190, #1191, #1245): the target moved to now, hybrid signing goes on by default from the release that lands #1195, the classical half is ECDSA P-384 instead of Ed25519, and the post-quantum half ML-DSA-87 instead of ML-DSA-65. See the amendments above._

Adopt hybrid/composite signing as JOSE/LAMPS drafts mature:

- Classical signature for compatibility (Ed25519; ECDSA P-384 from the release that lands #1195, see the 2026-12-05 amendment, #1245).
- PQC signature for forward security (ML-DSA-65, NIST Level 3; ML-DSA-87, category 5, from the release that lands #1195, see the 2026-12-05 amendment, #1198).

Key compatibility principles:

- Existing consumers that only verify Ed25519 continue to function until their realm's P-384 key becomes active (the 2026-12-05 amendment, #1245); from then on they must accept ES384.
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

**[Since #1197 the native binding signs wherever it loads, a signer without it refuses to start unless `ML_DSA_BACKEND=typescript` is set, and the TypeScript backend serves verification-only contexts: see the 2026-12-05 amendment (#1197).]**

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

- Ed25519 remains the classical baseline during migration. **[Until the release that lands #1195, when P-384 replaces it: see the 2026-12-05 amendment (#1245).]**
- Existing JWKS and key rotation processes remain, but expand to additional key types.

## Related

- [ADR-001: JWT Key Management Strategy](./001-jwt-key-management.md)
- [ADR-022: Delivering the Post-Quantum Signature of Hybrid Tokens](./022-pqc-signature-delivery.md)
- [NIST FIPS 203 - ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST FIPS 204 - ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [NIST FIPS 205 - SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final)
- [RFC 7662 - OAuth 2.0 Token Introspection](https://datatracker.ietf.org/doc/html/rfc7662)
- [RFC 9964 — ML-DSA for JOSE and COSE](https://www.rfc-editor.org/rfc/rfc9964.html) (published successor to `draft-ietf-cose-dilithium`; governs the `AKP` JWK shape and the `ML-DSA-65` alg spelling QAuth emits)
- [RFC 9864 — Fully-Specified Algorithms for JOSE and COSE](https://www.rfc-editor.org/rfc/rfc9864.html) (alg-identifier policy)
- [IETF draft-ietf-jose-pq-composite-sigs](https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/) (WG-adopted successor to `draft-prabel-…`; the composite construction QAuth does NOT implement)
- [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html) (published in November 2026 from `draft-ietf-lamps-pq-composite-sigs` `-19`; a composite construction QAuth does NOT implement)
