# ADR-022: Delivering the Post-Quantum Signature of Hybrid Tokens

**Status:** Accepted
**Date:** 2026-12-05
**Authors:** QAuth Team

> **Amendment (2026-12-05, #1247, #1248, #1249): a hybrid token carries a second post-quantum signature by default, a hash-based one (SLH-DSA-SHA2-128f).** The maintainer decided on 2026-12-05 that a token the server signs hybrid also gets an SLH-DSA signature by default ([FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)), and that a verifier requires both post-quantum signatures. With the ES384 and ML-DSA-87 amendment of [ADR-005](./005-pqc-hybrid-signing.md) of the same day (#1245, #1198), a new token carries three signatures: `ES384`, or `RS256` for the RS256 sets, in the compact JWS, and two detached signatures over the same JWS Signing Input, ML-DSA-87 and SLH-DSA-SHA2-128f. The hash-based signature goes on by default with #1195, in the same key migration. `SIGNING_ALGORITHM_MODE` set to `ecdsa-p384+ml-dsa-87` or `ecdsa-p384+ml-dsa-65` opts out for a realm that has no SLH-DSA key yet: the sets made for it have none, and their tokens carry the ML-DSA signature alone. A realm whose set already has an SLH-DSA key keeps one through every rotation, whatever the mode. **[2026-12-28: every rotation whose next set the server makes. A next set an operator makes with `keys:create` under such a mode has none, and the realm then stays without; see the [runbook](https://docs.qauth.dev/operate/pqc-runbook/#leaving-the-hash-based-signature).]** `ed25519+ml-dsa-65`, the hybrid value from before 0.2.11, is read as the default mode and does not opt out.
>
> **Why.**
>
> - The threat model of ADR-005 (the #1190 amendment) treats RSA and elliptic-curve signatures as possibly forgeable within the life of today's keys, and the ES384 amendment says that P-384 protects nothing if every classical algorithm falls. The post-quantum half then holds the token alone.
> - ML-DSA rests on structured lattices. CIRG expects the lattice attack of November 2026 to be improved, and it encourages "hybrids that combine schemes based on different mathematical foundations" ([statement 1](https://cirg.org/statements/1/)).
> - SLH-DSA rests only on the security of its hash function. Neither the lattice result nor a break of the curves touches it.
> - A verifier that requires all three signatures accepts a forged token only if all three are forged. So the token holds while any one of them holds.
>
> **The parameter set: SLH-DSA-SHA2-128f.** Measured on 2026-12-05 with Node.js 26.10 (`node:crypto`), one core:
>
> | Algorithm          | Signature | Sign   | Verify |
> | ------------------ | --------- | ------ | ------ |
> | SLH-DSA-SHA2-128f  | 17088 B   | 25 ms  | 1.5 ms |
> | SLH-DSA-SHA2-128s  | 7856 B    | 566 ms | 0.5 ms |
> | SLH-DSA-SHAKE-128f | 17088 B   | 65 ms  | 4.3 ms |
> | ML-DSA-87          | 4627 B    | 2.1 ms | 0.5 ms |
>
> - **`f`, not `s`.** A 128s signature takes 566 ms, too slow to sign every token.
> - **SHA2, not SHAKE.** SHAKE-128f signs in 65 ms and verifies in 4.3 ms.
> - **Category 1.** SLH-DSA's security reduces to properties of its hash function, which the lattice result does not touch. The JOSE and COSE draft for SLH-DSA (below) registers category 1 sets only. The category 3 and 5 fast sets make signatures of 35664 and 49856 bytes (FIPS 205, Table 2).
> - **Pure SLH-DSA.** The server signs with `slh_sign` and verifiers check with `slh_verify` (FIPS 205 §10.2.1 and §10.3), with the empty context string, never with HashSLH-DSA. The JOSE and COSE draft sets the same rule for its algorithms. The signature is the raw 17088 bytes, base64url-encoded: 22784 characters.
>
> **The algorithm's JOSE name.** [draft-ietf-cose-sphincs-plus](https://datatracker.ietf.org/doc/draft-ietf-cose-sphincs-plus/) `-11` (19 November 2026), "SLH-DSA for JOSE and COSE", registers `SLH-DSA-SHA2-128s` and `SLH-DSA-SHAKE-128s`, for `AKP` keys of RFC 9964. It registers no fast set: "Future documents may register additional SLH-DSA parameter sets, including higher security categories or the "fast" variants". QAuth uses `SLH-DSA-SHA2-128f`, FIPS 205's name for the set in that draft's spelling. Node.js 26 exports such a key as a JWK with that `alg`. The value stays unregistered until IANA registers it, like the carrier's header names (the #740 amendment of ADR-005). The document that defines the hash-based signature on the wire lists it among the registrations it would request. **[2026-12-28: revision `-13` (20 December 2026) registers the same two sets and says the same of the fast ones.]**
>
> **The header.** Two new non-critical protected-header members name the hash-based signature, beside `pqc_ver`, `pqc_alg` and `pqc_kid`:
>
> - **`pqc_hbs_alg`**, the hash-based algorithm: `SLH-DSA-SHA2-128f`. "hbs" stands for hash-based signature. Only a stateless hash-based algorithm may appear here. A stateful one (LMS, XMSS) never signs a token, because its state cannot be kept safely across the server's processes.
> - **`pqc_hbs_kid`**, the key id of the SLH-DSA key in the JWKS. It is always present, as `pqc_kid` is (§5).
> - All three signatures cover both members, as they cover the others, and the SLH-DSA signature covers the same JWS Signing Input as the other two.
> - A header that carries either member carries the ML-DSA members too. The hash-based signature is added to the lattice one, never in place of it.
> - The bearer token grows by about 120 bytes with a 36-character key id.
>
> **The identifier becomes `urn:qauth:jws:parallel-hybrid:v1-rc.1`.** A verifier of `v1-rc.0` would ignore the new members and accept a token whose hash-based signature it never checked. So the change is breaking, and ADR-018 §5 raises the `rc` number.
>
> - **`v1-rc.1`** has the rules of `v1-rc.0` plus the hash-based signature. When the header asserts it, with either member, both members are required, and the signature binds like the ML-DSA one. A verifier accepts a `v1-rc.1` header without the members; whether it then requires the signature is its policy (below).
> - **The server** stamps `v1-rc.1` only on a token that carries the hash-based signature. A token without it keeps `v1-rc.0`. So no token carries `v1-rc.1` until a realm's mode names SLH-DSA: by default from #1195, after #1247 and #1249 have taught every verifier QAuth ships to accept it. An operator who chooses such a mode earlier, once #1248 has added it, updates the guards first; #1248's upgrade note says so.
> - **A verifier that knows only `v1-rc.0`** refuses a `v1-rc.1` token under the #740 binding rule (an unknown `pqc_ver`), and never reads it as classical.
> - **Verifiers QAuth ships** also accept `v1-rc.0`, for tokens without the hash-based signature. They refuse a `v1-rc.0` header that carries `pqc_hbs_alg` or `pqc_hbs_kid`. When they stop accepting `v1-rc.0` follows ADR-018's rules for removed behaviour.
> - **The version never decides** whether the hash-based signature is required. The verifier's policy does.
>
> **Verification.** For a token whose header asserts a post-quantum signature, in this order:
>
> 1. The classical check, as today.
> 2. `pqc_ver` is `v1-rc.0` or `v1-rc.1`, and a `v1-rc.0` header carries no `pqc_hbs_*` member.
> 3. The ML-DSA signature, as today.
> 4. When the header carries `pqc_hbs_alg` or `pqc_hbs_kid`: both are present, and `pqc_hbs_alg` is an algorithm the verifier supports. The signature is present and 17088 bytes long. The algorithm a transport reports with it, if any, is `pqc_hbs_alg`. Exactly one `AKP` key with that `alg` matches `pqc_hbs_kid`. The signature verifies over the JWS Signing Input.
> 5. **The policy.** A verifier that knows the issuer signs with an SLH-DSA key requires step 4, and refuses a token whose header lacks `pqc_hbs_alg`. Otherwise an attacker who can forge the classical and the ML-DSA signatures would simply leave the members out.
>
> Each verifier QAuth ships knows it this way:
>
> - **The server's own check** (#1187) requires every signature that the key set which signed the token makes. It finds the set from the token's `kid`.
> - **`@qauth-labs/resource-guard`** requires it once the issuer's JWKS publishes an SLH-DSA key, as it requires the ML-DSA signature once the JWKS publishes an ML-DSA key (#741). Its SET receiver follows the same rule. The SLH-DSA key comes with the new key set of #1195. So the window in which #1195 keeps guards accepting a realm's older tokens (ADR-005, the #1191 amendment) is the same window.
> - **QAuth verifying another issuer's token** (§4) follows the same rule.
>
> **[2026-12-31, #1871: this list leaves out `@qauth-labs/node`, which verifies ID tokens and logout tokens. It checks their classical signature only: it does not check the detached signatures yet.]**
>
> The classical signature alone is never enough where the post-quantum signatures can be checked. Where the issuer signs with both post-quantum algorithms, the classical signature with only one of them is not enough either.
>
> **Delivery.** The ways of §2 to §4 carry the hash-based signature as follows:
>
> | Way                            | ML-DSA signature             | SLH-DSA signature                  |
> | ------------------------------ | ---------------------------- | ---------------------------------- |
> | Reference endpoint             | `pqc_signature`, `pqc_alg`   | `pqc_hbs_signature`, `pqc_hbs_alg` |
> | Introspection                  | `pqc_signature`, `pqc_alg`   | `pqc_hbs_signature`, `pqc_hbs_alg` |
> | Token response, ID token       | `id_token_pqc_signature`     | `id_token_pqc_hbs_signature`       |
> | Back-channel logout request    | `logout_token_pqc_signature` | `logout_token_pqc_hbs_signature`   |
> | Token response, access token   | `access_token_pqc_signature` | none                               |
> | `PQC-Signature` request header | the signature                | none                               |
>
> - **The reference endpoint** gives both signatures in one answer of about 29 KB, under the same digest, caching and `404` rules.
> - **Introspection** answers with about 29 KB. A guard in `introspection` mode gets that answer with every request, and checks each token's signatures once (the guard's cache, below).
> - **A body carries the hash-based signature only where the body's receiver verifies the token**: the relying party verifies the ID token, and the logout receiver verifies the logout token. A client does not verify its access token. The body member exists so that the client can pass the signature on in the request header, and the header cannot carry this one. So there is no `access_token_pqc_hbs_signature`.
> - **No request header carries it.** A field of 22786 characters is over the 8 KB per-line limit of nginx, over the 8190-byte field limit of Apache, and over the 16 KB that Node.js allows for all header lines together. `PQC-Signature` stays the ML-DSA signature, and no second field is defined.
> - **The guard's order.** The guard takes the ML-DSA signature from the sources of §4, as today. It takes the hash-based one from its cache, then from introspection when it has credentials, then by reference. A guard that received the ML-DSA signature in the header still fetches the hash-based one, once per token. The guard keeps the outcome of checking a token's signatures under the digest until the token's `exp`, not the signatures themselves, together with the `pqc_kid` and `pqc_hbs_kid` it checked them with. On every request it checks both key ids against the deny-list (ADR-019) and the JWKS of that moment before it uses the outcome, so a key the issuer retires stops verifying at once. This replaces the rule of §4, item 2.
>
> **Keys.**
>
> - **A hybrid key set has three keys**: the classical key, its ML-DSA partner and its SLH-DSA partner, under one `pair_id`. They are generated, published ahead, activated, rotated and retired together (ADR-005, the #1191 amendment). A new SLH-DSA key never joins a set that already exists.
> - **Every set has one**: the P-384 `token_signing` sets, the RS256 sets of §5 (#1235) and the `event_signing` sets.
> - **The JWKS** publishes the key as `kty: AKP`, `alg: SLH-DSA-SHA2-128f`, with `pub` the 32-byte public key (`PK.seed` followed by `PK.root`), 43 characters. That is about 150 bytes per key.
> - **The private key** is kept like the ML-DSA key: wrapped under the key-encryption key ([ADR-019](./019-deployment-topology-and-trust-boundaries.md)).
> - **The migration happens once per realm**, in #1195's key boot step, together with the move to P-384 and ML-DSA-87. The new set is P-384, ML-DSA-87 and SLH-DSA-SHA2-128f. No realm migrates twice.
> - **The setting.** `SIGNING_ALGORITHM_MODE` gains `ecdsa-p384+ml-dsa-87+slh-dsa-sha2-128f` and `ecdsa-p384+ml-dsa-65+slh-dsa-sha2-128f`. From the release that lands #1195, the default is `ecdsa-p384+ml-dsa-87+slh-dsa-sha2-128f`. A mode without the suffix is an operator's explicit choice to sign without the hash-based signature, and the boot logs a warning that points here. **[2026-12-28: that choice holds for the sets of a realm that has no SLH-DSA key. A realm that has one keeps it through the rotations the server makes, as the head of this amendment says.]** No mode names an SLH-DSA key without an ML-DSA key, and none pairs one with an Ed25519 key.
>
> **Backends.**
>
> - **The server signs with `node:crypto`** (OpenSSL). Node.js 26.10, the server's minimum, has SLH-DSA.
> - **The native backend** (#244) has no SLH-DSA, because its cryptography library implements none. It stays ML-DSA only.
> - **`@noble/post-quantum`** 0.7.1 implements SLH-DSA in TypeScript. On 2026-12-05 it signed a 128f signature in 256 ms and verified one in 23 ms, and `node:crypto` verified its signature over the same message. It never signs on the server.
> - **The Web Crypto API** of Node.js 26 has no SLH-DSA.
> - **The guard** verifies with `node:crypto` when the runtime has SLH-DSA, and with `@noble/post-quantum` otherwise, since the guard supports Node.js 22: 23 ms, once per token.
> - **The independent verifier** of the pre-default-on checklist (item 1, #1201) checks the shared vectors with Go's standard library, which has ML-DSA and no SLH-DSA. It checks the hash-based signature with the CIRCL Go module's `sign/slhdsa` package (v1.6.5), an implementation independent of OpenSSL and of `@noble/post-quantum`. #1247 makes that an acceptance criterion.
>
> **CPU: a signing pool.**
>
> - **25 ms is 40 signatures per second per core.** On the event loop, each signature would stall every other request of the process for 25 ms.
> - **The server signs on a pool of worker threads.** A new setting, `PQC_HBS_SIGNING_THREADS`, sizes it. Its default is the host's available parallelism minus one, and at least one.
> - **Not libuv's thread pool,** which the asynchronous `sign` of `node:crypto` uses. That pool has four threads by default and also runs password hashing (Argon2id), file access, DNS lookups and compression, so a burst of tokens would queue sign-ins and outbound requests behind it.
> - **The queue is bounded, per realm.** Each realm has its own bounded queue, and the pool takes from the realms' queues in turn, so one realm's burst cannot keep another realm's sign-ins waiting. When a realm's queue is full, its request that needs a new token is answered `503` with `Retry-After`. A token is never issued without a signature that its realm's mode names.
> - **Latency.** The access token and the ID token of one response are signed in parallel, so a token response takes about 25 ms longer while threads are free.
> - **Capacity.** One thread makes about 40 signatures per second. A token response with an access token and an ID token needs two. A host with four cores and three threads makes about 120 per second: about 60 such responses. Each logout token and Security Event Token needs one more. The operator runbook (#1202) gives these numbers and how to size the pool, and the size bench (ADR-005, the #1194 amendment) measures the throughput.
>
> **Store and sizes.** Computed, not measured: the bench measures them once #1248 is built.
>
> | Artifact                                               | ML-DSA-87 alone | With SLH-DSA-SHA2-128f |
> | ------------------------------------------------------ | --------------- | ---------------------- |
> | Reference endpoint answer                              | about 6.2 KB    | about 29 KB            |
> | Introspection response, user token                     | about 6.5 KB    | about 29.3 KB          |
> | Store entry per live token                             | about 6.3 KB    | about 29.1 KB          |
> | Store entries for 10 000 live access tokens            | about 60 MiB    | about 278 MiB          |
> | Store entries for 100 000 live access tokens           | about 597 MiB   | about 2.7 GiB          |
> | Signature members of a token response with an ID token | about 12.4 KB   | about 35.2 KB          |
> | Signature member of a back-channel logout request      | about 6.2 KB    | about 29 KB            |
> | JWKS, per key set                                      | —               | about 150 B more       |
>
> - **The store.** Each entry keeps both signatures, under the digest, for the token's life, as §5 says. Storing the raw bytes instead of base64url would save a quarter; #1248 decides and the bench measures. **[Decided on 2026-12-07 (#1248): base64url, in the same JSON entry as the ML-DSA signature. Raw bytes would make an entry about 5.7 KB smaller (about 23 KB rather than 29 KB, the bench measures both), but every read would encode the 17088 bytes again for its answer, and entries written before #1248 would need a second reader. [ADR-005](./005-pqc-hybrid-signing.md), the #1248 amendment, has the sizes.]**
> - **A compound token** (§6) would now be over 28 KB.
>
> **Not changed.** The carrier's other rules, the reference endpoint's digest, and the refusals of §6. Long-lived trust anchors keep their own decision (#1204), and TLS and key exchange are outside this record.
>
> **The order of the work.**
>
> 1. #1247: the carrier in `libs/core/crypto`. The SLH-DSA backend, `signHybrid` and `verifyHybrid` with the second signature, `v1-rc.1`, the shared vectors and their independent check.
> 2. #1248: the key sets, the signing pool, the store, the delivery ways, the server's own check and the settings. It changes no default and moves no key.
> 3. #1249: `@qauth-labs/resource-guard`.
> 4. #1195 turns it on by default, in the same migration as P-384 and ML-DSA-87. All three issues block it.
>
> **The Internet-Draft.** §8 says that the draft's `-00` defines every way of this record. The maintainer decided on 2026-12-05 that `-00` defines the hash-based signature too, and the draft defines it beside the ML-DSA one.
>
> **Alternatives considered.**
>
> - **One header member listing every detached signature** (an array of algorithms and key ids). Rejected: it renames the deployed members and every delivery member, for a generality that no third signature needs.
> - **SLH-DSA instead of ML-DSA.** Rejected: every token would pay 17 KB and 25 ms, and it would rest on one post-quantum family instead of two.
> - **Signing on demand,** when the reference endpoint is first asked, keeping the signing input until then. Rejected: the endpoint would cost the server 25 ms of CPU at any token holder's request, the body members need the signature when the token is issued, and the server would sign long after it issued the token.
> - **One SLH-DSA-128s signature per second over a Merkle tree of that second's tokens.** Not chosen by the maintainer: much cheaper, but not standard. It needs a design and a draft of its own, and a token's inclusion proof is ready only a second or two after the token.
> - **SLH-DSA for long-lived keys only** (#1204). Not chosen for tokens: if the lattices and the classical curves fall together, tokens would be unprotected.
>
> **Consequences.**
>
> - **Positive.** A token rests on three different foundations: an elliptic curve, a structured lattice and a hash function. It holds while any of them holds, wherever the verifier requires all three.
> - **Negative.** About 25 ms of CPU per token, and a token response about 25 ms slower. One signing thread gives about 20 token responses with an ID token per second, where ML-DSA-87 alone allows over 200 per core. The store needs about 4.6 times the memory of ML-DSA-87 alone. Answers from the reference endpoint and introspection grow to about 29 KB. The algorithm name is unregistered, a new setting enters the 1.0 promise, and a guard without SLH-DSA in `node:crypto` spends 23 ms on each new token.
> - **Neutral.** A classical verifier sees two more unknown header members and nothing else.

> **Amendment (2026-12-06, #1241): a verifier may choose a plain ML-DSA token, beside the parallel hybrid default.** The OpenID Foundation's post [Post-Quantum OpenID Connect](https://openid.net/post-quantum-openid-connect/) (17 September 2026) describes the move of ID tokens to post-quantum signatures as each relying party's own choice: "OPs can allow individual RPs to update their configured id_token_signed_response_alg to post-quantum algorithms (such as ML-DSA-44) as their software, dependencies, and local policy are upgraded", and "Per-RP metadata enables upgraded RPs to receive PQ-signed ID Tokens while legacy RPs continue using classical algorithms". The parallel carrier serves the verifiers that make no choice: a classical verifier reads the token as before, and one that checks the post-quantum half gets the signature by one of §1's ways. It had nothing for a verifier that has chosen ML-DSA and verifies an RFC 9964 JWS itself. The maintainer decided in #1241:
>
> - **Per client.** A client registers `id_token_signed_response_alg` ([OpenID Connect Dynamic Client Registration 1.0 §2](https://openid.net/specs/openid-connect-registration-1_0.html#ClientMetadata)) through dynamic registration, the admin API or the realm file: `RS256`, `ES384`, `EdDSA`, `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87` ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html), fully specified under [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864.html)). Its ID tokens are signed in it, and so are the logout tokens it is sent (#624). A value the realm does not sign ID tokens with is refused, and discovery's `id_token_signing_alg_values_supported` lists the ones it does: every ML-DSA set it holds an active key of, and the classical algorithms by #1245's rule, which keeps a classical algorithm the realm moved away from listed while its retired key still verifies, though no client may register it then. A client that registers none gets the ID token it got before.
> - **Per resource.** A registered resource asks for `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87` access tokens through the per-resource algorithm of #1177, beside `RS256`.
> - **A plain ML-DSA token** is a compact JWS whose `alg` is the parameter set, signed by the realm's ML-DSA key alone: pure ML-DSA with the empty context string. It carries no classical signature and no `pqc_*` member, and no detached signature applies to it. The server's own checks (the #1187 amendment of ADR-005) verify it with its key.
> - **Keys of their own.** One key per parameter set, of the purpose `ml_dsa_token_signing`, apart from the ML-DSA key of a hybrid pair: a key that signs detached hybrid signatures never signs a plain token, and the other way round. They are published in the realm JWKS with their `alg`, and rotate and retire like the other token keys; the operator creates the first key of a set. A realm that holds no active key of the set a client or a resource asked for refuses the token with `server_error`, before an authorization code is spent, and never signs it with another key.
> - **The default does not change.** The parallel carrier stays the default for every token, and a client or a resource that names nothing gets the token it got before.
>
> **How this squares with §6.** §6 refused post-quantum-only tokens on internal hops: a gateway that exchanged every hybrid token for an ML-DSA-only one would have put verifiers on lattices alone without their choice, behind a format the carrier does not define. That refusal stands, and the carrier stays the default. A plain ML-DSA token is issued only to the client or for the resource that registered for it, in the format RFC 9964 defines, and its trust in ML-DSA alone is that verifier's decision. The reason of the hash-based amendment above holds for it: such a token rests on structured lattices alone, and CIRG expects the lattice attack of November 2026 to be improved. The documentation says so where a client or a resource registers it.
>
> **Alternatives considered.**
>
> - **The carrier alone, with no choice per verifier.** Rejected: a relying party whose library verifies an RFC 9964 JWS could not move until its library learned the detached carrier, which only QAuth issues. The OpenID Foundation's post names per-RP metadata as the way.
> - **A composite ML-DSA token** (`draft-ietf-jose-pq-composite-sigs`). Still refused by §6, and still a draft.
> - **Signing plain tokens with the hybrid pair's ML-DSA key.** Rejected: the issue requires that a key that signs detached hybrid signatures never signs a plain JWS, so a pair rotates and retires on its own, and neither kind of signature is made by the other's key.
>
> **Consequences.**
>
> - **Positive.** A relying party or a resource server that verifies RFC 9964 moves to post-quantum tokens when it is ready, one at a time, without the carrier. ML-DSA-44 suits a verifier with tight size limits.
> - **Negative.** A classical verifier cannot verify a plain ML-DSA token, and the token holds only while ML-DSA holds. Its signature is 3.2 KB in base64url for ML-DSA-44, 4.4 KB for ML-DSA-65 and 6.2 KB for ML-DSA-87. A realm may hold three more keys, each 1.8 to 3.5 KB in the JWKS.
> - **Neutral.** Every `SIGNING_ALGORITHM_MODE` that names an ML-DSA set enables ML-DSA-44 as well, which signs only plain tokens.
>
> **Amendment (2026-12-08, #1195): a verifier requires the signatures of the set of the token's own key.** This record's rule, that a verifier requires the post-quantum signatures once the issuer publishes their keys, refuses the classical tokens a realm signs while it waits for its first set. #1195 pre-publishes that set ([ADR-005](./005-pqc-hybrid-signing.md), its 2026-12-08 amendment). The realm JWKS therefore names the set of each classical token key in a `pqc_algs` member, and `@qauth-labs/resource-guard`, with its `pqc` policy unset, requires the signatures that member names for the key that verified the token. It requires the hash-based signature when the member names an SLH-DSA algorithm. A key outside any set carries `[]`, and its tokens need no post-quantum signature. A JWKS without the member keeps this record's rule. A token of a set is held to every signature of its set, as before.
>
> **Amendment (2026-12-11): an `id_token_hint` counts as OpenID Connect RP-Initiated Logout 1.0 §2 asks, within §5.** §5 made a hint that passes the classical check alone count only as naming its client. With hybrid signing on by default (0.2.11), that took in two hints that are no forgeries, and nearly every app-initiated logout asked the person to confirm: a hint signed by a key outside any set, as a realm's ID tokens are until it moves to its set, and an expired hint, whose post-quantum signatures the server keeps only until its `exp`. `openid-connect-rpinitiated-1_0@live §2` says "The OP SHOULD accept ID Tokens when the RP identified by the ID Token's aud claim and/or sid claim has a current session or had a recent session at the OP, even when the exp time has passed". The maintainer decided on 2026-12-11:
>
> - **A hint of a key outside any set is fully verified**, expired or not, RS256 included. That key makes no signature beside its classical one: the realm JWKS publishes it with `pqc_algs: []`, and the 2026-12-08 amendment above accepts its tokens with the classical signature alone. The hint is held to the signatures of the set of its own key, as an access token is.
> - **An expired hint of a key of a set names the browser's own session its `sid` names**: the session ends at once when it is a live session of the hint's account in this browser's session cookie and the hint's client may still be used. It names nothing else: no logout-only session (#1144), which no browser holds, and no account for the confirm step.
> - **A hint of a key of a set that has not expired** still needs its post-quantum signatures, as §5 says.
>
> **Why the expired hint may name the browser's session.** Its post-quantum signatures are gone, so a forger of its classical signature can mint one. That forger must also know the `sid` and the `sub` of a session in the victim's browser, and then signs the browser out of that one session without asking: what the app the session signed in to may do with its own ID token. It can end no logout-only session and choose no account. The person's confirmation guarded only against that unasked sign-out, and §2 asks the OP to accept the hint.
>
> **Amendment (2026-12-31, #1850): the server takes a plain ML-DSA access token only by the rule it issues one by.** The 2026-12-06 amendment above issues such a token only for a resource that registered for it, but the server's own checks accepted one for any audience, its own APIs included. Every other access token needs each signature of its key set, so this was the one kind that rested on a single key: whoever held the realm's `ml_dsa_token_signing` key, or could forge its signatures, could have made a token for the admin API. Now the check asks, once the signature verified, whether every audience of the token is a registered resource in force that asks for exactly its parameter set (`accessTokenAlgorithmOf`, the function that picks the algorithm at issuance). A QAuth API audience never is. Otherwise the token is refused as any invalid one is. When the registrations cannot be read it is refused too, as for a signature store that cannot be read (the #1187 amendment of ADR-005): introspection answers `active: false`, and every other route `503`. The registrations are read as they are now, so a resource that changes its algorithm, or is disabled or deleted, ends its earlier ML-DSA tokens at the server's own endpoints. Hybrid and classical tokens are checked as before, with no read of the registrations, and an ID token is not part of this: its client registers the algorithm.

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
- **Limits.** The endpoint has a rate limit of its own, 600 requests a minute per realm and client
  address (amended 2026-12-26: this said the limit of the server's other public endpoints). The
  discovery documents and the key sets have one each too, 300 a minute, so none of them spends
  another's. A miss and a hit cost one store read each.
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
   (the guard's cache since #741, now keyed by the digest of §2). **[With the hash-based
   signature, the guard keeps the outcome and its key ids instead: see the 2026-12-05 amendment
   (#1247) at the top.]**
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
  like its EdDSA key: an RS256 + ML-DSA-65 pair **[since #1195, ML-DSA-87 by default, with an SLH-DSA-SHA2-128f key beside it: the 2026-12-05 amendment above]**. So are the `event_signing` keys, EdDSA or RS256. A pair
  is generated together, published ahead together and rotated together (ADR-005, the #1191
  amendment). An ML-DSA key is never shared between two classical keys and never paired with a
  classical key that already exists. The carrier allows any classical algorithm: what it fixes is
  the post-quantum half.
- **`pqc_kid` is always present**, because a realm JWKS then holds more than one `AKP` key. The SSF
  JWKS (`/ssf/jwks.json`) publishes the `event_signing` partners, so a token verifier still never
  accepts a SET key (#865).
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
  nothing that a `client_id` parameter cannot. **[Amended on 2026-12-11: a hint of a key outside any
  set is fully verified, and an expired hint of a set names the browser's own session its `sid`
  names; see the amendment of that date above.]**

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
