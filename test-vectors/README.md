# test-vectors/

Shared, language-neutral test vectors ([ADR-018 §6 and §7](../docs/adr/018-1-0-scope-and-stability.md)).
Every QAuth SDK runs the same files, in whatever language it is written, and the server's own tests
run them against its code. A vector file is plain JSON: no code, nothing generated at test time.

## Layout

```text
test-vectors/
  schema/vector-file.schema.json   the format, qauth-vectors/1-rc.0, as JSON Schema (draft 2020-12)
  schema/vector-file-1-rc.1.schema.json   the format qauth-vectors/1-rc.1 (#1247), the same members
  schema/sdk-claims.schema.json    an SDK's claims file, qauth-vector-claims/1-rc.0
  <area>/<name>.json               one vector file; its id is "<area>/<name>"
  SDKS.md                          how an SDK runs the vectors, in any language
  examples/pkce-s256.mjs           a plain Node reader for pkce/s256, 35 lines
  generators/*.mjs                 the scripts that wrote the generated files
  project.json                     the Nx project; its validate target checks every file
```

| File                                  | What it tests                                                                                                       | Source                                                                       |
| ------------------------------------- | ------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------- |
| `pkce/s256.json`                      | The PKCE S256 check at the token endpoint                                                                           | RFC 7636 §4.1, §4.2, §4.6 and Appendix B                                     |
| `webhooks/signature.json`             | Standard Webhooks signatures, HMAC-SHA256 over `id.timestamp.body`                                                  | Generated with the reference library `standardwebhooks@1.1.1` (npm)          |
| `agent/act-chain.json`                | Reading an RFC 8693 `act` chain, and QAuth's depth cap of 4                                                         | RFC 8693 §4.1, ADR-007 §2                                                    |
| `agent/action-event.json`             | The event that reports an agent's action: its type, its members and their limits, and its subject                   | ADR-014 §7 and §9, RFC 8417 §2.2 (#1658)                                     |
| `jwt/access-token.json`               | The access token checks of RFC 9068 §4                                                                              | Generated from fixed-seed throwaway Ed25519 keys                             |
| `dpop/proof.json`                     | The DPoP proof checks of RFC 9449 §4.3, nonces, replay and the key an access token is bound to                      | RFC 9449 Figures 2, 7 and 13, and fixed-seed throwaway Ed25519 keys          |
| `interaction/steps.json`              | Each sign-in step on the Interaction API and the FiPA endpoint                                                      | The Interaction API v1-rc.0 contract's step examples (#590, #591)            |
| `interaction/proof-of-work.json`      | The built-in proof of work of the `captcha` step: what it hashes, what it accepts                                   | The Interaction API v1-rc.0 contract's `captcha` step (#643, #1082)          |
| `pqc/parallel-hybrid-jws.json`        | The parallel hybrid JWS: Ed25519 or P-384 with a detached ML-DSA signature, and in `v1-rc.1` a detached SLH-DSA one | Signed by `libs/core/crypto` from fixed-seed throwaway keys (#740, #1247)    |
| `pqc/akp-jwk.json`                    | ML-DSA-44, -65 and -87 public keys as RFC 9964 `AKP` JWKs, and their thumbprints                                    | RFC 9964 Appendix A, and fixed-seed throwaway keys (#1200)                   |
| `pqc/composite-jws.json`              | Experimental: the composite ML-DSA JWS of `draft-ietf-jose-pq-composite-sigs-07`                                    | The draft's Appendix A.1, and fixed-seed throwaway keys (#1200)              |
| `resource/bearer-challenge.json`      | The 401 and 403 status and `WWW-Authenticate` value of a resource server's refusal                                  | RFC 6750 §3, RFC 9728 §5.1, MCP Authorization step-up (#597)                 |
| `resource/metadata.json`              | A resource server's RFC 9728 metadata document, its well-known path and URL                                         | RFC 9728 §2 and §3.1 (#597)                                                  |
| `resource/scope-check.json`           | The granted-scope check on an access token, step-up included                                                        | RFC 6750 §3.1, RFC 9068 §2.2.3 (#597)                                        |
| `resource/jwks-cache.json`            | The JWKS cache rule on a fake clock, and the `kid` deny-list                                                        | ADR-019 Decision 9 (#668); fixed-seed throwaway Ed25519 keys                 |
| `client/redirect-response.json`       | The `state`, `iss` and `nonce` checks on a redirect login's response                                                | RFC 6749 §4.1.2, RFC 9207 §2.4, OpenID Connect Core §3.1.3.7 (#597)          |
| `client/private-key-jwt.json`         | The claims and header of a `private_key_jwt` client assertion                                                       | RFC 7523 §3, RFC 10070 (#597)                                                |
| `client/token-exchange-request.json`  | The body of an RFC 8693 token exchange request                                                                      | RFC 8693 §2.1 (#597)                                                         |
| `client/id-token.json`                | The ID token checks at a redirect login's callback, `auth_time` against `max_age` included                          | OpenID Connect Core §3.1.3.7; fixed-seed throwaway Ed25519 keys (#598)       |
| `client/logout-token.json`            | The checks on a back-channel logout token                                                                           | Back-Channel Logout 1.0 §2.4, §2.6; fixed-seed throwaway Ed25519 keys (#676) |
| `client/dpop-proof.json`              | The DPoP proof a client builds for a request: header, claims, `ath`, `htu` and `nonce`                              | RFC 9449 §4.2; fixed-text throwaway P-256 and Ed25519 keys (#669)            |
| `first-party/challenge-request.json`  | Experimental: the request a first-party backend sends to the authorization challenge endpoint                       | ADR-017 Decisions 3, 7 and 13 (#717)                                         |
| `first-party/challenge-response.json` | Experimental: what each answer of that endpoint means to the backend, and the handle it keeps                       | ADR-017 Decisions 3 and 13 (#717)                                            |
| `first-party/end-user-ip.json`        | Experimental: the end user's address, from the backend's own connection and proxies                                 | ADR-017 Decisions 7 and 13 (#717)                                            |

The server's tests run `pkce/s256` in `libs/server/pkce`, `jwt/access-token` in `libs/server/jwt`,
`dpop/proof` in `libs/server/dpop`, `interaction/steps` in `libs/server/step-grammar`,
`interaction/proof-of-work` in `libs/server/sign-in-engine`, and `agent/act-chain` and
`agent/action-event` in `apps/auth-server`. The reference ceremony app's proof-of-work solver runs `interaction/proof-of-work`
too, in `libs/shared/interaction-client`.
`libs/shared/test-vectors` checks `webhooks/signature` against `node:crypto`, and the webhook signer
in `libs/server/keys` signs every case of it (#538).

Each SDK in `libs/sdk/` lists the families it runs in its `vectors/claims.json`, and runs them
through its adapter, `vectors/adapter.ts`: `@qauth-labs/resource-guard` runs `jwt/access-token`,
the four `resource/` files, `pqc/parallel-hybrid-jws`, and `dpop/proof` and `agent/act-chain` (#667); `@qauth-labs/node` runs `pkce/s256`, `client/redirect-response`,
`client/private-key-jwt` and `client/id-token` (#598), and `client/token-exchange-request` and
`client/logout-token` (#676), and the three `first-party/` files through its experimental
subpath (#717); `@qauth-labs/admin` runs `client/private-key-jwt` and
`client/dpop-proof` (#669). `libs/shared/test-vectors` also checks the three `client/` files of
#597 with readers written from their descriptions.
[SDKS.md](./SDKS.md)
says how an SDK runs the vectors, in any language, and which families each runs.

The `first-party/` files (#717) are experimental, outside the 1.0 promise until FiPA is an RFC
(ADR-018 §4). With the wire's JSON Schema, which `libs/server/step-grammar` generates from the step
grammar, they are the kit for a first-party backend in any language. `libs/server/step-grammar`
checks every request and answer in them against that schema, and `apps/auth-server` parses the
requests with the endpoint's own schema and checks that it accepts the addresses of
`first-party/end-user-ip`.

`pqc/parallel-hybrid-jws` is the test-vector appendix of the Internet-Draft
`draft-ayan-jose-parallel-hybrid-jws-00`, and the set the post-quantum library of ADR-018 §7 runs
too. `libs/server/jwt` runs it through `verifyHybrid`. `libs/shared/test-vectors` runs it through a
reader written from the file's description with `node:crypto` alone, so OpenSSL's ML-DSA-65 and
ML-DSA-87, not the `@noble/post-quantum` backends that signed the cases, check every ML-DSA
signature.
`libs/core/crypto-native` checks the cases that rest on the ML-DSA signature with the native backend
of the set the signed `pqc_alg` names, where that addon is built. Since #1198 the file holds
ML-DSA-87 cases beside the ML-DSA-65 ones, and a signed `pqc_alg` that contradicts its key's `alg` is
refused at the key step. The case `unsupported-pqc-alg`, whose unknown set was ML-DSA-87, was
removed, and `unsupported-pqc-alg-ml-dsa-44` replaces it. Since #1199 the unknown version of
`unassigned-pqc-ver` and `unassigned-pqc-ver-pqc-required` is one that is never assigned; the case
`unknown-pqc-ver`, whose `v1-rc.1` ADR-022 assigns to the carrier with the hash-based signature
(#1247), was removed. Since #1245 the classical half is Ed25519 (`EdDSA`) or ECDSA P-384 (`ES384`):
the `es384` cases are signed by a P-384 key whose private scalar is SHA-384 of a fixed label, and two
cases refuse a header `kid` that names a key of the other type than its `alg`. Since #1200 a case
refuses a signed `pqc_kid` that names another ML-DSA key of the set.

Since #1247 the file holds the carrier's `v1-rc.1` cases (ADR-022, the 2026-12-05 amendment): a
P-384 token with a detached ML-DSA signature and a detached SLH-DSA-SHA2-128f one (FIPS 205), named
by the signed `pqc_hbs_alg` and `pqc_hbs_kid`, the `require_pqc_hbs` policy, and a case for each
check that refuses the hash-based signature. The library's `node:crypto` backend signed them, so
OpenSSL is not the independent check of their SLH-DSA signatures: `libs/core/crypto` runs every case
through `verifyHybrid` a second time with that signature checked by `@noble/post-quantum`, and the
Go verifier checks it with CIRCL. Their input members are new, so the file names the format
`qauth-vectors/1-rc.1`. `@qauth-labs/resource-guard` runs every case since it checks the
hash-based signature (#1249), by reference once more with `@noble/post-quantum` verifying it, as on
a runtime whose `node:crypto` has no SLH-DSA.

`pqc/akp-jwk` (#1200) holds ML-DSA public keys as RFC 9964 `AKP` JWKs: a valid key of each parameter
set with its thumbprint, the three example keys of RFC 9964 Appendix A, and keys refused at each
check, a `priv` member, a `pub` of the wrong length or encoding (padded, or with unused bits set)
and an unknown `alg` among them. `libs/shared/test-vectors` checks it with OpenSSL, and
`libs/core/crypto-native` signs with the seed of each valid ML-DSA-65 and ML-DSA-87 key with the
native backend and verifies under its `pub`.

`pqc/composite-jws` (#1200) is experimental, outside the 1.0 promise until the draft is an RFC
(ADR-018 §3), and QAuth's server signs no composite. It holds the composite ML-DSA JWS of
`draft-ietf-jose-pq-composite-sigs-07`, the revision the
[spec pin log](../docs/spec-pin-log.md) records: a valid token of each of the draft's five JOSE
algorithms, the draft's own five examples from its Appendix A.1, and tokens refused at one step
each, such as one component's signature changed, the wrong label or an ECDSA signature as raw
`r || s`. `libs/shared/test-vectors` checks it with OpenSSL's ML-DSA, which takes the context string
a composite signs with. The native backend signs and verifies with the empty context only, so it
checks no composite case.

Every file under `pqc/` is cross-checked, every case, by an implementation that shares no code with
QAuth's: `tools/pqc-interop`, the independent verifier of #1201, in Go on its standard library
(`crypto/mldsa`, `crypto/ecdsa`, `crypto/ed25519`) and, for the SLH-DSA signature the standard
library lacks, the CIRCL module's `sign/slhdsa` (v1.6.5). Its `go test` reads each file with a reader
written from the file's `description`, and fails on a `pqc/` file it has no reader for. Each file's
`source` records which implementations check which of its cases, and where they run; each of their
tests fails when that record no longer names it. CI runs the OpenSSL readers, and `verifyHybrid` in
`libs/server/jwt`, on every change to a file. The Go verifier runs in the `pqc interop` workflow and
the native backend in the `crypto-native` workflow, where its addon is built. Both run on every
change to a file under `test-vectors/pqc/` or to its generator under
`libs/core/crypto/src/scripts/`, as well as on changes to their own code.

## The format

A file has exactly these members. Any other member makes it invalid.

| Member        | Meaning                                                                                                              |
| ------------- | -------------------------------------------------------------------------------------------------------------------- |
| `schema`      | The format version, `"qauth-vectors/1-rc.0"`, or `"qauth-vectors/1-rc.1"` (#1247).                                   |
| `id`          | The file's path under `test-vectors/` without `.json`, such as `"pkce/s256"`.                                        |
| `description` | What the cases test and what `input` and `expected` mean in this file. A reader implements the check from this text. |
| `source`      | Where the cases come from: a specification section, or the tool and version that generated them.                     |
| `cases`       | At least one case. A case has `id`, `input`, `expected` and, optionally, `notes`, and no other member.               |

A case `id` is lower-case and hyphenated, and unique within its file. `input` and `expected` are
JSON objects. A case is a pass when the result computed from `input` equals `expected`, member for
member.

Values follow three rules:

- **Bytes with no text form of their own are base64url without padding.**
- **A value with a text form defined by its specification stays in that form**: a compact JWS, a
  `whsec_` secret, a `webhook-signature` header, a PKCE challenge.
- **Every key is a throwaway test key**, made for its file and used nowhere else. A JWK says so in
  its `kid`, which starts with `throwaway-test-`; a symmetric JWK without a `kid` says so in its
  `k`, which decodes to text saying it is a throwaway test key. A webhook secret decodes to ASCII
  that says it is a throwaway test secret. The exceptions are public examples: the reference
  libraries' own example secret in `webhooks/signature.json`, and the example key of RFC 9449 inside
  the RFC's own proofs in `dpop/proof.json`, which has no `kid`. The example keys of RFC 9964
  Appendix A in `pqc/akp-jwk.json` and of the composite draft's Appendix A.1 in
  `pqc/composite-jws.json` carry a `throwaway-test-` `kid` like any other key: those documents
  print their private halves, so they protect nothing. Files hold public keys only, except
  in a case that tests the refusal of a private or symmetric key, whose proof carries a throwaway
  one in its header on purpose, and the client signing keys of `client/private-key-jwt.json` and
  the DPoP keys of `client/dpop-proof.json`, which a client signs with. No file holds a PEM block
  or a private key in bare base64 DER. The key scan of `test-vectors:validate` checks all of this,
  in JSON held in a string and in the header and payload of every compact JWS too.

## Reading the files from another language

A reader needs a JSON parser and the primitive under test, nothing else:

1. Read the file and refuse it unless `schema` is `"qauth-vectors/1-rc.0"` or, once the reader
   implements every check the file's description gives, `"qauth-vectors/1-rc.1"`.
2. For each case, compute a result from `input` the way the file's `description` says.
3. Compare the result with `expected` as JSON values, not as text, and report the case by its
   `id`.

An SDK runs the files through an adapter and a runner, the same way in every language;
[SDKS.md](./SDKS.md) describes both.

`examples/pkce-s256.mjs` does exactly this for `pkce/s256` with Node's standard library, and a unit
test runs it with the plain `node` binary:

```bash
node test-vectors/examples/pkce-s256.mjs
```

An SDK in another repository can vendor this directory at a pinned commit, for example as a git
subtree. To validate the files themselves without TypeScript, use any JSON Schema 2020-12 validator
with `schema/vector-file.schema.json`, and check the two rules JSON Schema cannot express: case ids
are unique, and every JWK `kid` starts with `throwaway-test-`.

## Versioning

- **Vectors are append-only.** Adding a case or a file is always allowed. A merged case's `input`
  and `expected` are never edited and its id is never reused. Its `notes` are prose that no check
  reads, and may be reworded.
- **Changing a case's expected result needs a new case id.** The old case is then wrong, so the same
  change removes it, and its id stays retired. An SDK pinned to an older commit keeps the old case
  and its old meaning.
- **A generated file follows its source's release candidate.** `interaction/steps.json` is written
  from the Interaction API contract's step examples and the step grammar's mappers, one case per
  step with the step's name as its id. Until QAuth 1.0.0 the contract is a release candidate, and
  the file is replaced whole whenever its source changes, so its cases may change under the same
  ids; the two rules above do not bind it yet. From 1.0.0 on its cases are fixed, and those rules
  apply to it as to every other file. The `contract-example` case of `interaction/proof-of-work.json`
  is the `captcha` step's example in the same contract, and follows it the same way.
- **An experimental file follows the draft it tests.** `pqc/composite-jws.json` is written at the
  revision of `draft-ietf-jose-pq-composite-sigs` the spec pin log records, and is outside the 1.0
  promise until the draft is an RFC. The two rules above bind it all the same: a later revision
  that changes a result adds cases under new ids and removes the old ones, and the
  `draft-07-example-*` ids name the revision their examples come from.
- **The format is a release candidate until QAuth 1.0.0**, `qauth-vectors/1-rc.<M>`, and nothing
  about it is promised yet. A breaking change before then raises `<M>` and comes with its own
  schema, so a format id never names two formats. The release that ships 1.0.0 drops the suffix,
  and `qauth-vectors/1` is the promise; after that a breaking change is `qauth-vectors/2`. This is
  the rule event type ids follow (ADR-018 §5).
- **`qauth-vectors/1-rc.1`** (#1247) has the members of `1-rc.0`, and its own JSON Schema,
  `schema/vector-file-1-rc.1.schema.json`. A file names it when its new cases carry input members
  that a reader of the file at `1-rc.0` does not know, so that reader refuses the file whole instead
  of reading the new cases by the old rules. `pqc/parallel-hybrid-jws` names it since its `v1-rc.1`
  cases, and `dpop/proof` since its requests may carry `jkt`, the thumbprint the access token is
  bound to (#667); every other file names `1-rc.0`.
- **A reader refuses a format id it does not know**, so a new member never arrives unannounced.

## Working on the files

```bash
pnpm exec nx run test-vectors:validate                          # check every file
pnpm exec nx run shared-test-vectors:schema-export --skip-nx-cache  # rewrite the JSON Schema
```

`validate` rejects a missing member, a wrong `schema` id, an unknown member, a duplicate case id, a
JWK not marked as a throwaway key, and an `id` that does not match the file's path. Its key scan
then rejects any key that is not a throwaway test key or a listed published example, wherever it
sits in a file, JSON held in a string and a compact JWS included, and any private key as PEM or bare
base64 DER. The `test-vectors` project's `test`
target depends on it, and CI's `coverage` job runs it on every pull request.

TypeScript tests read a file with `loadVectors(id)` from `@qauth-labs/shared-test-vectors`
(`libs/shared/test-vectors`), which validates it first. A test fails when a committed vector file is
loaded by no test and claimed by no SDK.

Five of the generated files have their generators in `generators/`. None runs at test time; run one
by hand after adding a case, and commit what it writes:

```bash
node test-vectors/generators/access-token.mjs
node test-vectors/generators/dpop-proof.mjs
node test-vectors/generators/jwks-cache.mjs
node test-vectors/generators/proof-of-work.mjs
node test-vectors/generators/webhooks-signature.mjs <path to the standardwebhooks@1.1.1 package>
```

`access-token.mjs`, `dpop-proof.mjs` and `jwks-cache.mjs` derive their keys from fixed seeds and
rewrite the committed files byte for byte; `dpop-proof.mjs` copies the RFC 9449 proofs from the RFC. `proof-of-work.mjs`
searches nonces from the same start on every run, so it rewrites its file byte for byte too.
`webhooks-signature.mjs` refuses any version of the reference library other than the pinned one;
its header says how to fetch it.

`interaction/steps.json` is written by the step grammar library instead, from the Interaction API
contract's step examples and its transport mappers, and a test there fails when the committed file
differs from what it writes:

```bash
pnpm exec nx run server-step-grammar:vectors-export
```

The three files under `pqc/` are written by `libs/core/crypto`: `parallel-hybrid-jws.json` with the
library's own signer, `akp-jwk.json` with its backends, and `composite-jws.json` with
`@noble/post-quantum` and `node:crypto`:

```bash
pnpm exec nx run core-crypto:vectors-export
```

ML-DSA, SLH-DSA and ECDSA signing are randomized, and each token's `iat` is the time it was signed, so no two
runs write the same bytes. Each script keeps every case already in its file, by id, and adds only
the cases the file lacks. Its keys come from fixed seeds, so the public keys stay the same. The
`draft-07-example-*` cases are copied from the draft's text, and the script refuses to write the
file without them; to add them to a file that lacks them, pass the draft:

```bash
rsync rsync.ietf.org::id-archive/draft-ietf-jose-pq-composite-sigs-07.txt .
pnpm exec nx run core-crypto:vectors-export -- --draft draft-ietf-jose-pq-composite-sigs-07.txt
```

To add a file: write `<area>/<name>.json` with an `id` of `<area>/<name>`, describe `input` and
`expected` in `description` precisely enough for another language, run `validate`, and load it with
`loadVectors` in the tests of the code it covers, or claim it in the SDK that runs it
([SDKS.md](./SDKS.md), "Adding a vector").
