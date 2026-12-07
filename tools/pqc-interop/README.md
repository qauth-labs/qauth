# pqc-interop — an independent check of QAuth's ML-DSA-65 output

QAuth signs hybrid access tokens with Ed25519 and, in parallel, ML-DSA-65
(ADR-005), and publishes the ML-DSA-65 public key in its JWKS as an RFC 9964
`AKP` key. Two backends make the ML-DSA-65 signatures: `@noble/post-quantum`
(TypeScript) and the native binding of `libs/core/crypto-native` (Rust over a C
library). They agree with each other, and QAuth's interop tests prove only
that: two implementations that shared one misreading of RFC 9964 would pass
them.

This program is the outside reader. It is item 1 of the pre-default-on
checklist of the post-quantum security review
(`docs/security/005-pqc-hybrid-signing-review.md` §8, #1201).

## Why Go's standard library

The verifier is written in Go on its standard library: `crypto/mldsa`
(FIPS 204, in the standard library since Go 1.27) for the ML-DSA-65 half and
`crypto/ed25519` for the classical half. It decodes the JWKS, the keys, the
token and the signatures itself. It shares no code with either QAuth backend:
it is another language, another implementation of FIPS 204 (the Go
cryptography team's).

The standard library has no SLH-DSA (FIPS 205). The hash-based signature of
the shared vectors' `v1-rc.1` cases (#1247) is checked with the CIRCL module's
`sign/slhdsa` (v1.6.5), which shares no code with OpenSSL, which
signs it, or with `@noble/post-quantum`. It is the module's one dependency;
`go.sum` pins it and the two `golang.org/x` modules it needs. The live check
reads no SLH-DSA yet: the server signs none before #1248.

## What it checks

`live` runs against a running server with hybrid signing on. From the
server's RFC 8414 metadata it finds the JWKS, the token endpoint and the
introspection endpoint, then:

1. **The JWKS.** Every `AKP` key must have exactly the shape QAuth publishes:
   `kty: "AKP"`, `alg: "ML-DSA-65"`, `pub` the unpadded base64url of the
   1952-byte raw public key, a `kid`, `use` absent or `"sig"` (not `null`, not
   empty), and no other member. A private member (`priv`, or `d` and the other
   RFC 7518 ones) on any key, two keys under one `kid`, or a set without an
   `AKP` key is refused.
2. **Two real tokens.** It issues two `client_credentials` tokens, introspects
   each for its detached ML-DSA-65 signature (`pqc_signature`), and requires
   both halves of each to verify: the Ed25519 signature with the `OKP` key the
   header's `kid` names, the ML-DSA-65 signature, with the empty context, over
   the JWS Signing Input with the `AKP` key the signed `pqc_kid` names. The
   header must carry `pqc_ver: "urn:qauth:jws:parallel-hybrid:v1-rc.0"` and
   `pqc_alg: "ML-DSA-65"`.
3. **The negative cases.** Each is signed with the server's own Ed25519 key, as
   an attacker who can forge the classical half would sign it, so only the
   ML-DSA-65 half can refuse it, and it must:
   - a tampered payload (the expiry pushed out a day);
   - the ML-DSA-65 signature of the other token;
   - a signed `pqc_kid` that names another ML-DSA-65 key in the set (a second
     key is added, as a set holds two during a rotation);
   - a signed `pqc_kid` that names the Ed25519 key;
   - a signed `pqc_kid` that names no published key;
   - the token as issued, against a copy of the set in which another key sits
     under its `pqc_kid` and the key that signed sits, first, under another
     `kid`: only resolution by `pqc_kid` refuses it.

   The key is the `-ed25519-key` file, and the forged tokens stay in memory.
   Run `live` only against a server started with a key made for the run, as
   CI does, never against a deployment: `verify` is for those.

4. **Shape changes.** The server's own JWKS, with its `AKP` entry changed, must
   be refused: without `pub`, with `priv`, with `alg: "ML-DSA-44"`, and with
   `pub` holding the key as a SubjectPublicKeyInfo rather than raw.

It prints one line a check and exits 0 when all hold, 1 when one fails and 2
when the arguments or inputs cannot be used.

`verify` checks a single token against a saved JWKS and introspection
response, for use against any deployment:

```console
go run . verify -jwks jwks.json -token token.txt -introspection introspection.json
```

## The shared vectors

`go test` also reads every file under `test-vectors/pqc/` (#1200) and runs
each case through a reader written from the file's `description`, in
`vectors.go`:

- `parallel-hybrid-jws.json`: the parallel hybrid JWS, Ed25519 (`crypto/ed25519`)
  or ECDSA P-384 (`crypto/ecdsa`) beside ML-DSA-65 or ML-DSA-87 and, in its
  `v1-rc.1` cases (#1247), SLH-DSA-SHA2-128f (CIRCL's `sign/slhdsa`);
- `akp-jwk.json`: ML-DSA-44, -65 and -87 public keys as RFC 9964 `AKP` JWKs,
  and the thumbprint of each valid one;
- `composite-jws.json`: the experimental composite JWS of
  `draft-ietf-jose-pq-composite-sigs-07`, ML-DSA with the algorithm's label as
  its context string beside ECDSA, as a DER `Ecdsa-Sig-Value`, or Ed25519.

Every case must come out as its `expected` member says, and every file's
`source` must record this check as a cross-check of every case. A file under
`test-vectors/pqc/` that has no reader here fails the test. Two more tests show
the readers really verify: a valid case with one bit of a signature flipped is
refused, and the `rfc9964-example-*` keys are the ones Go derives from the
all-zero seed, with the thumbprints RFC 9964 printed as their `kid`s.

## In CI

The `independent-verifier` job of the `pqc interop` workflow runs on changes to
the code that makes the keys, the signatures, the JWKS and the introspection
response. It also runs on every change to a file under `test-vectors/pqc/`. Its
first step runs `go vet` and `go test`, the shared vectors included. It then
builds the auth-server image, seeds the client in `clients.json`, and runs
`run-live.sh` twice against the image with hybrid signing on:

- `run-live.sh native`: the image as built. The boot log must name the native
  backend, with the binding's checksum verified.
- `run-live.sh typescript`: the binding removed before the boot, as on a host
  without one. The server must first refuse to start, with
  `MlDsaBackendBootError` naming `ML_DSA_BACKEND=typescript` (#1197). Booted
  again with that setting, its log must name the TypeScript backend.

After the verifier passes, each run reads the server's metrics: every ML-DSA-65
signature the server made must be counted under the run's backend in
`qauth_ml_dsa_signatures_total`, at least one, and none under the other, and
`qauth_ml_dsa_backend_info` must name the run's backend as the one that signs.

Both runs use the same keys, which the job generates and never keeps.
`run-live.sh` documents the variables it reads.

## Running it locally

With Go 1.27 or later:

```console
cd tools/pqc-interop
go vet ./... && go test ./...
go build -o pqc-interop .
```

The tests need no server: they run the reader and the whole `live` run
against a stand-in issuer made of Go's own keys, including one that signs with
a context string and one whose JWKS changes shape. `run-live.sh` then needs a
migrated database, a Redis and the auth-server image, as the job sets them up.
