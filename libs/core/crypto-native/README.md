# @qauth-labs/crypto-native

Native ML-DSA-44, ML-DSA-65 and ML-DSA-87 (FIPS 204) signing backends over [`aws-lc-rs`](https://crates.io/crates/aws-lc-rs),
implementing the same `SignatureBackend` interface as the pure-TS
`@noble/post-quantum` backends in `@qauth-labs/core-crypto` (ADR-005, #244;
ML-DSA-87 since #1198; ML-DSA-44, which signs plain ML-DSA tokens only, since
#1241). Every set uses one API of the crate:
`PqdsaKeyPair::from_seed` with `ML_DSA_44_SIGNING`, `ML_DSA_65_SIGNING` or
`ML_DSA_87_SIGNING`, `PqdsaKeyPair::sign`, and `UnparsedPublicKey::new` with
`ML_DSA_44`, `ML_DSA_65` or `ML_DSA_87`. `NATIVE_ML_DSA_BACKENDS` holds one
backend per set.

Byte-for-byte interoperable with the noble backend: both key off the same
32-byte seed, so keys, exports, and signatures cross-verify. Swapping backends
requires **zero** consumer changes.

## Build

Requires a Rust toolchain (pinned by `rust-toolchain.toml`) and a C compiler
(aws-lc builds from source):

```bash
pnpm nx run crypto-native:build-native
```

This runs `scripts/build-addon.mjs`, the binding's one build recipe: the CI
matrix and the auth-server image run the same script. It produces a
platform-specific `qauth-crypto-native.<platform>.node` (gitignored) **and its
`.node.sha256` sidecar**, and nothing else in the package directory. Add
`--reproducible=require` to rebuild into another target directory and fail
unless the two are byte-identical; `scripts/smoke-addon.mjs <file>` loads a
build and checks its keys and signatures against OpenSSL.

`pnpm nx run crypto-native:lint-native` checks the Rust code as the `lint` job
of the crypto-native workflow does: `cargo fmt --check`, then `cargo clippy`
with every warning an error. `Cargo.toml` forbids unsafe code in the crate.

The binding loads on first use, never at import: `nativeAddonStatus()` says
whether it loaded (and its SHA-256), is absent on this host, or was refused.
When no binding is built for a host, `isNativeAddonAvailable()` returns `false`.
The auth server then keeps the noble backend only in a process that does not
sign ML-DSA-65; one that signs refuses to start unless `ML_DSA_BACKEND=typescript`
allows it (see At boot below).

## Platforms (#1196)

| target            | built on                        | determinism probe   |
| ----------------- | ------------------------------- | ------------------- |
| `linux-x64-gnu`   | the auth-server image, amd64    | required            |
| `linux-arm64-gnu` | the auth-server image, arm64    | required            |
| `darwin-arm64`    | macOS 15 (Apple silicon) runner | reported, not gated |
| `win32-x64-msvc`  | Windows runner                  | reported, not gated |

QAuth does not support Intel macOS (`darwin-x64`), and no binding is built for
it. None is built for musl (Alpine) either, since the auth-server image left
Alpine for Debian 13 (#1550); the build script still works on a musl host, and
the loader finds what it builds there. A host with no binding for its platform
finds none: there, a process that only verifies keeps the TypeScript backend,
and one that signs ML-DSA-65 starts only with `ML_DSA_BACKEND=typescript`.

The Linux bindings are built through the auth-server image's builder stage
(`docker build --target native-binding`), so the attested bytes come from the
same base image, toolchain and recipe as the image's own binding. The image
builds its own binding in that stage for its platform, ships it beside its
sidecar, and the server checks one against the other before loading it.

On macOS and Windows the probe still runs and its result is written to the
run's summary, but a difference does not fail the leg. Those builds are not
shown reproducible yet (the MSVC linker, for one, stamps the link time and the
PDB path into a binary unless it is passed `/Brepro`), and no QAuth deployment
runs on those platforms. Each run's summary records whether their rebuild
matched; the Linux targets, which the image and servers run, must match. On
the first run of this matrix (2026-12-05), which built four Linux targets, two
of them for musl, all four reproduced byte for byte, and the `darwin-arm64` and
`win32-x64-msvc` rebuilds did not.

## At boot (#1196, #1197)

The auth server runs `bootMlDsaBackend` (`@qauth-labs/fastify-plugin-signer`)
before anything imports a key. A binding that loads is registered as the
ML-DSA-65 backend, and the boot log says `ML-DSA-65 backend: native` with the
binding's file name, SHA-256 and `integrity` (`verified`, or `unverified` under
`permissive`). Without a binding the log says `ML-DSA-65 backend: typescript`
and names the files looked for. A binding that is present and refused (a
checksum mismatch, a missing sidecar under `enforce`, a failed load) stops the
boot, whether or not ML-DSA-65 is enabled.

A process that signs ML-DSA-65 (it holds the `signer` role and
`SIGNING_ALGORITHM_MODE` enables ML-DSA-65) refuses to start without a binding,
unless `ML_DSA_BACKEND=typescript` allows the `@noble/post-quantum` backend,
which it then signs with and warns about. A process that only verifies keeps
that backend without the setting. The registered backend counts its
signatures, which the auth server's metrics report by backend
(`qauth_ml_dsa_signatures_total`), beside the backend in use
(`qauth_ml_dsa_backend_info`).

## What the pinned crate compiles (#1197)

`aws-lc-sys` 0.46.0, which `aws-lc-rs` 1.18.2 pulls in (`Cargo.lock`), carries
AWS-LC 5.11.0 (`include/openssl/base.h`). Read from the crate's own sources
(SHA-256 `f1622d8446a2d4b2ce0c7eefc73dd43a99779028d5ee5c2dd8073a658ba8a2bc`, the
lockfile's checksum), on 2026-12-05:

- `crypto/fipsmodule/ml_dsa/ml_dsa.c` builds ML-DSA-44, -65 and -87 from
  `mldsa/mldsa_native_bcm.c`, the single-file build of `mldsa-native`. The
  upstream import record (`crypto/fipsmodule/ml_dsa/META.yml` at AWS-LC
  `v5.11.0`) names `mldsa-native` `v2.0.0`, commit `834a90d5`, imported on
  2026-08-17; the crate's `sign.c` and `poly.c` are byte for byte that
  commit's `mldsa/src/sign.c` and `mldsa/src/poly.c`.
- The arithmetic backend is `mldsa-native`'s assembly where the target has it:
  the Linux and macOS builds compile the AVX2 (x86_64) and Neon (AArch64)
  files under `mldsa/native/` (`builder/cc_builder/linux_x86_64.rs`,
  `linux_aarch64.rs`, `apple_aarch64.rs`), which `mldsa_native_backend.h`
  selects; x86_64 uses them only on a CPU with AVX2, checked at run time. The
  Windows build and x86_64 without AVX2 run the C code.
- Keccak (SHA-3 and SHAKE) is AWS-LC's own, through `fips202_glue.h`, not
  `mldsa-native`'s.

So the pin already compiles the `mldsa-native` import, and it stays where it
is. [ADR-005](../../../docs/adr/005-pqc-hybrid-signing.md) records what is
machine-checked about it.

## Supply chain (#277, finding F4)

A host that registers the addon `dlopen`s it on the signing path, so its bytes
are part of the trust base. The auth server registers it at boot when it loads
(see above). Four controls back that:

1. **Reproducible build from pinned source.** `rust-toolchain.toml` pins the
   exact compiler (never floating `stable`); `scripts/build-addon.mjs` sets
   `CARGO_INCREMENTAL=0`, remaps the repository and cargo home paths out of the
   binary (`--remap-path-prefix`), exports `SOURCE_DATE_EPOCH` (the commit's
   time) for the aws-lc-sys C sub-build, and builds aws-lc from the locked
   crate's sources, never from a copy installed on the host
   (`AWS_LC_SYS_USE_SYSTEM=0`). On Linux it names the C code's hardening flags
   (stack protection, checked libc calls), which Debian's gcc leaves off by
   default, and fails when the binding comes out without them. CI rebuilds every target into a
   differently-located target directory; on Linux it fails unless the two are
   byte-identical (see Platforms).

   The napi CLI has **no cargo passthrough** — a trailing `-- --locked` is
   silently dropped — so the lockfile is enforced _around_ the build:
   `cargo fetch --locked` first, `CARGO_NET_OFFLINE=true` during, and
   `git diff --exit-code Cargo.lock` after.

2. **Checksum + provenance.** Every CI artifact ships a `sha256sum`-format
   sidecar plus an `actions/attest-build-provenance` (SLSA) attestation, on
   every run other than a pull request, release tags (`v*`) included. Verify a
   downloaded artifact from outside the build, pinned to this workflow and,
   for a release, to its tag:

   ```bash
   gh run download <run id> --repo qauth-labs/qauth --name crypto-native-linux-x64-gnu
   gh attestation verify qauth-crypto-native.linux-x64-gnu.node \
     --repo qauth-labs/qauth \
     --signer-workflow qauth-labs/qauth/.github/workflows/crypto-native.yml \
     --source-ref refs/tags/v<version> \
     --deny-self-hosted-runners
   ```

3. **Load-time integrity verification.** `src/addon-integrity.ts` hashes the
   `.node` and checks it against the sidecar **before** `require()` — after
   `dlopen` there is nothing left to enforce. Policy comes from
   `QAUTH_NATIVE_ADDON_INTEGRITY`:

   | value                 | missing sidecar    | mismatching sidecar |
   | --------------------- | ------------------ | ------------------- |
   | `enforce` _(default)_ | refuse to load     | refuse to load      |
   | `permissive`          | load + warn loudly | refuse to load      |

   A mismatch is **never** tolerated, in any mode. An unrecognised value is a
   loud error, so a typo cannot silently disable the check.

4. **Rust supply-chain gates.** `pnpm nx run crypto-native:audit-native` runs
   `cargo audit` plus `cargo deny check advisories bans licenses sources` over
   the crate _and its build-time surface_ (`cc`, `cmake`, `pkg-config` execute
   arbitrary code on the builder). `deny.toml` bans re-introducing `bindgen`
   (aws-lc-sys 0.46.0 ships pregenerated bindings) and any second C crypto stack.

### Bumping `aws-lc-rs`

`aws-lc-rs` must stay **exact-pinned** (`version = "=x.y.z"`) — CI fails a
requirement that loosens to a caret range. Any bump re-runs, in
`.github/workflows/crypto-native.yml`: pin/lockfile hygiene → `cargo audit` +
`cargo deny` → reproducible build + determinism probe → the **noble↔native
cross-verification suite against the freshly built addon**. That last gate runs
with `QAUTH_REQUIRE_NATIVE_ADDON=1`, which fails the suite if the addon did not
load integrity-verified — the interop suites `describe.skip` themselves when the
addon is absent and would otherwise pass vacuously.

## Still deferred

A published npm optional-dependency channel; the binding reaches users only
inside the auth-server image. Byte-for-byte determinism is enforced only on
Linux (see Platforms). The image's binding is built in the image build, not
taken from the attested CI artifact: both come from the same recipe and commit
time, so their digests can be compared, but the server checks the binding
against its sidecar only, never against the attestation.

## Benchmark (this host, local build)

Native aws-lc-rs is roughly **30–40× faster** than the pure-TS backend:

| op              | pure-TS (@noble) | native (aws-lc-rs) |
| --------------- | ---------------- | ------------------ |
| generateKeyPair | ~535 ops/s       | ~20,000 ops/s      |
| sign            | ~243 ops/s       | ~7,100 ops/s       |
| verify          | ~1,100 ops/s     | ~29,700 ops/s      |

Run `npx tsx libs/core/crypto-native/src/bench.ts` (after building the addon).
