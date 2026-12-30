/**
 * The one place `resource-guard` verifies an SLH-DSA signature (#1249): the
 * hash-based second signature of a hybrid token (ADR-022, the 2026-12-05
 * amendment), as `ml-dsa.ts` holds the ML-DSA one.
 *
 * It calls a maintained implementation of FIPS 205 and holds no cryptography
 * of its own: `node:crypto` (OpenSSL) when the runtime has SLH-DSA, as
 * Node.js 26 does, and `@noble/post-quantum` otherwise, the library QAuth's
 * vectors are cross-checked with. The guard supports Node.js 22, whose
 * `node:crypto` has none, so the choice is made by what the runtime can do,
 * not by its version: about 3 ms a verification with OpenSSL against about
 * 23 ms with `@noble/post-quantum`, once per token (the guard keeps the
 * outcome). Both verify pure SLH-DSA, `slh_verify` (FIPS 205 §10.3), with the
 * empty context string, never HashSLH-DSA.
 *
 * `node:crypto` is reached through `process.getBuiltinModule` (Node.js 22.3
 * and later), never imported, so the guard still loads on a runtime without
 * it and verifies with `@noble/post-quantum` there.
 */

import { slh_dsa_sha2_128f } from '@noble/post-quantum/slh-dsa.js';
import { base64url } from 'jose';

/** One SLH-DSA parameter set: its sizes (FIPS 205, Table 2) and its `@noble/post-quantum` verifier. */
interface SlhDsaParameterSet {
  /** Length of a raw public key, `PK.seed || PK.root`, in bytes. */
  readonly publicKeyBytes: number;
  /** Length of a signature, in bytes. */
  readonly signatureBytes: number;
  readonly verify: (
    signature: Uint8Array,
    message: Uint8Array,
    publicKey: Uint8Array
  ) => boolean;
}

/**
 * The parameter sets a hybrid token's signed `pqc_hbs_alg` may name, in the
 * spelling of draft-ietf-cose-sphincs-plus: SLH-DSA-SHA2-128f, the one ADR-022
 * chose. A `pqc_hbs_alg` not listed here is refused.
 */
export const SLH_DSA_PARAMETER_SETS: Readonly<
  Record<SlhDsaAlgorithm, SlhDsaParameterSet>
> = Object.freeze({
  'SLH-DSA-SHA2-128f': Object.freeze({
    publicKeyBytes: 32,
    signatureBytes: 17088,
    verify: (
      signature: Uint8Array,
      message: Uint8Array,
      publicKey: Uint8Array
    ) => slh_dsa_sha2_128f.verify(signature, message, publicKey),
  }),
});

/** A parameter set a hybrid token's `pqc_hbs_alg` may name. */
export type SlhDsaAlgorithm = 'SLH-DSA-SHA2-128f';

/** Whether `value` names a parameter set of {@link SLH_DSA_PARAMETER_SETS}. */
export function isSlhDsaAlgorithm(value: unknown): value is SlhDsaAlgorithm {
  return (
    typeof value === 'string' && Object.hasOwn(SLH_DSA_PARAMETER_SETS, value)
  );
}

/**
 * Whether a JWK's `alg` names an SLH-DSA algorithm, of any parameter set, as
 * draft-ietf-cose-sphincs-plus spells them. An issuer that publishes such a
 * key signs with it, whichever set it is, so the guard requires the
 * hash-based signature (ADR-022, the 2026-12-05 amendment).
 */
export function namesSlhDsaAlgorithm(alg: unknown): boolean {
  return typeof alg === 'string' && alg.startsWith('SLH-DSA-');
}

/** Which implementation verifies an SLH-DSA signature in this runtime. */
export type SlhDsaVerifier = 'node:crypto' | '@noble/post-quantum';

type NodeCrypto = typeof import('node:crypto');

/**
 * The public key read once to learn whether `node:crypto` has SLH-DSA: 32
 * zero bytes, which every SLH-DSA-SHA2-128f implementation reads as a key.
 */
const PROBE_PUBLIC_KEY = 'A'.repeat(43);

/** What the probe found, by `node:crypto` module: one probe per module, not per call. */
const probed = new WeakMap<object, boolean>();

/** `node:crypto`, when the runtime is Node.js with `process.getBuiltinModule`; `undefined` elsewhere. */
function builtinCrypto(): NodeCrypto | undefined {
  const runtime = (
    globalThis as { process?: { getBuiltinModule?: (id: string) => unknown } }
  ).process;
  if (typeof runtime?.getBuiltinModule !== 'function') {
    return undefined;
  }
  try {
    const crypto = runtime.getBuiltinModule('node:crypto');
    return typeof crypto === 'object' && crypto !== null
      ? (crypto as NodeCrypto)
      : undefined;
  } catch {
    return undefined;
  }
}

/** `node:crypto` when it reads an SLH-DSA-SHA2-128f public key, else `undefined`. */
function cryptoWithSlhDsa(): NodeCrypto | undefined {
  const crypto = builtinCrypto();
  if (crypto === undefined) {
    return undefined;
  }
  let supported = probed.get(crypto);
  if (supported === undefined) {
    try {
      crypto.createPublicKey(nodeJwk('SLH-DSA-SHA2-128f', PROBE_PUBLIC_KEY));
      supported = true;
    } catch {
      supported = false;
    }
    probed.set(crypto, supported);
  }
  return supported ? crypto : undefined;
}

/** The `createPublicKey` input of a public SLH-DSA key: an `AKP` JWK, the form Node.js reads for it. */
function nodeJwk(
  alg: SlhDsaAlgorithm,
  pub: string
): Parameters<NodeCrypto['createPublicKey']>[0] {
  return {
    key: { kty: 'AKP', alg, pub },
    format: 'jwk',
  } as unknown as Parameters<NodeCrypto['createPublicKey']>[0];
}

/** The implementation {@link verifySlhDsa} uses in this runtime, now. */
export function slhDsaVerifier(): SlhDsaVerifier {
  return cryptoWithSlhDsa() === undefined
    ? '@noble/post-quantum'
    : 'node:crypto';
}

/**
 * Whether `signature` is a valid signature of `message` under `publicKey`, in
 * the parameter set `alg`: pure SLH-DSA with the empty context string, as the
 * parallel hybrid carrier `urn:qauth:jws:parallel-hybrid:v1-rc.1` signs.
 *
 * Never throws: a key or signature of another length than the set's, or one
 * the implementation cannot read, is a signature that does not verify.
 */
export function verifySlhDsa(
  alg: SlhDsaAlgorithm,
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array
): boolean {
  const set = SLH_DSA_PARAMETER_SETS[alg];
  if (
    set === undefined ||
    publicKey.length !== set.publicKeyBytes ||
    signature.length !== set.signatureBytes
  ) {
    return false;
  }
  try {
    const crypto = cryptoWithSlhDsa();
    if (crypto !== undefined) {
      const key = crypto.createPublicKey(
        nodeJwk(alg, base64url.encode(publicKey))
      );
      return crypto.verify(null, message, key, signature);
    }
    return set.verify(signature, message, publicKey);
  } catch {
    return false;
  }
}
