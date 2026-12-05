/**
 * The one place `resource-guard` verifies an ML-DSA signature (#741).
 *
 * It calls a maintained implementation of FIPS 204 and holds no cryptography
 * of its own. Today that is `@noble/post-quantum`, the library QAuth's server
 * verifies ML-DSA with and generated the shared vectors with. The verify
 * half of QAuth's vendor-neutral post-quantum library (#1203, ADR-018 Answers
 * 7 and 8) replaces it here, and nothing outside this file changes.
 */

import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';

/** One ML-DSA parameter set: its sizes (FIPS 204, Table 2) and its verifier. */
interface MlDsaParameterSet {
  /** Length of a raw public key, in bytes. */
  readonly publicKeyBytes: number;
  /** Length of a signature, in bytes. */
  readonly signatureBytes: number;
  readonly verify: (signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array) => boolean;
}

/**
 * The parameter sets a hybrid token's signed `pqc_alg` may name, in their RFC
 * 9964 spelling: ML-DSA-65 (NIST category 3) and ML-DSA-87 (category 5, #1198).
 * A `pqc_alg` not listed here is refused (step 4 of the carrier).
 */
export const ML_DSA_PARAMETER_SETS: Readonly<Record<string, MlDsaParameterSet>> = Object.freeze({
  'ML-DSA-65': Object.freeze({
    publicKeyBytes: 1952,
    signatureBytes: 3309,
    verify: (signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array) =>
      ml_dsa65.verify(signature, message, publicKey),
  }),
  'ML-DSA-87': Object.freeze({
    publicKeyBytes: 2592,
    signatureBytes: 4627,
    verify: (signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array) =>
      ml_dsa87.verify(signature, message, publicKey),
  }),
});

/** An ML-DSA parameter set this guard verifies. */
export type MlDsaAlgorithm = 'ML-DSA-65' | 'ML-DSA-87';

/** Whether `value` names a parameter set of {@link ML_DSA_PARAMETER_SETS}. */
export function isMlDsaAlgorithm(value: unknown): value is MlDsaAlgorithm {
  return typeof value === 'string' && Object.hasOwn(ML_DSA_PARAMETER_SETS, value);
}

/**
 * Whether `signature` is a valid signature of `message` under `publicKey`, in
 * the parameter set `alg`: pure ML-DSA, with the empty context string, as the
 * parallel hybrid carrier signs (`urn:qauth:jws:parallel-hybrid:v1-rc.0`).
 *
 * Never throws: a key or signature of another length than the set's is a
 * signature that does not verify.
 */
export function verifyMlDsa(
  alg: MlDsaAlgorithm,
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array
): boolean {
  const set = ML_DSA_PARAMETER_SETS[alg];
  if (
    set === undefined ||
    publicKey.length !== set.publicKeyBytes ||
    signature.length !== set.signatureBytes
  ) {
    return false;
  }
  try {
    return set.verify(signature, message, publicKey);
  } catch {
    return false;
  }
}
