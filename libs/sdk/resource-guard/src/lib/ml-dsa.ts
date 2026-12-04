/**
 * The one place `resource-guard` verifies an ML-DSA signature (#741).
 *
 * It calls a maintained implementation of FIPS 204 and holds no cryptography
 * of its own. Today that is `@noble/post-quantum`, the library QAuth's server
 * verifies ML-DSA-65 with and generated the shared vectors with. The verify
 * half of QAuth's vendor-neutral post-quantum library (#1203, ADR-018 Answers
 * 7 and 8) replaces it here, and nothing outside this file changes.
 */

import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';

/** Length of a raw ML-DSA-65 public key, in bytes (FIPS 204, Table 2). */
export const ML_DSA_65_PUBLIC_KEY_BYTES = 1952;

/** Length of an ML-DSA-65 signature, in bytes (FIPS 204, Table 2). */
export const ML_DSA_65_SIGNATURE_BYTES = 3309;

/**
 * Whether `signature` is a valid ML-DSA-65 signature of `message` under
 * `publicKey`: pure ML-DSA, with the empty context string, as the parallel
 * hybrid carrier signs (`urn:qauth:jws:parallel-hybrid:v1-rc.0`).
 *
 * Never throws: a key or signature of the wrong length is a signature that
 * does not verify.
 */
export function verifyMlDsa65(
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array
): boolean {
  if (
    publicKey.length !== ML_DSA_65_PUBLIC_KEY_BYTES ||
    signature.length !== ML_DSA_65_SIGNATURE_BYTES
  ) {
    return false;
  }
  try {
    return ml_dsa65.verify(signature, message, publicKey);
  } catch {
    return false;
  }
}
