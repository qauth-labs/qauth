import {
  CryptoVerificationError,
  isMlDsaAlgorithm,
  type JwsAlgorithm,
  type MlDsaKey,
  type SignatureAlgorithm,
  type VerifiedToken,
  verifyMlDsaJwsWithHeader,
  verifyWithHeader,
} from '@qauth-labs/core-crypto';

import type { KeyLike } from '../types/key-management';

/**
 * A key a token of this server is verified with: a classical public key, or
 * the public key of a plain ML-DSA token (#1241, RFC 9964), which is signed by
 * one ML-DSA key alone and carries no classical signature.
 */
export type TokenVerificationKey = KeyLike | MlDsaKey;

/** Whether `key` is an ML-DSA key: an {@link MlDsaKey} carries its parameter set as `alg`. */
export function isMlDsaVerificationKey(
  key: TokenVerificationKey
): key is MlDsaKey {
  return isMlDsaAlgorithm((key as { readonly alg?: unknown }).alg);
}

/** What {@link verifyTokenWithKey} checks besides the signature. */
export interface TokenKeyVerifyOptions {
  /** The classical algorithms a classical key may verify under. */
  readonly algorithms: readonly JwsAlgorithm[];
  readonly issuer?: string;
  readonly audience?: string | string[];
  /**
   * `SIGNING_ALGORITHM_MODE`'s algorithms (`cryptoEnv.enabledSignatureAlgorithms`),
   * which gate the ML-DSA backends (#248 F7/F11). Without them no ML-DSA key
   * verifies anything.
   */
  readonly enabledSignatureAlgorithms?: readonly SignatureAlgorithm[];
}

/**
 * Verify `token` with `key`: through jose under `algorithms` for a classical
 * key, or as a plain ML-DSA JWS of the key's own parameter set, through the
 * backend the operator's allowlist resolves, for an ML-DSA key. Either way
 * the signature first, then `iss`, `aud`, `nbf` and `exp`, so an `expired`
 * failure means the signature and the issuer passed.
 *
 * @throws CryptoVerificationError (`expired` or `invalid`)
 */
export async function verifyTokenWithKey(
  token: string,
  key: TokenVerificationKey,
  options: TokenKeyVerifyOptions
): Promise<VerifiedToken> {
  const claimOptions = {
    ...(options.issuer !== undefined ? { issuer: options.issuer } : {}),
    ...(options.audience !== undefined ? { audience: options.audience } : {}),
  };
  if (!isMlDsaVerificationKey(key)) {
    return verifyWithHeader(token, key, {
      algorithms: [...options.algorithms],
      ...claimOptions,
    });
  }
  if (
    options.enabledSignatureAlgorithms === undefined ||
    !options.enabledSignatureAlgorithms.includes(key.alg)
  ) {
    throw new CryptoVerificationError('invalid', {
      detail: `${key.alg} verification is not enabled on this server`,
    });
  }
  return verifyMlDsaJwsWithHeader(token, key, {
    ...claimOptions,
    enabledSignatureAlgorithms: options.enabledSignatureAlgorithms,
  });
}
