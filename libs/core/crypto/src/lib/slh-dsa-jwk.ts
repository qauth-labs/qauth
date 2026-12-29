import type { SlhDsaAlgorithm } from './algorithms';
import { getSignatureBackend } from './backend-registry';
import { decodeCanonicalBase64url } from './base64url';
import { CryptoVerificationError } from './errors';
import type { PqcBackendSelection } from './hybrid-signing';
import { PRIVATE_JWK_MEMBERS, SlhDsaKey } from './keys';

/**
 * SLH-DSA public keys as JWKs (#1247, ADR-022, the 2026-12-05 amendment): an
 * `AKP` key of RFC 9964's shape, `kty: "AKP"`, `alg: "SLH-DSA-SHA2-128f"` and
 * `pub`, the FIPS 205 public key `PK.seed || PK.root` (32 bytes, 43
 * base64url characters), as draft-ietf-cose-sphincs-plus defines it for its
 * sets. The members are those of `PQC_AKP_PUBLIC_JWK_MEMBERS`, the same as
 * an ML-DSA key's, in the same order.
 */

/** The public JWK of an SLH-DSA key, members in the order the JWKS uses. */
export type SlhDsaPublicJwk = {
  readonly kty: 'AKP';
  readonly pub: string;
  readonly use: 'sig';
  readonly alg: SlhDsaAlgorithm;
  readonly kid?: string;
};

/**
 * The AKP JWK of a public SLH-DSA key, for a JWKS.
 *
 * @param publicKey - A public key; a private key is refused, never published.
 * @param options.kid - The key id, when the key has one.
 * @throws Error when `publicKey` is not a public SLH-DSA key.
 */
export function exportPublicSlhDsaJwk(
  publicKey: SlhDsaKey,
  options: { readonly kid?: string } = {}
): SlhDsaPublicJwk {
  if (!(publicKey instanceof SlhDsaKey) || publicKey.kind !== 'public') {
    throw new Error('exportPublicSlhDsaJwk requires a public SLH-DSA key');
  }
  return {
    kty: 'AKP',
    pub: Buffer.from(publicKey.material()).toString('base64url'),
    use: 'sig',
    alg: publicKey.alg,
    ...(options.kid === undefined ? {} : { kid: options.kid }),
  };
}

/**
 * Import an SLH-DSA public key of `alg` from its AKP JWK, through the backend
 * the operator's allowlist resolves for `alg`.
 *
 * Refused: another `kty` or `alg`, a `use` other than `sig`, any private
 * member (`priv` and RFC 7518's), a `pub` that is not canonical base64url,
 * and a public key of the wrong length.
 *
 * @throws Error when `alg` is not enabled (`getSignatureBackend`)
 * @throws CryptoVerificationError (`invalid`) when the JWK is not such a key
 */
export function importPublicSlhDsaJwk(
  jwk: Readonly<Record<string, unknown>>,
  alg: SlhDsaAlgorithm,
  selection: PqcBackendSelection
): SlhDsaKey {
  const backend = getSignatureBackend(
    alg,
    selection.enabledSignatureAlgorithms
  );
  const refuse = (detail: string): never => {
    throw new CryptoVerificationError('invalid', { detail });
  };
  if (jwk['kty'] !== 'AKP') refuse(`an ${alg} key is an AKP JWK`);
  if (jwk['alg'] !== alg) refuse(`the JWK is not an ${alg} key`);
  if (jwk['use'] !== undefined && jwk['use'] !== 'sig')
    refuse('the JWK is not a signing key');
  for (const member of ['priv', 'oth', ...PRIVATE_JWK_MEMBERS]) {
    if (jwk[member] !== undefined)
      refuse(`a public JWK carries no '${member}'`);
  }
  const pub = jwk['pub'];
  if (typeof pub !== 'string') return refuse("the JWK has no 'pub'");
  decodeCanonicalBase64url(pub, "the JWK's pub");
  // The backend checks the public key's length.
  return backend.importKey(pub, 'public');
}
