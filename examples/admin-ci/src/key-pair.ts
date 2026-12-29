/**
 * The service account's key pair, made where the job runs: the private JWK
 * stays with the job, and QAuth gets only the public JWK Set
 * (`service-accounts create --jwks <file>`). EC P-256 with ES256, the
 * default the service-accounts guide names.
 */
import { randomBytes } from 'node:crypto';

export interface ServiceAccountKeyPair {
  /** The private JWK the job signs its client assertions with. Keep it secret. */
  readonly privateJwk: JsonWebKey & {
    readonly kid: string;
    readonly alg: string;
  };
  /** The public JWK Set to give QAuth. */
  readonly publicJwks: {
    readonly keys: readonly (JsonWebKey & { readonly kid: string })[];
  };
}

export async function makeKeyPair(): Promise<ServiceAccountKeyPair> {
  const { publicKey, privateKey } = (await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  )) as CryptoKeyPair;
  const kid = randomBytes(8).toString('hex');
  const { kty, crv, x, y, d } = await crypto.subtle.exportKey(
    'jwk',
    privateKey
  );
  const exportedPublic = await crypto.subtle.exportKey('jwk', publicKey);
  return {
    privateJwk: { kty, crv, x, y, d, kid, alg: 'ES256' },
    publicJwks: {
      keys: [
        {
          kty: exportedPublic.kty,
          crv: exportedPublic.crv,
          x: exportedPublic.x,
          y: exportedPublic.y,
          kid,
          alg: 'ES256',
          use: 'sig',
        },
      ],
    },
  };
}
