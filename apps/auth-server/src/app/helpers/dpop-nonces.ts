import {
  createHmacDpopNonceSource,
  type DpopNonceSource,
} from '@qauth-labs/fastify-plugin-dpop';

import {
  type CookieDerivedKeyHolder,
  cookieDerivedKeyRing,
} from './cookie-derived-keys';

/**
 * What a realm's DPoP nonce key is derived for (#716): one of the labels the
 * signer derives a key from the realm's cookie secret for
 * (`COOKIE_DERIVED_KEY_LABELS`).
 */
export const DPOP_NONCE_HMAC_LABEL =
  'urn:qauth:key-use:dpop-nonce-hmac:v1-rc.0';

/**
 * The DPoP nonces of one realm (RFC 9449 §8; ADR-017 phase F3, issue #716).
 *
 * Each realm is an authorization server of its own, so each has its own
 * nonces: an HMAC of the 60-second period under a key the signer derives from
 * the realm's cookie key (`cookie-derived-keys.ts`), as the failure ladder's
 * digests are. The nonces need no secret of their own and no store, and every
 * process of the realm accepts the nonces another handed out.
 *
 * A rotation of the cookie key changes the nonces. A client that holds an
 * older one is answered `use_dpop_nonce` with a new one, as when it expired;
 * for the minute in which processes may still hold the old key, one may
 * refuse another's nonce the same way.
 *
 * A signer that cannot answer throws: no nonce is accepted unchecked.
 */
export function realmDpopNonces(
  fastify: CookieDerivedKeyHolder,
  realmId: string
): DpopNonceSource {
  const source = async () => {
    const secret = await cookieDerivedKeyRing(fastify).derivedKey(
      realmId,
      DPOP_NONCE_HMAC_LABEL
    );
    try {
      // The source keeps a copy of the key for this one call.
      return createHmacDpopNonceSource({ secret });
    } finally {
      secret.fill(0);
    }
  };
  return {
    current: async () => (await source()).current(),
    accepts: async (nonce) => (await source()).accepts(nonce),
  };
}
