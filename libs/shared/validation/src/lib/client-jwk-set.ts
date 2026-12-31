import { z } from 'zod';

import { publicJwkProblem } from './public-jwk';

/**
 * The bar a client's PUBLIC key set clears, RFC 7591 §2 `jwks` (#384): the
 * key set a Client ID Metadata Document, a registration or the seed manifest
 * gives a client that authenticates with `private_key_jwt`. Moved here from
 * the auth server (#604) so the CIMD validator of the developer portal and the
 * CLI judges a document's key set by the rule the authorization path applies.
 */

/** Maximum number of keys accepted in a client JWK Set. Matches the seed-manifest cap. */
export const CLIENT_JWKS_MAX_KEYS = 20;

/**
 * Maximum number of members in one client JWK. RFC 7517/7518 register about
 * twenty; this leaves room for extensions and bounds the object.
 */
export const CLIENT_JWK_MAX_MEMBERS = 32;

/**
 * Maximum length of a JWK member name. The names RFC 7517/7518 register are
 * short ASCII tokens (`key_ops`, `x5t#S256`); a long one is only a cost to
 * every piece of code that walks the key set (ANT-2026-AF8IKIPI).
 */
const CLIENT_JWK_MEMBER_NAME_MAX_LENGTH = 64;

/** Maximum accepted `jwks_uri` length, in characters. */
export const CLIENT_JWKS_URI_MAX_LENGTH = 2048;

/**
 * A single client JWK. Permissive about the parameters it carries (RFC 7517
 * leaves the set open) and strict about what matters:
 *
 *   - a `kty` must be present, so key selection is never left ambiguous;
 *   - the members a verifier reads — the ones `jose` selects a key by and
 *     imports it from: `kty`, `kid`, `alg`, `use`, `key_ops`, `crv`, `x`, `y`,
 *     `n`, `e` — are typed and length-capped, and ONLY those are kept. Other
 *     public members are accepted (RFC 7517 §4) but dropped, so they never
 *     reach `jose`: WebCrypto's `importKey` converts the members it knows
 *     (`pub`, and the private ones refused below) with `String()` whatever
 *     their type, synchronously, and `String()` of a deeply nested array costs
 *     as much as the nesting is deep (ANT-2026-IY5YYLQR). The set is the one
 *     `id-jag-issuer-keys.ts` keeps for issuer keys, plus `key_ops`, which
 *     `jose` selects by;
 *   - no PRIVATE member may be present (`PRIVATE_JWK_MEMBERS` in
 *     `@qauth-labs/shared-validation`, the seed manifest's rule, #935): the
 *     private part of an EC, OKP or RSA key, the RSA primes and CRT values
 *     (`p`, `q`, `dp`, `dq`, `qi`, `oth`, with or without `d`), an ML-DSA
 *     `priv` or a symmetric `k` rejects the whole set. Such a key is refused,
 *     not stripped and trusted: whoever published it has exposed its private
 *     half, so the refusal names the members and says the key must be
 *     rotated, for the operator to pass on. The member is matched by name
 *     only, so its value is never converted;
 *   - a key of a known type must carry the public members it needs (EC
 *     `crv`/`x`/`y`, OKP `crv`/`x`, RSA `n`/`e`), the seed manifest's rule
 *     too: without them `jose` would refuse every assertion later for a reason
 *     nobody reads. The seed manifest applies both rules at provisioning time;
 *     this is the defence-in-depth re-check on read that the schema column
 *     asks for.
 *   - `kty: 'oct'` is rejected. A symmetric key can only be used with a MAC
 *     algorithm, and none of those are in the permitted assertion algorithm
 *     list — rejecting it here states that intent instead of relying on `jose`
 *     to fail later for a reason nobody reads.
 *   - member names are bounded in number and length.
 */
const clientJwkSchema = z
  .looseObject({
    kty: z.string().min(1).max(16),
    kid: z.string().min(1).max(256).optional(),
    alg: z.string().min(1).max(32).optional(),
    use: z.string().min(1).max(16).optional(),
    // RFC 7517 §4.3 registers eight operations and forbids duplicates.
    key_ops: z.array(z.string().min(1).max(32)).max(8).optional(),
    crv: z.string().min(1).max(32).optional(),
    x: z.string().min(1).max(2048).optional(),
    y: z.string().min(1).max(2048).optional(),
    n: z.string().min(1).max(8192).optional(),
    e: z.string().min(1).max(64).optional(),
  })
  .refine(
    (jwk) => {
      const names = Object.keys(jwk);
      return (
        names.length <= CLIENT_JWK_MAX_MEMBERS &&
        names.every((name) => name.length <= CLIENT_JWK_MEMBER_NAME_MAX_LENGTH)
      );
    },
    { message: 'jwks member names are bounded in number and length' }
  )
  .superRefine((jwk, ctx) => {
    const problem = publicJwkProblem(jwk);
    if (problem === undefined) return;
    ctx.addIssue({
      code: 'custom',
      message:
        problem.kind === 'private'
          ? `${problem.message}: the key's private half is published, so the client must rotate it`
          : problem.message,
    });
  })
  .refine((jwk) => jwk.kty !== 'oct', {
    message: 'jwks must not contain symmetric ("oct") keys',
  })
  .transform((jwk) => ({
    kty: jwk.kty,
    ...(jwk.kid !== undefined ? { kid: jwk.kid } : {}),
    ...(jwk.alg !== undefined ? { alg: jwk.alg } : {}),
    ...(jwk.use !== undefined ? { use: jwk.use } : {}),
    ...(jwk.key_ops !== undefined ? { key_ops: jwk.key_ops } : {}),
    ...(jwk.crv !== undefined ? { crv: jwk.crv } : {}),
    ...(jwk.x !== undefined ? { x: jwk.x } : {}),
    ...(jwk.y !== undefined ? { y: jwk.y } : {}),
    ...(jwk.n !== undefined ? { n: jwk.n } : {}),
    ...(jwk.e !== undefined ? { e: jwk.e } : {}),
  }));

/** RFC 7517 §5 JWK Set as registered on a client. */
export const clientJwkSetSchema = z.object({
  keys: z.array(clientJwkSchema).min(1).max(CLIENT_JWKS_MAX_KEYS),
});

export type ClientJwkSet = z.infer<typeof clientJwkSetSchema>;
