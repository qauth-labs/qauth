import { CryptoVerificationError } from './errors';

/**
 * Base64url without padding whose decoding encodes back to the same text: one
 * form per value (#1241). A lenient decoder would accept other spellings of the
 * same bytes, unused trailing bits set or characters outside the alphabet
 * skipped, so a key read from a JWK could have several spellings.
 *
 * @throws CryptoVerificationError (`invalid`) naming `what`
 */
export function decodeCanonicalBase64url(
  encoded: string,
  what: string
): Buffer {
  if (!/^[A-Za-z0-9_-]*$/.test(encoded)) {
    throw new CryptoVerificationError('invalid', {
      detail: `${what} is not base64url`,
    });
  }
  const bytes = Buffer.from(encoded, 'base64url');
  if (bytes.toString('base64url') !== encoded) {
    throw new CryptoVerificationError('invalid', {
      detail: `${what} is not canonical base64url`,
    });
  }
  return bytes;
}
