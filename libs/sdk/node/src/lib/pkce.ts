import { base64urlEncode, randomToken, sha256 } from './encoding.js';

/**
 * PKCE with the S256 method, the only one QAuth accepts (rfc7636@rfc7636
 * §4.1, §4.2). The vectors of `test-vectors/pkce/s256.json` run through
 * {@link codeChallengeS256}.
 */

/** A code verifier: 43 to 128 characters of `[A-Z] / [a-z] / [0-9] / "-" / "." / "_" / "~"`. */
const CODE_VERIFIER = /^[A-Za-z0-9\-._~]{43,128}$/;

/** A fresh code verifier: 32 random bytes as base64url, 43 characters (rfc7636@rfc7636 §4.1). */
export function generateCodeVerifier(): string {
  return randomToken(32);
}

/** Whether `verifier` is a valid code verifier (rfc7636@rfc7636 §4.1). */
export function isCodeVerifier(verifier: string): boolean {
  return CODE_VERIFIER.test(verifier);
}

/**
 * The S256 code challenge of `verifier`: BASE64URL(SHA256(ASCII(verifier)))
 * without padding (rfc7636@rfc7636 §4.2). Throws a `TypeError` for a string
 * that is not a valid code verifier.
 */
export async function codeChallengeS256(verifier: string): Promise<string> {
  if (!isCodeVerifier(verifier)) {
    throw new TypeError(
      'a code verifier is 43 to 128 unreserved characters (RFC 7636 §4.1)'
    );
  }
  return base64urlEncode(await sha256(verifier));
}
