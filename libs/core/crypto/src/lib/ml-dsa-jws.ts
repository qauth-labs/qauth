import { UnsecuredJWT } from 'jose';

import { isMlDsaAlgorithm, type MlDsaAlgorithm } from './algorithms';
import { getSignatureBackend } from './backend-registry';
import { CryptoVerificationError } from './errors';
import type { PqcBackendSelection } from './hybrid-signing';
import { ML_DSA_LENGTHS, type MlDsaKey } from './keys';
import type { SignatureBackend } from './primitives';
import { toCryptoVerificationError, type VerifiedToken, type VerifyOptions } from './signing';

/**
 * A plain ML-DSA JWS (RFC 9964, fully specified under RFC 9864; #1241): a
 * compact JWS whose `alg` is the ML-DSA parameter set itself (`ML-DSA-44`,
 * `ML-DSA-65` or `ML-DSA-87`), signed by one ML-DSA key and by nothing else.
 *
 * It is not the hybrid carrier of ADR-005: it has no classical signature and
 * no `pqc_*` header members. The server signs one only for a client that
 * registered `id_token_signed_response_alg` with an ML-DSA value, or a
 * protected resource that asked for an ML-DSA access token (ADR-022, the
 * 2026-12-06 amendment), with a key that signs nothing else: never the second
 * key of a hybrid pair.
 *
 * The signature is "pure" ML-DSA (FIPS 204 Algorithm 2, ML-DSA.Sign, with the
 * empty context string) over the JWS Signing Input, as RFC 9964 §3 specifies.
 * Both backends sign and verify it so, and OpenSSL through `node:crypto`
 * verifies it with no option set.
 */

/** Members a plain ML-DSA JWS header never carries: it is no hybrid carrier, and nothing is critical. */
const REFUSED_HEADER_MEMBERS = ['crit', 'b64', 'pqc_ver', 'pqc_alg', 'pqc_kid'] as const;

/** The members {@link signMlDsaJws} writes in the protected header besides `alg`. */
export interface MlDsaJwsHeader {
  /** The key's id, as the JWKS publishes it. */
  readonly kid: string;
  /** The token type (`at+jwt`, `JWT`, `logout+jwt`). */
  readonly typ: string;
}

function encodeJson(value: unknown): string {
  return Buffer.from(JSON.stringify(value), 'utf8').toString('base64url');
}

/** Base64url without padding whose decoding encodes back to the same text: one form per value. */
function decodeCanonicalBase64url(encoded: string, what: string): Buffer {
  if (!/^[A-Za-z0-9_-]*$/.test(encoded)) {
    throw new CryptoVerificationError('invalid', { detail: `${what} is not base64url` });
  }
  const bytes = Buffer.from(encoded, 'base64url');
  if (bytes.toString('base64url') !== encoded) {
    throw new CryptoVerificationError('invalid', { detail: `${what} is not canonical base64url` });
  }
  return bytes;
}

/**
 * Sign `claims` as a plain ML-DSA JWS with `privateKey`, through the backend
 * the operator's allowlist resolves for the key's parameter set. The protected
 * header is `alg` (the key's parameter set), `kid` and `typ`, in that order.
 *
 * The caller owns the claims, `iss`, `exp` and `aud` included: nothing is
 * added here.
 *
 * @throws Error when the parameter set is not enabled (`getSignatureBackend`)
 * @throws CryptoVerificationError (`invalid`) when the key is not a private
 *   key of its backend
 */
export function signMlDsaJws(
  claims: Readonly<Record<string, unknown>>,
  privateKey: MlDsaKey,
  header: MlDsaJwsHeader,
  selection: PqcBackendSelection
): string {
  const backend = getSignatureBackend(privateKey.alg, selection.enabledSignatureAlgorithms);
  return signMlDsaJwsWith(backend, claims, privateKey, header);
}

/**
 * {@link signMlDsaJws} with a backend the caller already resolved through the
 * operator's allowlist, such as the signer's, which counts what each backend
 * signs.
 */
export function signMlDsaJwsWith(
  backend: SignatureBackend,
  claims: Readonly<Record<string, unknown>>,
  privateKey: MlDsaKey,
  header: MlDsaJwsHeader
): string {
  if (backend.algorithm !== privateKey.alg) {
    throw new Error(
      `signMlDsaJws: a ${String(backend.algorithm)} backend cannot sign with an ${privateKey.alg} key`
    );
  }
  const signingInput = `${encodeJson({ alg: privateKey.alg, kid: header.kid, typ: header.typ })}.${encodeJson(claims)}`;
  const signature = backend.sign(privateKey, new Uint8Array(Buffer.from(signingInput, 'ascii')));
  return `${signingInput}.${Buffer.from(signature).toString('base64url')}`;
}

/**
 * Import the public ML-DSA key of an `AKP` JWK (RFC 9964 §6) for `alg`, an
 * algorithm the CALLER pinned (from the token header it is about to verify,
 * once that header named the key), through the backend the operator's
 * allowlist resolves.
 *
 * As `importPublicSigningJwk` does for a classical key, everything the JWK
 * claims is checked against the pin: `kty` is `AKP`, `alg` is present and is
 * `alg`, `use` is `sig` when present, no private member (`priv` included) is
 * present, and `pub` is canonical base64url of the parameter set's public key
 * length.
 *
 * @throws Error when the parameter set is not enabled (`getSignatureBackend`)
 * @throws CryptoVerificationError (`invalid`) when the JWK contradicts the pin
 */
export function importPublicMlDsaJwk(
  jwk: Readonly<Record<string, unknown>>,
  alg: MlDsaAlgorithm,
  selection: PqcBackendSelection
): MlDsaKey {
  const backend = getSignatureBackend(alg, selection.enabledSignatureAlgorithms);
  const refuse = (detail: string): never => {
    throw new CryptoVerificationError('invalid', { detail });
  };
  if (jwk['kty'] !== 'AKP') refuse(`an ${alg} key is an AKP JWK`);
  if (jwk['alg'] !== alg) refuse(`the JWK is not an ${alg} key`);
  if (jwk['use'] !== undefined && jwk['use'] !== 'sig') refuse('the JWK is not a signing key');
  for (const member of ['priv', 'd', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k']) {
    if (jwk[member] !== undefined) refuse(`a public JWK carries no '${member}'`);
  }
  const pub = jwk['pub'];
  if (typeof pub !== 'string') return refuse("the JWK has no 'pub'");
  decodeCanonicalBase64url(pub, "the JWK's pub");
  // The backend checks the public key's length.
  return backend.importKey(pub, 'public');
}

/**
 * Verify a plain ML-DSA JWS with one public ML-DSA key and return its claims
 * and its signature-protected header, as {@link import('./signing').verifyWithHeader}
 * does for a classical one.
 *
 * In this order, as jose checks a classical token:
 *
 * 1. The header is a JSON object whose `alg` is exactly the key's parameter
 *    set, with no `crit`, `b64` or `pqc_*` member.
 * 2. The signature is canonical base64url of exactly the parameter set's
 *    length, and verifies over the JWS Signing Input, through the backend the
 *    operator's allowlist resolves (`getSignatureBackend`). A parameter set
 *    the operator did not enable throws as itself: a misconfiguration, never
 *    a bad token.
 * 3. Only then the registered claims, by jose's own checks (`iss`, `aud`,
 *    `nbf`, then `exp`, with `clockTolerance` and `currentDate`). So an
 *    `expired` failure means the signature and the issuer passed.
 *
 * @throws CryptoVerificationError (`expired` or `invalid`)
 */
export async function verifyMlDsaJwsWithHeader(
  token: string,
  publicKey: MlDsaKey,
  options: Omit<VerifyOptions, 'algorithms'> & PqcBackendSelection
): Promise<VerifiedToken> {
  if (publicKey.kind !== 'public' || !isMlDsaAlgorithm(publicKey.alg)) {
    throw new CryptoVerificationError('invalid', {
      detail: 'a plain ML-DSA JWS verifies with a public ML-DSA key',
    });
  }
  const alg = publicKey.alg;
  // Outside any try: a disabled parameter set is the operator's error.
  const backend = getSignatureBackend(alg, options.enabledSignatureAlgorithms);

  if (typeof token !== 'string') {
    throw new CryptoVerificationError('invalid', { detail: 'the token is not a string' });
  }
  const parts = token.split('.');
  if (parts.length !== 3 || parts.some((part) => part.length === 0)) {
    throw new CryptoVerificationError('invalid', { detail: 'not a compact JWS' });
  }
  const [encodedHeader, encodedPayload, encodedSignature] = parts;

  let header: unknown;
  try {
    header = JSON.parse(decodeCanonicalBase64url(encodedHeader, 'the header').toString('utf8'));
  } catch (cause) {
    if (cause instanceof CryptoVerificationError) throw cause;
    throw new CryptoVerificationError('invalid', { detail: 'the header is not JSON', cause });
  }
  if (typeof header !== 'object' || header === null || Array.isArray(header)) {
    throw new CryptoVerificationError('invalid', { detail: 'the header is not a JSON object' });
  }
  const protectedHeader = header as Record<string, unknown>;
  if (protectedHeader['alg'] !== alg) {
    throw new CryptoVerificationError('invalid', {
      detail: `the token's alg is not ${alg}, the key's parameter set`,
    });
  }
  for (const member of REFUSED_HEADER_MEMBERS) {
    if (Object.hasOwn(protectedHeader, member)) {
      throw new CryptoVerificationError('invalid', {
        detail: `a plain ML-DSA JWS carries no '${member}' header member`,
      });
    }
  }

  const signature = decodeCanonicalBase64url(encodedSignature, 'the signature');
  if (signature.length !== ML_DSA_LENGTHS[alg].signature) {
    throw new CryptoVerificationError('invalid', {
      detail: `an ${alg} signature is ${ML_DSA_LENGTHS[alg].signature} bytes`,
    });
  }
  const signingInput = new Uint8Array(Buffer.from(`${encodedHeader}.${encodedPayload}`, 'ascii'));
  try {
    backend.verify(publicKey, signingInput, new Uint8Array(signature));
  } catch (cause) {
    if (cause instanceof CryptoVerificationError) throw cause;
    // A registered backend (the native addon) is outside this library's
    // control: anything else it throws is a failed verification too.
    throw new CryptoVerificationError('invalid', {
      detail: `${alg} signature verification failed`,
      cause,
    });
  }

  // The signature covers the payload exactly as sent. jose's own claim checks
  // read the same bytes: an unsecured JWT made of them carries nothing else.
  let claims: Record<string, unknown>;
  try {
    ({ payload: claims } = UnsecuredJWT.decode(
      `${encodeJson({ alg: 'none' })}.${encodedPayload}.`,
      {
        ...(options.issuer !== undefined ? { issuer: options.issuer } : {}),
        ...(options.audience !== undefined ? { audience: options.audience } : {}),
        ...(options.clockTolerance !== undefined ? { clockTolerance: options.clockTolerance } : {}),
        ...(options.currentDate !== undefined ? { currentDate: options.currentDate } : {}),
      }
    ));
  } catch (error) {
    throw toCryptoVerificationError(error);
  }
  return { claims: { ...claims }, protectedHeader: { ...protectedHeader } };
}
