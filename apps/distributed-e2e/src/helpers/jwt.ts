import { createPublicKey, verify, type webcrypto } from 'node:crypto';

/**
 * Verify a JWS with a JSON Web Key Set, with `node:crypto` alone: the test
 * checks what a resource server checks, with nothing of QAuth's code.
 */

/** A JSON Web Key as a JWKS lists it. */
export interface Jwk extends webcrypto.JsonWebKey {
  readonly kid?: string;
  readonly alg?: string;
}

/** A JSON Web Key Set (RFC 7517 §5). */
export interface Jwks {
  readonly keys: readonly Jwk[];
}

/** The parts of a compact JWS. */
export interface DecodedJws {
  readonly header: Record<string, unknown>;
  readonly payload: Record<string, unknown>;
  readonly signingInput: Buffer;
  readonly signature: Buffer;
}

function decodeSegment(segment: string, what: string): Record<string, unknown> {
  const value: unknown = JSON.parse(
    Buffer.from(segment, 'base64url').toString('utf8')
  );
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new Error(`The token's ${what} is not a JSON object`);
  }
  return value as Record<string, unknown>;
}

/** Split a compact JWS, reading its header and payload without checking anything. */
export function decodeJws(token: string): DecodedJws {
  const parts = token.split('.');
  if (parts.length !== 3) throw new Error('A compact JWS has three parts');
  const [header = '', payload = '', signature = ''] = parts;
  return {
    header: decodeSegment(header, 'header'),
    payload: decodeSegment(payload, 'payload'),
    signingInput: Buffer.from(`${header}.${payload}`, 'ascii'),
    signature: Buffer.from(signature, 'base64url'),
  };
}

/** The digest and signature encoding of each algorithm the test verifies. */
const ALGORITHMS: Readonly<
  Record<
    string,
    { readonly digest: string | null; readonly ieeeP1363?: boolean }
  >
> = {
  EdDSA: { digest: null },
  Ed25519: { digest: null },
  RS256: { digest: 'sha256' },
  ES256: { digest: 'sha256', ieeeP1363: true },
  ES384: { digest: 'sha384', ieeeP1363: true },
};

/**
 * Verify `token` with the key of `jwks` its header names, and answer its
 * header and claims.
 *
 * @throws when the set holds no key of the header's `kid`, the algorithm is
 *   not one the test verifies, or the signature does not verify
 */
export function verifyWithJwks(
  token: string,
  jwks: Jwks
): {
  readonly header: Record<string, unknown>;
  readonly claims: Record<string, unknown>;
} {
  const decoded = decodeJws(token);
  const kid = decoded.header['kid'];
  const alg = decoded.header['alg'];
  if (typeof kid !== 'string' || typeof alg !== 'string') {
    throw new Error(
      `The token's header names no kid or alg: ${JSON.stringify(decoded.header)}`
    );
  }
  const algorithm = ALGORITHMS[alg];
  if (algorithm === undefined)
    throw new Error(`The test does not verify ${alg}`);
  const jwk = jwks.keys.find((key) => key.kid === kid);
  if (jwk === undefined) {
    throw new Error(
      `The JWKS holds no key ${kid}; it lists ${jwks.keys.map((key) => key.kid).join(', ')}`
    );
  }
  const key = createPublicKey({ key: jwk, format: 'jwk' });
  const valid = verify(
    algorithm.digest,
    decoded.signingInput,
    algorithm.ieeeP1363 ? { key, dsaEncoding: 'ieee-p1363' } : key,
    decoded.signature
  );
  if (!valid)
    throw new Error(
      `The token's ${alg} signature does not verify with key ${kid}`
    );
  return { header: decoded.header, claims: decoded.payload };
}

/** A JWKS read from an answer, or a failure naming where it came from. */
export function asJwks(label: string, value: unknown): Jwks {
  if (
    typeof value !== 'object' ||
    value === null ||
    !Array.isArray((value as { keys?: unknown }).keys)
  ) {
    throw new Error(`${label} is not a JWKS: ${JSON.stringify(value)}`);
  }
  return value as Jwks;
}
