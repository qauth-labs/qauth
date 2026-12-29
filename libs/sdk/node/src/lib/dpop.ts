import {
  type CryptoKey,
  exportJWK,
  generateKeyPair,
  importJWK,
  type JWK,
  SignJWT,
} from 'jose';

import { base64urlEncode, randomToken, sha256 } from './encoding.js';

/**
 * DPoP for a session (RFC 9449, #676): one key pair per session, kept in the
 * session store with its tokens, a proof on every token request and on every
 * call made through `session.fetch`, and the server's nonce taken up when it
 * asks for one (RFC 9449 §8 and §9).
 */

/** The algorithms a session's DPoP key may use: P-256 ECDSA, the default, or Ed25519. */
export type DpopAlgorithm = 'ES256' | 'EdDSA';

export const DPOP_ALGORITHMS: readonly DpopAlgorithm[] = ['ES256', 'EdDSA'];

/** A session's DPoP key pair, as JWKs so a store can keep it. */
export interface DpopKey {
  readonly algorithm: DpopAlgorithm;
  /** The private key. It stays on the server, in the session store; it is never sent. */
  readonly privateJwk: JWK;
  /** The public key each proof carries in its header. */
  readonly publicJwk: JWK;
}

/** The public members of each key type: nothing else goes into a proof's `jwk` header. */
const PUBLIC_MEMBERS: Readonly<Record<string, readonly string[]>> = {
  EC: ['kty', 'crv', 'x', 'y'],
  OKP: ['kty', 'crv', 'x'],
};

/** The members of `jwk` that a public key of its type has, and no other. */
function publicPart(jwk: JWK): JWK {
  const members = PUBLIC_MEMBERS[jwk.kty ?? ''] ?? [];
  const out: Record<string, unknown> = {};
  for (const member of members) {
    const value = (jwk as Record<string, unknown>)[member];
    if (value !== undefined) out[member] = value;
  }
  return out as JWK;
}

/** A new DPoP key pair for one session. */
export async function generateDpopKey(
  algorithm: DpopAlgorithm = 'ES256'
): Promise<DpopKey> {
  const { privateKey, publicKey } = await generateKeyPair(algorithm, {
    extractable: true,
  });
  const privateJwk = await exportJWK(privateKey);
  return {
    algorithm,
    privateJwk,
    publicJwk: publicPart(await exportJWK(publicKey)),
  };
}

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/** The curve each algorithm's key is on. */
const CURVES: Readonly<Record<DpopAlgorithm, { kty: string; crv: string }>> = {
  ES256: { kty: 'EC', crv: 'P-256' },
  EdDSA: { kty: 'OKP', crv: 'Ed25519' },
};

/**
 * `value` when it has the shape of a {@link DpopKey}, otherwise `undefined`:
 * what a shared store hands back is read as untrusted. The public key must be
 * the private key's public part, so a record cannot pair one key's proofs
 * with another key's header.
 */
export function asDpopKey(value: unknown): DpopKey | undefined {
  if (!isObject(value)) return undefined;
  const { algorithm, privateJwk, publicJwk } = value;
  if (
    typeof algorithm !== 'string' ||
    !DPOP_ALGORITHMS.includes(algorithm as DpopAlgorithm)
  ) {
    return undefined;
  }
  if (!isObject(privateJwk) || !isObject(publicJwk)) return undefined;
  const curve = CURVES[algorithm as DpopAlgorithm];
  if (privateJwk['kty'] !== curve.kty || privateJwk['crv'] !== curve.crv)
    return undefined;
  if (
    typeof privateJwk['d'] !== 'string' ||
    typeof privateJwk['x'] !== 'string'
  )
    return undefined;
  const expected = publicPart(privateJwk as JWK) as Record<string, unknown>;
  const given = publicPart(publicJwk as JWK) as Record<string, unknown>;
  if (Object.keys(publicJwk).length !== Object.keys(expected).length)
    return undefined;
  for (const member of Object.keys(expected)) {
    if (given[member] !== expected[member]) return undefined;
  }
  return {
    algorithm: algorithm as DpopAlgorithm,
    privateJwk: privateJwk as JWK,
    publicJwk: expected as JWK,
  };
}

/** The imported signing key of each key pair, kept while the pair object lives. */
const signingKeys = new WeakMap<DpopKey, Promise<CryptoKey | Uint8Array>>();

function signingKeyOf(key: DpopKey): Promise<CryptoKey | Uint8Array> {
  let imported = signingKeys.get(key);
  if (imported === undefined) {
    imported = importJWK(key.privateJwk, key.algorithm);
    signingKeys.set(key, imported);
  }
  return imported;
}

/** What one proof is for. */
export interface DpopProofRequest {
  /** The HTTP method. */
  readonly method: string;
  /** The request URL; its query and fragment are left out of `htu` (RFC 9449 §4.2). */
  readonly url: string;
  /** The access token the request presents, hashed into `ath`. */
  readonly accessToken?: string;
  /** The server's nonce, when it gave one. */
  readonly nonce?: string;
}

/** A DPoP proof JWT for one request (RFC 9449 §4.2). */
export async function dpopProof(
  key: DpopKey,
  request: DpopProofRequest
): Promise<string> {
  const target = new URL(request.url);
  target.search = '';
  target.hash = '';
  const claims: Record<string, unknown> = {
    // A fresh, unpredictable jti for every proof: the server refuses one it saw.
    jti: randomToken(16),
    htm: request.method.toUpperCase(),
    htu: target.href,
    iat: Math.floor(Date.now() / 1000),
  };
  if (request.accessToken !== undefined) {
    claims['ath'] = base64urlEncode(await sha256(request.accessToken));
  }
  if (request.nonce !== undefined) claims['nonce'] = request.nonce;
  // Only the public members go into the header: a key a caller built with
  // its private JWK in both places would otherwise send `d` with every proof.
  return new SignJWT(claims)
    .setProtectedHeader({
      typ: 'dpop+jwt',
      alg: key.algorithm,
      jwk: publicPart(key.publicJwk),
    })
    .sign(await signingKeyOf(key));
}

/** RFC 9449 §8.1: a nonce is one or more NQCHAR, printable ASCII but `"` and `\`. */
const NONCE = /^[\x21\x23-\x5b\x5d-\x7e]{1,512}$/;

/** The `DPoP-Nonce` header of `headers`, when it holds a well-formed nonce. */
export function nonceOf(headers: Headers): string | undefined {
  const value = headers.get('dpop-nonce');
  return value !== null && NONCE.test(value) ? value : undefined;
}

/** Whether a resource server's `WWW-Authenticate` asks for a DPoP nonce (RFC 9449 §9). */
export function asksForNonce(headers: Headers): boolean {
  const challenge = headers.get('www-authenticate');
  return (
    challenge !== null && /(^|[\s,])error="?use_dpop_nonce"?/i.test(challenge)
  );
}

/** The longest list of origins whose last nonce a session manager remembers. */
const MAX_REMEMBERED_ORIGINS = 1000;

/**
 * The last nonce each server gave, by origin (RFC 9449 §8.2: a nonce is the
 * server's, and a client uses the one it got last). Bounded: past
 * {@link MAX_REMEMBERED_ORIGINS} the oldest origin is forgotten, and the
 * next call to it asks for a nonce once more.
 */
export class DpopNonces {
  readonly #byOrigin = new Map<string, string>();

  get(url: string): string | undefined {
    return this.#byOrigin.get(new URL(url).origin);
  }

  /** Remember the nonce `headers` carry for the origin of `url`, if any. */
  remember(url: string, headers: Headers): string | undefined {
    const nonce = nonceOf(headers);
    if (nonce === undefined) return undefined;
    const origin = new URL(url).origin;
    this.#byOrigin.delete(origin);
    if (this.#byOrigin.size >= MAX_REMEMBERED_ORIGINS) {
      const oldest = this.#byOrigin.keys().next().value;
      if (oldest !== undefined) this.#byOrigin.delete(oldest);
    }
    this.#byOrigin.set(origin, nonce);
    return nonce;
  }
}
