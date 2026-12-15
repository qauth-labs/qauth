import {
  calculateJwkThumbprint,
  CompactSign,
  compactVerify,
  type CryptoKey,
  exportJWK,
  generateKeyPair,
  importJWK,
  type JWK,
  SignJWT,
} from 'jose';

import { AdminConfigurationError } from './errors.js';

/**
 * DPoP (RFC 9449) for the admin API (#669, ADR-019 Decision 7): every admin
 * token is bound to a key the client holds, and every request carries a
 * fresh proof made with it, to the token endpoint and to the admin listener.
 *
 * A client makes its key when it starts, in memory and not extractable: the
 * private key never leaves the WebCrypto key object, and no proof outlives
 * the request it was made for. A key's public half and thumbprint are its
 * only readable members.
 */

/** The algorithms a DPoP key may use: P-256 ECDSA, the default, or Ed25519. */
export type DpopAlgorithm = 'ES256' | 'EdDSA';

export const DPOP_ALGORITHMS: readonly DpopAlgorithm[] = ['ES256', 'EdDSA'];

/** A DPoP key pair. Its private half is held where no property, log or `JSON.stringify` reaches it. */
export interface DpopKey {
  readonly algorithm: DpopAlgorithm;
  /** The public key each proof carries in its `jwk` header. */
  readonly publicJwk: Readonly<JWK>;
  /** Its RFC 7638 SHA-256 thumbprint: the `cnf.jkt` of a token bound to it. */
  readonly thumbprint: string;
}

/** The private half of each key pair. */
const privateKeys = new WeakMap<DpopKey, CryptoKey>();

/** The members of each key type's public key: nothing else goes into a proof's header. */
const PUBLIC_MEMBERS: Readonly<Record<string, readonly string[]>> = {
  EC: ['kty', 'crv', 'x', 'y'],
  OKP: ['kty', 'crv', 'x'],
};

/** The key type and curve each algorithm needs. */
const CURVES: Readonly<Record<DpopAlgorithm, { kty: string; crv: string }>> = {
  ES256: { kty: 'EC', crv: 'P-256' },
  EdDSA: { kty: 'OKP', crv: 'Ed25519' },
};

/** The public members of `jwk`, and no other. */
function publicPart(jwk: JWK): JWK {
  const out: Record<string, unknown> = {};
  for (const member of PUBLIC_MEMBERS[jwk.kty ?? ''] ?? []) {
    const value = (jwk as Record<string, unknown>)[member];
    if (value !== undefined) out[member] = value;
  }
  return out as JWK;
}

function checkAlgorithm(algorithm: unknown): DpopAlgorithm {
  if (typeof algorithm !== 'string' || !DPOP_ALGORITHMS.includes(algorithm as DpopAlgorithm)) {
    throw new AdminConfigurationError(
      'unsupported_alg',
      `a DPoP key signs with ${DPOP_ALGORITHMS.join(' or ')}; never none, an HMAC or another algorithm`
    );
  }
  return algorithm as DpopAlgorithm;
}

async function keyOf(
  algorithm: DpopAlgorithm,
  privateKey: CryptoKey,
  publicJwk: JWK
): Promise<DpopKey> {
  const key: DpopKey = Object.freeze({
    algorithm,
    publicJwk: Object.freeze(publicJwk),
    thumbprint: await calculateJwkThumbprint(publicJwk, 'sha256'),
  });
  privateKeys.set(key, privateKey);
  return key;
}

/** A new DPoP key pair, its private half not extractable. */
export async function generateDpopKey(algorithm: DpopAlgorithm = 'ES256'): Promise<DpopKey> {
  const checked = checkAlgorithm(algorithm);
  const { privateKey, publicKey } = await generateKeyPair(checked, { extractable: false });
  return keyOf(checked, privateKey, publicPart(await exportJWK(publicKey)));
}

/**
 * A DPoP key pair from a private JWK, such as a fixed test key. Only its
 * public members go into a proof. The private key is imported not
 * extractable, and the pair is checked: a JWK whose public members are not
 * its private key's is refused.
 *
 * @throws AdminConfigurationError for another algorithm or a key that is not a private key of it
 */
export async function importDpopKey(privateJwk: JWK, algorithm?: DpopAlgorithm): Promise<DpopKey> {
  if (typeof privateJwk !== 'object' || privateJwk === null) {
    throw new AdminConfigurationError('invalid_config', 'a DPoP key needs a private JWK');
  }
  const checked = checkAlgorithm(algorithm ?? privateJwk.alg);
  const curve = CURVES[checked];
  if (privateJwk.kty !== curve.kty || privateJwk.crv !== curve.crv) {
    throw new AdminConfigurationError(
      'invalid_config',
      `a ${checked} DPoP key is ${curve.kty} on ${curve.crv}`
    );
  }
  if (typeof privateJwk.d !== 'string') {
    throw new AdminConfigurationError('invalid_config', 'the DPoP key has no private part');
  }
  const publicJwk = publicPart(privateJwk);
  let privateKey: CryptoKey;
  try {
    // Only the members of the key itself: no `key_ops`, `use` or `ext` of the caller's.
    privateKey = (await importJWK({ ...publicJwk, d: privateJwk.d }, checked, {
      extractable: false,
    })) as CryptoKey;
    // The pair holds together: what the private key signs, the public key verifies.
    const probe = await new CompactSign(new TextEncoder().encode('qauth-dpop-key-check'))
      .setProtectedHeader({ alg: checked })
      .sign(privateKey);
    await compactVerify(probe, await importJWK(publicJwk, checked));
  } catch {
    throw new AdminConfigurationError(
      'invalid_config',
      'the DPoP key is not a private key whose public members match it'
    );
  }
  return keyOf(checked, privateKey, publicJwk);
}

/** What one proof is for. */
export interface DpopProofRequest {
  /** The HTTP method, as the request sends it. */
  readonly method: string;
  /** The request's URL; its query and fragment are left out of `htu` (RFC 9449 §4.2). */
  readonly url: string;
  /** The access token the request presents, hashed into `ath`. */
  readonly accessToken?: string;
  /** The server's nonce, when it gave one (RFC 9449 §8). */
  readonly nonce?: string;
}

const base64url = (bytes: ArrayBuffer) => {
  let binary = '';
  for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};

/**
 * A DPoP proof JWT for one request (RFC 9449 §4.2): `typ` `dpop+jwt`, the
 * key's algorithm and public JWK in the header; a fresh random `jti`, `htm`,
 * `htu`, `iat` now, and `ath` and `nonce` when given, in the claims.
 */
export async function dpopProof(key: DpopKey, request: DpopProofRequest): Promise<string> {
  const privateKey = privateKeys.get(key);
  if (privateKey === undefined) {
    throw new AdminConfigurationError(
      'invalid_config',
      'not a DPoP key of this package: make one with generateDpopKey or importDpopKey'
    );
  }
  const target = new URL(request.url);
  target.search = '';
  target.hash = '';
  const claims: Record<string, unknown> = {
    // A fresh, unpredictable jti for every proof: the server refuses one it saw.
    jti: crypto.randomUUID(),
    htm: request.method,
    htu: target.href,
    iat: Math.floor(Date.now() / 1000),
  };
  if (request.accessToken !== undefined) {
    claims['ath'] = base64url(
      await crypto.subtle.digest('SHA-256', new TextEncoder().encode(request.accessToken))
    );
  }
  if (request.nonce !== undefined) claims['nonce'] = request.nonce;
  return new SignJWT(claims)
    .setProtectedHeader({ typ: 'dpop+jwt', alg: key.algorithm, jwk: { ...key.publicJwk } })
    .sign(privateKey);
}

/** RFC 9449 §8.1: a nonce is one or more NQCHAR, printable ASCII but `"` and `\`. */
const NONCE = /^[\x21\x23-\x5b\x5d-\x7e]{1,512}$/;

/** The `DPoP-Nonce` header of `headers`, when it holds a well-formed nonce. */
export function nonceOf(headers: Headers): string | undefined {
  const value = headers.get('dpop-nonce');
  return value !== null && NONCE.test(value) ? value : undefined;
}

/** The most origins whose last nonce a client remembers: the token endpoint's and the listener's. */
const MAX_REMEMBERED_ORIGINS = 16;

/** The last nonce each server gave, by origin (RFC 9449 §8.2). Bounded. */
export class DpopNonces {
  readonly #byOrigin = new Map<string, string>();

  get(url: string): string | undefined {
    return this.#byOrigin.get(new URL(url).origin);
  }

  /** Remember the nonce `headers` carry for the origin of `url`; answer it, if any. */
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

/** Whether `value` is a DPoP key this package made, whose private half it holds. */
export function isDpopKey(value: unknown): value is DpopKey {
  return typeof value === 'object' && value !== null && privateKeys.has(value as DpopKey);
}
