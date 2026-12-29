/**
 * Server-provided DPoP nonces at a resource server (RFC 9449 §9, #667).
 *
 * A guard given a nonce source requires a nonce in every proof. A proof
 * without one, or with one the source no longer accepts, is answered 401
 * `use_dpop_nonce` with a fresh value in the `DPoP-Nonce` header, and the
 * client's retry carries it. A nonce bounds how long a proof made ahead of
 * time stays usable, beyond what `iat` alone does (§11.2).
 *
 * Nonces belong to the server that issued them (§9): this source is the
 * resource server's own, and shares nothing with the authorization server's.
 */

import { base64url } from 'jose';

import { ResourceGuardConfigError } from './errors.js';

/** Where a guard's nonces come from. */
export interface DpopNonceSource {
  /** A nonce to hand out now, for a `DPoP-Nonce` header. */
  current(): string | Promise<string>;
  /** Whether `nonce`, read from a proof, is one this source handed out recently. */
  accepts(nonce: string): boolean | Promise<boolean>;
}

/** Options for {@link createDpopNonceSource}. */
export interface DpopNonceSourceOptions {
  /**
   * The key the nonces are derived from: at least 32 bytes of random data.
   * Every instance of one resource server shares it, so a nonce one instance
   * handed out is accepted by the others.
   */
  readonly secret: Uint8Array;
  /** How often the nonce changes, in seconds. Default 60. */
  readonly rotateSeconds?: number;
}

/** The shortest secret {@link createDpopNonceSource} accepts, in bytes. */
const MIN_SECRET_BYTES = 32;

/** The default {@link DpopNonceSourceOptions.rotateSeconds}. */
const DEFAULT_ROTATE_SECONDS = 60;

/** Whether two strings are equal, in time that depends on their length alone. */
function sameText(a: string, b: string): boolean {
  const left = new TextEncoder().encode(a);
  const right = new TextEncoder().encode(b);
  if (left.length !== right.length) {
    return false;
  }
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) {
    difference |= (left[index] as number) ^ (right[index] as number);
  }
  return difference === 0;
}

/**
 * A nonce source that keeps no state: the nonce of each period of
 * `rotateSeconds` is HMAC-SHA256 of the period's number under `secret`,
 * base64url, so it cannot be predicted without the secret and every instance
 * with the same secret computes the same one. A nonce is accepted during its
 * own period and the next, so one handed out just before a change still works
 * for at least `rotateSeconds`, and never for more than twice that. Its 43
 * characters are all in the NQCHAR set of RFC 9449 §8.1.
 *
 * It uses Web Crypto alone, as the rest of the guard does, so it runs on any
 * runtime the guard runs on.
 *
 * @throws {ResourceGuardConfigError} for a secret under 32 bytes or a
 *   `rotateSeconds` that is not a positive whole number.
 */
export function createDpopNonceSource(
  options: DpopNonceSourceOptions
): DpopNonceSource {
  if (
    !(options.secret instanceof Uint8Array) ||
    options.secret.length < MIN_SECRET_BYTES
  ) {
    throw new ResourceGuardConfigError(
      `the DPoP nonce secret must be at least ${MIN_SECRET_BYTES} bytes of random data`
    );
  }
  const rotateSeconds = options.rotateSeconds ?? DEFAULT_ROTATE_SECONDS;
  if (!Number.isSafeInteger(rotateSeconds) || rotateSeconds <= 0) {
    throw new ResourceGuardConfigError(
      '`rotateSeconds` must be a positive whole number'
    );
  }
  // A copy: a caller that later overwrites its buffer changes nothing here.
  const secret = Uint8Array.from(options.secret);
  let key: Promise<CryptoKey> | undefined;
  const hmacKey = (): Promise<CryptoKey> => {
    key ??= globalThis.crypto.subtle.importKey(
      'raw',
      secret,
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign']
    );
    return key;
  };
  /** The last nonce computed, by period, so most calls cost no HMAC. */
  let last: { period: number; nonce: string } | undefined;
  const nonceOf = async (period: number): Promise<string> => {
    if (last?.period === period) {
      return last.nonce;
    }
    const mac = await globalThis.crypto.subtle.sign(
      'HMAC',
      await hmacKey(),
      new TextEncoder().encode(`dpop-nonce:${period}`)
    );
    const nonce = base64url.encode(new Uint8Array(mac));
    if (last === undefined || period > last.period) {
      last = { period, nonce };
    }
    return nonce;
  };
  const currentPeriod = (): number =>
    Math.floor(Date.now() / 1000 / rotateSeconds);

  return {
    current: () => nonceOf(currentPeriod()),
    async accepts(nonce) {
      const period = currentPeriod();
      // Both compared, so the time taken says nothing about which matched.
      const [now, previous] = await Promise.all([
        nonceOf(period),
        nonceOf(period - 1),
      ]);
      const matchesNow = sameText(nonce, now);
      const matchesPrevious = sameText(nonce, previous);
      return matchesNow || matchesPrevious;
    },
  };
}
