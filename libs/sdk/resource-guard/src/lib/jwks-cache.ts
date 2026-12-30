/**
 * A remote JWKS, kept by the one rule QAuth states for relying parties and
 * resource servers (ADR-019 Decision 9, #668):
 *
 * - **cache the JWKS for at most 5 minutes**: a set fetched 5 minutes ago or
 *   more is not used, and the next key lookup fetches it first;
 * - **refetch it on an unknown `kid` at most once a minute**: a lookup that
 *   finds no key fetches the set again only when a minute has passed since
 *   the last fetch began, and is refused otherwise;
 * - **drop a key the JWKS no longer lists**: every fetch replaces the whole
 *   set, so a key the authorization server unpublished verifies nothing once
 *   it is fetched.
 *
 * On top of the rule, a `kid` on the guard's {@link KidDenylist} verifies
 * nothing, whatever the set lists, from the moment it is denied.
 *
 * One cache serves every key the set holds, the classical (Ed25519) and the
 * post-quantum keys alike, and the rule and the deny-list apply to all of them
 * the same way (SDK-05, #741). A key is picked by `kid` and `alg` together: a
 * classical key through jose's local key set ({@link JwksCache.resolve}), an
 * ML-DSA or SLH-DSA key (`kty: AKP`, RFC 9964, #1249) by
 * {@link JwksCache.resolveAkpKey}, which hands the public JWK to the guard's
 * verifier of that algorithm.
 */

import {
  createLocalJWKSet,
  type CryptoKey,
  errors as joseErrors,
  type JSONWebKeySet,
  type JWK,
  type JWSHeaderParameters,
} from 'jose';

import type { FetchLike } from '../types.js';
import { ResourceGuardConfigError } from './errors.js';
import type { KidDenylist } from './kid-denylist.js';
import { namesSlhDsaAlgorithm } from './slh-dsa.js';

/** The rule's cache lifetime, in milliseconds: 5 minutes. */
export const JWKS_CACHE_MAX_AGE_MS = 300_000;

/** The rule's least time between two fetches for an unknown `kid`, in milliseconds: 1 minute. */
export const JWKS_UNKNOWN_KID_COOLDOWN_MS = 60_000;

/** How long one JWKS fetch may take, in milliseconds, as jose's remote key set allows. */
const JWKS_FETCH_TIMEOUT_MS = 5_000;

/** How often a guard fetches a JWKS. */
export interface JwksCacheTiming {
  /** How long a fetched set is used, in milliseconds. */
  readonly maxAgeMs: number;
  /** The least time between a fetch and a fetch for an unknown `kid`, in milliseconds. */
  readonly unknownKidCooldownMs: number;
}

/** The options {@link resolveJwksCacheTiming} reads, under the names the caller gave them. */
export interface JwksCacheTimingOptions {
  readonly cacheTtlMs?: number;
  readonly unknownKidCooldownMs?: number;
  readonly allowCacheAboveRule?: boolean;
}

/** The option names a caller exposes, for the error messages. */
export interface JwksCacheTimingNames {
  readonly cacheTtlMs: string;
  readonly unknownKidCooldownMs: string;
  readonly allowCacheAboveRule: string;
}

/**
 * The timing a guard runs with: the rule's numbers unless the operator lowers
 * them. A cache lifetime above 5 minutes breaks the rule, so it is refused
 * unless the loud option that allows it is set.
 *
 * @throws {ResourceGuardConfigError} for a value that is not a positive
 *   integer, or a cache lifetime above 5 minutes without the loud option.
 */
export function resolveJwksCacheTiming(
  options: JwksCacheTimingOptions,
  names: JwksCacheTimingNames
): JwksCacheTiming {
  const maxAgeMs = options.cacheTtlMs ?? JWKS_CACHE_MAX_AGE_MS;
  const unknownKidCooldownMs =
    options.unknownKidCooldownMs ?? JWKS_UNKNOWN_KID_COOLDOWN_MS;
  assertPositiveInteger(maxAgeMs, names.cacheTtlMs);
  assertPositiveInteger(unknownKidCooldownMs, names.unknownKidCooldownMs);
  if (
    maxAgeMs > JWKS_CACHE_MAX_AGE_MS &&
    options.allowCacheAboveRule !== true
  ) {
    throw new ResourceGuardConfigError(
      `\`${names.cacheTtlMs}\` is ${maxAgeMs}, above the ${JWKS_CACHE_MAX_AGE_MS} ms (5 minutes) ` +
        `a JWKS may be cached: a key the authorization server retires would keep verifying ` +
        `tokens for that long. Lower it, or set \`${names.allowCacheAboveRule}: true\` to keep ` +
        `it on purpose.`
    );
  }
  return { maxAgeMs, unknownKidCooldownMs };
}

function assertPositiveInteger(value: number, name: string): void {
  if (!Number.isSafeInteger(value) || value <= 0) {
    throw new ResourceGuardConfigError(
      `\`${name}\` must be a positive integer of milliseconds`
    );
  }
}

/**
 * A token's header names a `kid` on the deny-list. Internal: the validators
 * turn it into their own refusal.
 */
export class DeniedKidError extends Error {
  /** The denied `kid`. */
  readonly kid: string;

  constructor(kid: string) {
    super('signing key is denied');
    this.name = 'DeniedKidError';
    this.kid = kid;
  }
}

export interface JwksCacheOptions {
  /** The JWKS document URL. */
  readonly url: string;
  readonly timing: JwksCacheTiming;
  /** The guard's deny-list, shared by every key set it caches. */
  readonly denylist: KidDenylist;
  /** Injectable fetch; defaults to the global `fetch`. */
  readonly fetch?: FetchLike;
}

type LocalKeySet = ReturnType<typeof createLocalJWKSet>;

/**
 * The member of a classical key that names the post-quantum algorithms its
 * hybrid set signs with (#1195), as a QAuth issuer publishes it.
 */
export const PQC_ALGS_JWK_MEMBER = 'pqc_algs';

/** More algorithms than a set ever names: such a member is malformed. */
const MAX_PQC_ALGS = 8;

/** A JWKS fetched over HTTP, kept by the rule above. */
export class JwksCache {
  readonly #url: string;
  readonly #timing: JwksCacheTiming;
  readonly #denylist: KidDenylist;
  readonly #fetch: FetchLike;

  /** The last fetched set, every key it listed, denied ones included. */
  #keys: JSONWebKeySet | undefined;
  /** When {@link #keys} was fetched, in ms since the epoch. */
  #fetchedAt = Number.NaN;
  /** When the last fetch began, whether it succeeded or not. */
  #lastFetchStartedAt = Number.NaN;
  /** The set without its denied keys, and the deny-list version it was built for. */
  #local: { readonly set: LocalKeySet; readonly version: number } | undefined;
  /** The fetch in flight, which every lookup that needs one waits on. */
  #pending: Promise<void> | undefined;

  constructor(options: JwksCacheOptions) {
    this.#url = options.url;
    this.#timing = options.timing;
    this.#denylist = options.denylist;
    this.#fetch = options.fetch ?? (globalThis.fetch as unknown as FetchLike);
  }

  /**
   * The key that verifies a JWS of `alg` signed by the key `kid`, fetching
   * the set first when the cached one has expired, and again for an unknown
   * `kid` when the rule allows.
   *
   * @throws {DeniedKidError} when `kid` is on the deny-list, before any fetch.
   * @throws jose's `JWKSNoMatchingKey` when no key matches after the fetches
   *   the rule allows, and the fetch's error when the set cannot be fetched.
   */
  resolve(
    alg: string | undefined,
    kid: string | undefined
  ): Promise<CryptoKey> {
    return this.#resolveWith(kid, () => this.#lookup(alg, kid));
  }

  /**
   * The ML-DSA or SLH-DSA public key (`kty: AKP`, RFC 9964) of `alg` named
   * `kid`, as the set publishes it, by the same rule as {@link resolve}: the set is fetched
   * first when it has expired, and again for an unknown `kid` when the rule
   * allows. Without `kid`, the set's only usable key of `alg`.
   *
   * A key is usable when its `alg` is `alg`, its `use` (if any) is `sig`, its
   * `key_ops` (if any) allow `verify`, it carries `pub` and no `priv`, and its
   * `kid` is not denied.
   *
   * @throws {DeniedKidError} when `kid` is on the deny-list, before any fetch.
   * @throws jose's `JWKSNoMatchingKey` when no usable key matches after the
   *   fetches the rule allows, `JWKSMultipleMatchingKeys` when more than one
   *   does, and the fetch's error when the set cannot be fetched.
   */
  resolveAkpKey(alg: string, kid: string | undefined): Promise<JWK> {
    return this.#resolveWith(kid, () => this.#lookupAkp(alg, kid));
  }

  /**
   * Whether the set last fetched publishes an ML-DSA key (any `kty: AKP`
   * entry), denied ones included; `undefined` before the first fetch
   * succeeds. A failed fetch leaves the answer of the last set that was
   * fetched.
   */
  publishesAkpKey(): boolean | undefined {
    return this.#keys === undefined
      ? undefined
      : this.#keys.keys.some((key) => key.kty === 'AKP');
  }

  /**
   * Whether the set last fetched publishes an SLH-DSA key (a `kty: AKP` entry
   * whose `alg` is an SLH-DSA algorithm, #1249), denied ones included;
   * `undefined` before the first fetch succeeds. A failed fetch leaves the
   * answer of the last set that was fetched.
   */
  publishesSlhDsaKey(): boolean | undefined {
    return this.#keys === undefined
      ? undefined
      : this.#keys.keys.some(
          (key) => key.kty === 'AKP' && namesSlhDsaAlgorithm(key.alg)
        );
  }

  /**
   * The post-quantum algorithms the issuer names on the classical key of
   * `alg` and `kid` (its `pqc_algs` member, #1195): the signatures the hybrid
   * set of that key makes beside it, and none for a key outside a set. Read
   * from the set last fetched, which the classical check that just verified
   * with this key used. `undefined` without a `kid`, for a key that is not
   * there, and for one without the member or with a malformed one: the
   * whole-set rule then applies.
   */
  pqcAlgorithmsOf(alg: unknown, kid: unknown): readonly string[] | undefined {
    if (typeof alg !== 'string' || typeof kid !== 'string') return undefined;
    const matches = (this.#keys?.keys ?? []).filter(
      (key) => key.kty !== 'AKP' && key.kid === kid && key.alg === alg
    );
    if (matches.length !== 1) return undefined;
    const algorithms = (matches[0] as Record<string, unknown>)[
      PQC_ALGS_JWK_MEMBER
    ];
    if (
      !Array.isArray(algorithms) ||
      algorithms.length > MAX_PQC_ALGS ||
      !algorithms.every((algorithm) => typeof algorithm === 'string')
    ) {
      return undefined;
    }
    return Object.freeze([...(algorithms as string[])]);
  }

  /** Look a key up by `lookup`, fetching the set as the rule allows. */
  async #resolveWith<T>(
    kid: string | undefined,
    lookup: () => Promise<T>
  ): Promise<T> {
    if (kid !== undefined && this.#denylist.has(kid)) {
      throw new DeniedKidError(kid);
    }
    if (!this.#isFresh()) {
      await this.#reload();
    }
    try {
      return await lookup();
    } catch (error) {
      if (!(error instanceof joseErrors.JWKSNoMatchingKey)) throw error;
      if (this.#pending !== undefined) {
        // A fetch began after this lookup's set was read: its set may hold the key.
        await this.#pending;
      } else if (this.#mayFetchForUnknownKid()) {
        await this.#reload();
      } else {
        throw error;
      }
      return lookup();
    }
  }

  /** The jose key resolver for a token's protected header. */
  readonly getKey = (header: JWSHeaderParameters): Promise<CryptoKey> =>
    this.resolve(header.alg, header.kid);

  /** Whether the cached set may still be used: fetched less than the cache lifetime ago. */
  #isFresh(): boolean {
    if (this.#keys === undefined) return false;
    const age = Date.now() - this.#fetchedAt;
    return age >= 0 && age < this.#timing.maxAgeMs;
  }

  /** Whether an unknown `kid` may fetch the set again: the cooldown has passed since the last fetch began. */
  #mayFetchForUnknownKid(): boolean {
    if (Number.isNaN(this.#lastFetchStartedAt)) return true;
    const since = Date.now() - this.#lastFetchStartedAt;
    return since < 0 || since >= this.#timing.unknownKidCooldownMs;
  }

  async #lookup(
    alg: string | undefined,
    kid: string | undefined
  ): Promise<CryptoKey> {
    if (kid !== undefined && this.#denylist.has(kid)) {
      throw new DeniedKidError(kid);
    }
    return this.#localSet()({ alg, ...(kid === undefined ? {} : { kid }) });
  }

  async #lookupAkp(alg: string, kid: string | undefined): Promise<JWK> {
    if (kid !== undefined && this.#denylist.has(kid)) {
      throw new DeniedKidError(kid);
    }
    const candidates = (this.#keys?.keys ?? []).filter(
      (key) =>
        key.kty === 'AKP' &&
        key.alg === alg &&
        (kid === undefined || key.kid === kid) &&
        (key.use === undefined || key.use === 'sig') &&
        (key.key_ops === undefined ||
          (Array.isArray(key.key_ops) && key.key_ops.includes('verify'))) &&
        typeof key.pub === 'string' &&
        key.priv === undefined &&
        !this.#denylist.has(key.kid)
    );
    if (candidates.length === 0) {
      throw new joseErrors.JWKSNoMatchingKey();
    }
    if (candidates.length > 1) {
      throw new joseErrors.JWKSMultipleMatchingKeys();
    }
    return structuredClone(candidates[0] as JWK);
  }

  /** The cached set without its denied keys, rebuilt when the deny-list changed. */
  #localSet(): LocalKeySet {
    const version = this.#denylist.version;
    if (this.#local === undefined || this.#local.version !== version) {
      const keys = (this.#keys?.keys ?? []).filter(
        (key) => !this.#denylist.has(key.kid)
      );
      this.#local = { set: createLocalJWKSet({ keys }), version };
    }
    return this.#local.set;
  }

  /** Fetch the set, once for every lookup that waits on it. */
  #reload(): Promise<void> {
    if (this.#pending === undefined) {
      this.#lastFetchStartedAt = Date.now();
      this.#pending = this.#fetchSet().finally(() => {
        this.#pending = undefined;
      });
    }
    return this.#pending;
  }

  async #fetchSet(): Promise<void> {
    let response: Awaited<ReturnType<FetchLike>>;
    try {
      response = await this.#fetch(this.#url, {
        method: 'GET',
        // An HTTP cache between the guard and the authorization server must
        // not answer with a set the server has since changed.
        headers: {
          accept: 'application/jwk-set+json, application/json',
          'cache-control': 'no-cache',
        },
        signal: AbortSignal.timeout(JWKS_FETCH_TIMEOUT_MS),
        redirect: 'manual',
      });
    } catch (error) {
      throw error instanceof Error && error.name === 'TimeoutError'
        ? new joseErrors.JWKSTimeout()
        : error;
    }
    if (response.status !== 200) {
      throw new joseErrors.JOSEError(
        'Expected 200 OK from the JSON Web Key Set HTTP response'
      );
    }
    let document: unknown;
    try {
      document = await response.json();
    } catch {
      throw new joseErrors.JOSEError(
        'Failed to parse the JSON Web Key Set HTTP response as JSON'
      );
    }
    // Validates the set's shape (jose's `JWKSInvalid` otherwise) before it
    // replaces the cached one.
    createLocalJWKSet(document as JSONWebKeySet);
    this.#keys = structuredClone(document as JSONWebKeySet);
    this.#fetchedAt = Date.now();
    this.#local = undefined;
  }
}
