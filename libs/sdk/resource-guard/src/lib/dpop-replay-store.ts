/**
 * Where the guard remembers the DPoP proofs it accepted (RFC 9449 §11.1, #667).
 *
 * A proof is recorded under a hash of its key's thumbprint and its `jti` for
 * as long as it could still pass the `iat` check, and a proof already recorded
 * is refused as a replay. The check and the write are one step, so of two
 * requests racing with one proof exactly one wins.
 *
 * The default is {@link MemoryDpopReplayStore}, one per guard: it covers one
 * process. Several instances of a resource server share one store, or a proof
 * replayed at another instance passes there; the README shows the Redis
 * `SET … NX PX` pattern for that.
 */

import { ResourceGuardConfigError } from './errors.js';

/**
 * A replay store. Fail closed: when the store cannot answer, `record` rejects
 * and the guard refuses the proof, since a replay can no longer be ruled out.
 */
export interface DpopReplayStore {
  /**
   * Record `key` as used for `ttlMs` milliseconds, unless it is recorded
   * already. Resolves `true` when this call recorded it (the proof's first
   * use) and `false` when it was there (a replay). Rejects when the store
   * cannot answer. The key is a base64url SHA-256 hash, 43 characters, never
   * the raw `jti`.
   */
  record(key: string, ttlMs: number): Promise<boolean>;
}

/** Options for {@link MemoryDpopReplayStore}. */
export interface MemoryDpopReplayStoreOptions {
  /**
   * The most proofs the store holds at once. Default 100,000, about 20 MB.
   * A proof is held for three minutes and one second, so the default covers
   * about 550 accepted DPoP requests a second. While the store is full of
   * proofs still in their window, a new proof is refused
   * (`replay-store-unavailable`) rather than one of them forgotten, which
   * would let it be replayed.
   */
  readonly maxEntries?: number;
}

/** The default {@link MemoryDpopReplayStoreOptions.maxEntries}. */
const DEFAULT_MAX_ENTRIES = 100_000;

/**
 * A bounded replay store in this process's memory. Entries expire on their
 * own; the oldest are dropped first, when a record finds the store full and
 * on every record that finds expired entries at the front.
 */
export class MemoryDpopReplayStore implements DpopReplayStore {
  private readonly maxEntries: number;
  /** Expiry, epoch milliseconds, per key, in the order the keys were recorded. */
  private readonly entries = new Map<string, number>();

  /**
   * @throws {ResourceGuardConfigError} when `maxEntries` is not a positive
   *   whole number.
   */
  constructor(options: MemoryDpopReplayStoreOptions = {}) {
    const maxEntries = options.maxEntries ?? DEFAULT_MAX_ENTRIES;
    if (!Number.isSafeInteger(maxEntries) || maxEntries <= 0) {
      throw new ResourceGuardConfigError(
        '`maxEntries` must be a positive whole number'
      );
    }
    this.maxEntries = maxEntries;
  }

  /** How many proofs the store holds now, expired ones not yet dropped included. */
  get size(): number {
    return this.entries.size;
  }

  async record(key: string, ttlMs: number): Promise<boolean> {
    const now = Date.now();
    this.dropExpired(now);
    const expiry = this.entries.get(key);
    if (expiry !== undefined && expiry > now) {
      return false;
    }
    // An expired entry the front sweep did not reach: drop it, so the key is
    // recorded again at the back, in order.
    this.entries.delete(key);
    if (this.entries.size >= this.maxEntries) {
      throw new Error('The DPoP replay store is full');
    }
    this.entries.set(key, now + ttlMs);
    return true;
  }

  /**
   * Drop the expired entries at the front. Every proof gets the same lifetime,
   * so the keys are in expiry order and the sweep stops at the first one still
   * live: each entry is dropped once, in time proportional to the drop.
   */
  private dropExpired(now: number): void {
    for (const [key, expiry] of this.entries) {
      if (expiry > now) {
        return;
      }
      this.entries.delete(key);
    }
  }
}
