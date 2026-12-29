/**
 * The guard's cache of introspection answers (#750).
 *
 * QAuth's standard for resource servers (`operate/token-checks` in the docs,
 * ADR-014 §6 as amended 2026-12-05) lets a resource server keep an
 * introspection answer for at most 60 seconds and never past the token's
 * `exp`, keyed by a hash of the token. So a token is introspected at most
 * once a minute however often it is presented, and a resource server's
 * introspection budget at the AS is spent per distinct token, not per
 * request.
 *
 * What is kept is the AS's answer, not the verdict drawn from it: the
 * validator reads every kept answer again exactly as it read the fresh one,
 * from a copy, so no caller can change what another gets.
 *
 * - An `active` answer is kept until the shorter of the cache's maximum age
 *   and the `exp` it reports. One with no numeric `exp` is not kept: nothing
 *   says when the token ends.
 * - An inactive answer is kept for the maximum age. It only refuses, so
 *   keeping it can refuse for longer but never accept.
 * - A failed call is no answer and is never kept: the next request asks again.
 *
 * Tokens are keyed by a SHA-256 digest, so the cache holds no bearer token.
 * Of a token nobody checked first, the digest is of the whole compact token,
 * its signature included, so one whose signature differs from a kept one's is
 * never answered from that one's entry. Of a token whose signature the guard
 * verified itself, it is of the signing input alone: a signature may be
 * written in more than one way that verifies, and each names the same token.
 */

import { base64url } from 'jose';

/** The most an introspection answer may be kept, in milliseconds: QAuth's rule. */
export const INTROSPECTION_CACHE_MAX_AGE_MS = 60_000;

/**
 * How many tokens' answers one guard keeps. An answer of a hybrid token
 * carries its detached signatures, about 29 KB with the hash-based one, so
 * the cache stays under about 30 MB; past it, the answer kept longest goes
 * first, and its token is asked about again.
 */
export const INTROSPECTION_CACHE_SIZE = 1_000;

/** An introspection answer, as the AS sent it: a JSON object. */
export type IntrospectionAnswer = Readonly<Record<string, unknown>>;

/** The key a token's answer is kept under: the SHA-256 digest of the token, base64url. */
export async function introspectionCacheKey(token: string): Promise<string> {
  const digest = await globalThis.crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(token)
  );
  return base64url.encode(new Uint8Array(digest));
}

/**
 * The key of a token whose signature the caller has verified: the digest of
 * its signing input, header and payload, prefixed so that it never meets a
 * whole token's key.
 */
export async function verifiedTokenCacheKey(token: string): Promise<string> {
  return `verified:${await introspectionCacheKey(token.slice(0, token.lastIndexOf('.')))}`;
}

interface KeptAnswer {
  readonly answer: IntrospectionAnswer;
  readonly expiresAtMs: number;
}

export interface IntrospectionAnswerCacheOptions {
  /** The most an answer is kept, in ms: at most {@link INTROSPECTION_CACHE_MAX_AGE_MS}. */
  readonly maxAgeMs: number;
  /** How many answers are kept. Defaults to {@link INTROSPECTION_CACHE_SIZE}. */
  readonly maxEntries?: number;
}

/** Introspection answers kept per token, by the rule above. */
export class IntrospectionAnswerCache {
  readonly #maxAgeMs: number;
  readonly #maxEntries: number;
  readonly #entries = new Map<string, KeptAnswer>();
  readonly #pending = new Map<string, Promise<IntrospectionAnswer>>();

  constructor(options: IntrospectionAnswerCacheOptions) {
    this.#maxAgeMs = options.maxAgeMs;
    this.#maxEntries = options.maxEntries ?? INTROSPECTION_CACHE_SIZE;
  }

  /** The answer kept for `key`, or `undefined` when none is, or it has expired. */
  get(key: string): IntrospectionAnswer | undefined {
    const entry = this.#entries.get(key);
    if (entry === undefined) {
      return undefined;
    }
    if (entry.expiresAtMs <= Date.now()) {
      this.#entries.delete(key);
      return undefined;
    }
    return entry.answer;
  }

  /**
   * `introspect`'s answer for `key`, kept by the rule above, and shared by
   * every caller that asks for the same key while the call is under way: a
   * burst of requests with a new token costs one introspection, not one
   * each. The shared call is forgotten once it settles, so a failed one is
   * made again by the next request.
   */
  answerOnce(
    key: string,
    introspect: () => Promise<IntrospectionAnswer>
  ): Promise<IntrospectionAnswer> {
    const pending = this.#pending.get(key);
    if (pending !== undefined) {
      return pending;
    }
    const started = introspect().then((answer) => {
      this.#keep(key, answer);
      return answer;
    });
    this.#pending.set(key, started);
    const forget = (): void => {
      this.#pending.delete(key);
    };
    started.then(forget, forget);
    return started;
  }

  /** Forget the answer kept for `key`, so the next request asks the AS again. */
  forget(key: string): void {
    this.#entries.delete(key);
  }

  /** How many answers are kept, expired ones not yet dropped included. */
  get size(): number {
    return this.#entries.size;
  }

  #keep(key: string, answer: IntrospectionAnswer): void {
    const now = Date.now();
    let expiresAtMs = now + this.#maxAgeMs;
    if (answer['active']) {
      const exp = answer['exp'];
      if (typeof exp !== 'number' || !Number.isFinite(exp)) {
        return;
      }
      expiresAtMs = Math.min(expiresAtMs, exp * 1000);
    }
    if (expiresAtMs <= now) {
      return;
    }
    this.#entries.delete(key);
    while (this.#entries.size >= this.#maxEntries) {
      const oldest = this.#entries.keys().next();
      if (oldest.done === true) break;
      this.#entries.delete(oldest.value);
    }
    this.#entries.set(key, { answer, expiresAtMs });
  }
}
