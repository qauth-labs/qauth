/**
 * The reference endpoint of hybrid tokens' detached signatures (ADR-022 §2,
 * #1232).
 *
 * `GET <endpoint>?digest=<d>` on the issuer, where `<d>` is the SHA-256 digest
 * of the token's JWS Signing Input, base64url without padding, answers the
 * token's ML-DSA signature as `pqc_signature` and `pqc_alg`, and its SLH-DSA
 * signature, when it has one, as `pqc_hbs_signature` and `pqc_hbs_alg`
 * (#1248), about 29 KB in all, with no credentials: the signature is not secret, and a party without the token
 * cannot compute its digest. `404` means the issuer keeps no signature for
 * the digest. The guard takes the endpoint from the issuer's authorization
 * server metadata (RFC 8414), `pqc_signature_endpoint`, and falls back to
 * `<issuer>/pqc/signature`, where QAuth serves it.
 *
 * The endpoint is no trust anchor: every signature it hands out is verified
 * against the issuer's JWKS key of its algorithm before it counts. A wrong
 * endpoint can only make the guard refuse.
 */

import { base64url } from 'jose';

import type { FetchLike } from '../types.js';
import { IntrospectionError } from './errors.js';
import { keepsHttpsRule } from './plain-http.js';

/**
 * How long one fetch of a signature may take, in milliseconds, the metadata
 * read before it and the body included: as long as an introspection call may
 * (`introspection-validator.ts`). A stalled issuer fails the request with an
 * {@link IntrospectionError}, as an introspection outage does.
 */
export const PQC_SIGNATURE_FETCH_TIMEOUT_MS = 5_000;

/** Where the RFC 8414 metadata is read, under the issuer, as the guard's other defaults are built. */
const METADATA_PATH = '/.well-known/oauth-authorization-server';

/** Where QAuth serves the endpoint, under the issuer: the fallback. */
const DEFAULT_ENDPOINT_PATH = '/pqc/signature';

/** The SHA-256 digest of a compact JWS's Signing Input, base64url without padding: 43 characters. */
export async function signingInputDigest(jws: string): Promise<string> {
  // The JWS Signing Input (RFC 7515 §5.1): the token up to its last full
  // stop, as ASCII bytes, the same bytes both of its signatures cover.
  const signingInput = new TextEncoder().encode(
    jws.slice(0, jws.lastIndexOf('.'))
  );
  const digest = await globalThis.crypto.subtle.digest('SHA-256', signingInput);
  return base64url.encode(new Uint8Array(digest));
}

/** What the reference endpoint answered for a digest. */
export interface PqcSignatureAnswer {
  /**
   * Its members (`pqc_signature`, `pqc_alg`, `pqc_hbs_signature`,
   * `pqc_hbs_alg`), unchecked, or `undefined` when
   * the issuer keeps no signature for the digest (`404`).
   */
  readonly transport: Readonly<Record<string, unknown>> | undefined;
  /**
   * Whether the answer holds for as long as the token does. `false` only for
   * a `404` from the fallback the guard turned to because it could not read
   * the issuer's metadata, which may name another endpoint: the token is
   * refused, and the answer is not kept.
   */
  readonly lasting: boolean;
}

export interface PqcSignatureReferenceOptions {
  /** The issuer, without a trailing slash: the metadata's `issuer` must equal it. */
  readonly issuer: string;
  /** How long the endpoint read from the metadata is used before the metadata is read again. */
  readonly metadataMaxAgeMs: number;
  /** How long the fallback is used after the metadata could not be read, before it is read again. */
  readonly metadataRetryMs: number;
  /** Whether plain `http` is intended on any host (`dangerouslyAllowPlainHttp`), not on loopback alone. */
  readonly allowPlainHttp: boolean;
  /** Injectable fetch; defaults to the global `fetch`. */
  readonly fetch?: FetchLike;
}

/** Fetches a token's detached signature from the issuer's reference endpoint. */
export class PqcSignatureReference {
  readonly #issuer: string;
  readonly #fallback: string;
  readonly #metadataMaxAgeMs: number;
  readonly #metadataRetryMs: number;
  readonly #allowPlainHttp: boolean;
  readonly #fetch: FetchLike;
  /** The endpoint in use, until when (ms since the epoch), and whether the issuer said so. */
  #endpoint: Endpoint | undefined;
  /** The metadata read in flight, which every fetch that needs the endpoint waits on. */
  #pending: Promise<Endpoint> | undefined;

  constructor(options: PqcSignatureReferenceOptions) {
    this.#issuer = options.issuer;
    this.#fallback = `${options.issuer}${DEFAULT_ENDPOINT_PATH}`;
    this.#metadataMaxAgeMs = options.metadataMaxAgeMs;
    this.#metadataRetryMs = options.metadataRetryMs;
    this.#allowPlainHttp = options.allowPlainHttp;
    this.#fetch = options.fetch ?? (globalThis.fetch as unknown as FetchLike);
  }

  /**
   * The issuer's answer for `digest`: its members, or none (`404`).
   *
   * @throws {IntrospectionError} when the endpoint cannot be reached, answers
   *   anything but `200` or `404` (a redirect included), sends a body that is
   *   not a JSON object with a `pqc_signature` string, or takes longer than
   *   {@link PQC_SIGNATURE_FETCH_TIMEOUT_MS}: an outage of the authorization
   *   server, answered as an introspection outage is, never a verdict on the
   *   token.
   */
  async fetch(digest: string): Promise<PqcSignatureAnswer> {
    const signal = AbortSignal.timeout(PQC_SIGNATURE_FETCH_TIMEOUT_MS);
    const endpoint = await this.#endpointOfIssuer(signal);
    const url = new URL(endpoint.url);
    url.searchParams.set('digest', digest);
    let response: Awaited<ReturnType<FetchLike>>;
    try {
      response = await this.#fetch(url.href, {
        method: 'GET',
        headers: { accept: 'application/json' },
        signal,
        redirect: 'manual',
      });
    } catch (error) {
      throw new IntrospectionError(
        isTimeout(error)
          ? 'post-quantum signature request timed out'
          : `post-quantum signature endpoint unreachable: ${error instanceof Error ? error.message : String(error)}`
      );
    }
    if (response.status === 404) {
      return { transport: undefined, lasting: endpoint.settled };
    }
    if (response.status !== 200) {
      throw new IntrospectionError(
        `post-quantum signature request failed with status ${response.status}`
      );
    }
    let body: unknown;
    try {
      body = await response.json();
    } catch (error) {
      throw new IntrospectionError(
        isTimeout(error)
          ? 'post-quantum signature request timed out'
          : 'malformed post-quantum signature response'
      );
    }
    // A `200` hands out a signature: one without it is no answer about the
    // token, and keeping it as one would refuse the token until it expires.
    const signature =
      typeof body === 'object' && body !== null && !Array.isArray(body)
        ? (body as Record<string, unknown>)['pqc_signature']
        : undefined;
    if (typeof signature !== 'string' || signature.length === 0) {
      throw new IntrospectionError('malformed post-quantum signature response');
    }
    return {
      transport: body as Readonly<Record<string, unknown>>,
      lasting: true,
    };
  }

  /** The endpoint, read from the metadata as long as it may be used, and once for concurrent fetches. */
  #endpointOfIssuer(signal: AbortSignal): Promise<Endpoint> {
    if (this.#endpoint !== undefined && Date.now() < this.#endpoint.until) {
      return Promise.resolve(this.#endpoint);
    }
    if (this.#pending === undefined) {
      this.#pending = this.#readMetadata(signal).finally(() => {
        this.#pending = undefined;
      });
    }
    return this.#pending;
  }

  /**
   * `pqc_signature_endpoint` from the issuer's metadata, or the fallback when
   * the document has none or the issuer serves none (`404`): both settled. A
   * document that cannot be fetched, is not a JSON object, names another
   * issuer (RFC 8414 §3.3) or an endpoint {@link #endpointOf} refuses gives
   * the fallback too, unsettled. The metadata is read again after
   * `metadataMaxAgeMs` when it named an endpoint or none, and after
   * `metadataRetryMs` otherwise. Never throws.
   */
  async #readMetadata(signal: AbortSignal): Promise<Endpoint> {
    let url: string | undefined;
    let served = true;
    try {
      const response = await this.#fetch(`${this.#issuer}${METADATA_PATH}`, {
        method: 'GET',
        headers: { accept: 'application/json' },
        signal,
        redirect: 'manual',
      });
      served = response.status !== 404;
      if (response.status === 200) {
        const document: unknown = await response.json();
        if (
          typeof document === 'object' &&
          document !== null &&
          !Array.isArray(document) &&
          (document as Record<string, unknown>)['issuer'] === this.#issuer
        ) {
          const named = (document as Record<string, unknown>)[
            'pqc_signature_endpoint'
          ];
          // The guard calls the fallback whether or not the document names it.
          url =
            named === undefined || named === this.#fallback
              ? this.#fallback
              : this.#endpointOf(named);
        }
      }
    } catch {
      // Unreachable or malformed: the fallback, unsettled, read again sooner.
    }
    const until =
      Date.now() +
      (url === undefined ? this.#metadataRetryMs : this.#metadataMaxAgeMs);
    this.#endpoint = {
      url: url ?? this.#fallback,
      until,
      settled: url !== undefined || !served,
    };
    return this.#endpoint;
  }

  /**
   * The metadata's endpoint as a URL the guard calls, or `undefined` when it is
   * not one: it keeps the rule of the configured addresses (`plain-http.ts`),
   * and an `https` issuer never moves the guard to plain `http`.
   */
  #endpointOf(value: unknown): string | undefined {
    if (typeof value !== 'string' || !URL.canParse(value)) {
      return undefined;
    }
    const url = new URL(value);
    if (
      url.protocol === 'http:' &&
      new URL(this.#issuer).protocol !== 'http:'
    ) {
      return undefined;
    }
    return keepsHttpsRule(url, this.#allowPlainHttp) ? url.href : undefined;
  }
}

/** The endpoint in use. */
interface Endpoint {
  readonly url: string;
  /** Until when it is used before the metadata is read again, in ms since the epoch. */
  readonly until: number;
  /** Whether the issuer's metadata said so: a `404` from an unsettled endpoint is not kept. */
  readonly settled: boolean;
}

function isTimeout(error: unknown): boolean {
  return error instanceof Error && error.name === 'TimeoutError';
}
