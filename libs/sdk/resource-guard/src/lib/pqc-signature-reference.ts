/**
 * The reference endpoint of hybrid tokens' detached signatures (ADR-022 §2,
 * #1232).
 *
 * `GET <endpoint>?digest=<d>` on the issuer, where `<d>` is the SHA-256 digest
 * of the token's JWS Signing Input, base64url without padding, answers the
 * token's ML-DSA signature as `pqc_signature` and `pqc_alg`, with no
 * credentials: the signature is not secret, and a party without the token
 * cannot compute its digest. `404` means the issuer keeps no signature for
 * the digest. The guard takes the endpoint from the issuer's authorization
 * server metadata (RFC 8414), `pqc_signature_endpoint`, and falls back to
 * `<issuer>/pqc/signature`, where QAuth serves it.
 *
 * The endpoint is no trust anchor: every signature it hands out is verified
 * against the ML-DSA key of the issuer's JWKS before it counts. A wrong
 * endpoint can only make the guard refuse.
 */

import { base64url } from 'jose';

import type { FetchLike } from '../types.js';
import { IntrospectionError } from './errors.js';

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
  const signingInput = new TextEncoder().encode(jws.slice(0, jws.lastIndexOf('.')));
  const digest = await globalThis.crypto.subtle.digest('SHA-256', signingInput);
  return base64url.encode(new Uint8Array(digest));
}

export interface PqcSignatureReferenceOptions {
  /** The issuer, without a trailing slash: the metadata's `issuer` must equal it. */
  readonly issuer: string;
  /** How long the endpoint read from the metadata is used before the metadata is read again. */
  readonly metadataMaxAgeMs: number;
  /** How long the fallback is used after the metadata could not be read, before it is read again. */
  readonly metadataRetryMs: number;
  /** Injectable fetch; defaults to the global `fetch`. */
  readonly fetch?: FetchLike;
}

/** Fetches a token's detached signature from the issuer's reference endpoint. */
export class PqcSignatureReference {
  readonly #issuer: string;
  readonly #fallback: string;
  readonly #metadataMaxAgeMs: number;
  readonly #metadataRetryMs: number;
  readonly #fetch: FetchLike;
  /** The endpoint in use, and until when (ms since the epoch). */
  #endpoint: { readonly url: string; readonly until: number } | undefined;
  /** The metadata read in flight, which every fetch that needs the endpoint waits on. */
  #pending: Promise<string> | undefined;

  constructor(options: PqcSignatureReferenceOptions) {
    this.#issuer = options.issuer;
    this.#fallback = `${options.issuer}${DEFAULT_ENDPOINT_PATH}`;
    this.#metadataMaxAgeMs = options.metadataMaxAgeMs;
    this.#metadataRetryMs = options.metadataRetryMs;
    this.#fetch = options.fetch ?? (globalThis.fetch as unknown as FetchLike);
  }

  /**
   * The issuer's answer for `digest`: its members (`pqc_signature`,
   * `pqc_alg`), unchecked, or `undefined` when the issuer keeps no signature
   * for it (`404`).
   *
   * @throws {IntrospectionError} when the endpoint cannot be reached, answers
   *   anything but `200` or `404` (a redirect included), sends a body that is
   *   not a JSON object, or takes longer than
   *   {@link PQC_SIGNATURE_FETCH_TIMEOUT_MS}: an outage of the authorization
   *   server, answered as an introspection outage is, never a verdict on the
   *   token.
   */
  async fetch(digest: string): Promise<Readonly<Record<string, unknown>> | undefined> {
    const signal = AbortSignal.timeout(PQC_SIGNATURE_FETCH_TIMEOUT_MS);
    const url = new URL(await this.#endpointUrl(signal));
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
      return undefined;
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
    if (typeof body !== 'object' || body === null || Array.isArray(body)) {
      throw new IntrospectionError('malformed post-quantum signature response');
    }
    return body as Readonly<Record<string, unknown>>;
  }

  /** The endpoint, read from the metadata as long as it may be used, and once for concurrent fetches. */
  #endpointUrl(signal: AbortSignal): Promise<string> {
    if (this.#endpoint !== undefined && Date.now() < this.#endpoint.until) {
      return Promise.resolve(this.#endpoint.url);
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
   * the document has none. A document that cannot be fetched, is not a JSON
   * object, names another issuer (RFC 8414 §3.3) or an endpoint that is not
   * an absolute `https` URL (`http` only for an `http` issuer) gives the
   * fallback too, for a shorter while. Never throws.
   */
  async #readMetadata(signal: AbortSignal): Promise<string> {
    let url: string | undefined;
    try {
      const response = await this.#fetch(`${this.#issuer}${METADATA_PATH}`, {
        method: 'GET',
        headers: { accept: 'application/json' },
        signal,
        redirect: 'manual',
      });
      if (response.status === 200) {
        const document: unknown = await response.json();
        if (
          typeof document === 'object' &&
          document !== null &&
          !Array.isArray(document) &&
          (document as Record<string, unknown>)['issuer'] === this.#issuer
        ) {
          const named = (document as Record<string, unknown>)['pqc_signature_endpoint'];
          url = named === undefined ? this.#fallback : this.#endpointOf(named);
        }
      }
    } catch {
      // Unreachable or malformed: the fallback, read again sooner.
    }
    const until = Date.now() + (url === undefined ? this.#metadataRetryMs : this.#metadataMaxAgeMs);
    this.#endpoint = { url: url ?? this.#fallback, until };
    return this.#endpoint.url;
  }

  /** The metadata's endpoint as a URL the guard calls, or `undefined` when it is not one. */
  #endpointOf(value: unknown): string | undefined {
    if (typeof value !== 'string' || !URL.canParse(value)) {
      return undefined;
    }
    const url = new URL(value);
    const issuerScheme = new URL(this.#issuer).protocol;
    if (url.protocol !== 'https:' && !(url.protocol === 'http:' && issuerScheme === 'http:')) {
      return undefined;
    }
    return url.href;
  }
}

function isTimeout(error: unknown): boolean {
  return error instanceof Error && error.name === 'TimeoutError';
}
