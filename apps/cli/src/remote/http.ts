import { CliError } from '../errors';
import type { Runtime } from '../runtime';
import type { DpopKey } from './dpop';

/**
 * ONE HTTP REQUEST WITH A DPoP PROOF (RFC 9449): to the token endpoint, or
 * to the admin API with the token the proof's `ath` names.
 *
 * - Every request gets a fresh proof, with the server's latest `DPoP-Nonce`
 *   when it gave one (§8, §9). A request answered `use_dpop_nonce` is sent
 *   once more with the nonce the answer carries, its body made again.
 * - No redirect is followed: neither the token endpoint nor the admin API
 *   redirects, and a token or a proof must reach no other URL.
 * - A request that gets no answer within {@link REQUEST_TIMEOUT_MS} fails.
 */

/** How long one request may take before the CLI gives up on it. */
export const REQUEST_TIMEOUT_MS = 60_000;

/** One request to send with a proof. */
export interface DpopRequest {
  readonly method: 'GET' | 'POST';
  readonly url: string;
  readonly headers?: Readonly<Record<string, string>>;
  /**
   * The body, or how to make it for each attempt: a token request's client
   * assertion is spent once the server reads it, so a retry needs a new one.
   */
  readonly body?: string | (() => string);
  /** The access token the request carries under the `DPoP` scheme. */
  readonly accessToken?: string;
}

/** The nonces each origin gave, newest last. */
export type NonceStore = Map<string, string>;

/** Whether `response` asks for the proof to carry a nonce (RFC 9449 §8, §9). */
async function asksForNonce(response: Response): Promise<boolean> {
  if (response.status !== 400 && response.status !== 401) return false;
  const challenge = response.headers.get('www-authenticate') ?? '';
  if (/error="use_dpop_nonce"/.test(challenge)) return true;
  try {
    const body = (await response.clone().json()) as { error?: unknown };
    return body.error === 'use_dpop_nonce';
  } catch {
    return false;
  }
}

/** Send `request` once, with a proof carrying `nonce` when there is one. */
async function sendOnce(
  runtime: Runtime,
  key: DpopKey,
  request: DpopRequest,
  nonce: string | undefined
): Promise<Response> {
  const proof = key.proof(
    {
      method: request.method,
      url: request.url,
      ...(request.accessToken === undefined
        ? {}
        : { accessToken: request.accessToken }),
      ...(nonce === undefined ? {} : { nonce }),
    },
    runtime.now()
  );
  const body =
    typeof request.body === 'function' ? request.body() : request.body;
  try {
    return await runtime.fetch(request.url, {
      method: request.method,
      headers: {
        ...request.headers,
        ...(request.accessToken === undefined
          ? {}
          : { authorization: `DPoP ${request.accessToken}` }),
        dpop: proof,
      },
      ...(body === undefined ? {} : { body }),
      redirect: 'error',
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });
  } catch (error) {
    const code = (error as { cause?: { code?: unknown } }).cause?.code;
    const reason = typeof code === 'string' ? code : (error as Error).name;
    throw new CliError(
      `${request.method} ${new URL(request.url).origin} failed: no answer (${reason}).`
    );
  }
}

/** Send `request` with a DPoP proof, and once more with a nonce when the server asks for one. */
export async function sendWithProof(
  runtime: Runtime,
  key: DpopKey,
  nonces: NonceStore,
  request: DpopRequest
): Promise<Response> {
  const origin = new URL(request.url).origin;
  let response = await sendOnce(runtime, key, request, nonces.get(origin));
  const given = response.headers.get('dpop-nonce');
  if (given !== null && given !== '') {
    nonces.set(origin, given);
    if (await asksForNonce(response)) {
      response = await sendOnce(runtime, key, request, given);
      const next = response.headers.get('dpop-nonce');
      if (next !== null && next !== '') nonces.set(origin, next);
    }
  }
  return response;
}
