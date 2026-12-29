import { LoginError, type LoginErrorCode } from './errors.js';

/**
 * The SDK's calls to the authorization server: bounded in time and size,
 * never following a redirect (a token request that followed one would carry
 * the client's credentials to wherever it pointed).
 */

/** The `fetch` the SDK calls: the platform's, or one a host passes in. */
export type FetchLike = (
  input: string,
  init?: RequestInit
) => Promise<Response>;

/** The largest response body read, in bytes. */
export const MAX_RESPONSE_BYTES = 256 * 1024;

/** The limits of one call. */
export interface HttpLimits {
  readonly fetch: FetchLike;
  readonly timeoutMs: number;
}

/** A response's status, headers and JSON body. */
export interface JsonResponse {
  readonly status: number;
  readonly headers: Headers;
  readonly body: unknown;
}

/**
 * The body of `response` (or of a request) as text, refusing one longer than
 * `maxBytes`, {@link MAX_RESPONSE_BYTES} by default.
 */
export async function boundedText(
  response: Request | Response,
  maxBytes: number = MAX_RESPONSE_BYTES
): Promise<string> {
  const declared = Number(response.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > maxBytes) {
    await response.body?.cancel();
    throw new RangeError('response body too large');
  }
  if (response.body === null) return '';
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let length = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    length += value.byteLength;
    if (length > maxBytes) {
      await reader.cancel();
      throw new RangeError('response body too large');
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(bytes);
}

/**
 * Call `url` and read a JSON body. A transport failure, a timeout or a body
 * too large is a `network_error`; a body that is not JSON is `notJson`, the
 * code the caller names for it. The status is the caller's to judge.
 */
export async function requestJson(
  limits: HttpLimits,
  url: string,
  init: RequestInit,
  notJson: LoginErrorCode
): Promise<JsonResponse> {
  let response: Response;
  let text: string;
  try {
    response = await limits.fetch(url, {
      ...init,
      redirect: 'manual',
      signal: AbortSignal.timeout(limits.timeoutMs),
    });
    text = await boundedText(response);
  } catch {
    // The cause is left out on purpose: a transport error can quote the
    // request it failed on, and that request may carry credentials.
    throw new LoginError('network_error');
  }
  let body: unknown;
  try {
    body = text === '' ? undefined : JSON.parse(text);
  } catch {
    throw new LoginError(notJson, { upstreamStatus: response.status });
  }
  return { status: response.status, headers: response.headers, body };
}

/**
 * A `fetch` for jose's remote JWKS: the same limits, the body read through
 * {@link boundedText} and handed back as a fresh response.
 */
export function boundedFetch(limits: HttpLimits): FetchLike {
  return async (url, init) => {
    const response = await limits.fetch(url, {
      ...init,
      redirect: 'manual',
      signal: AbortSignal.timeout(limits.timeoutMs),
    });
    const text = await boundedText(response);
    return new Response(text, {
      status: response.status,
      headers: response.headers,
    });
  };
}

/** The hosts on which plain `http` is allowed: this machine's loopback names. */
const LOOPBACK_HOSTS: ReadonlySet<string> = new Set([
  'localhost',
  '127.0.0.1',
  '[::1]',
]);

/** Whether `url` is plain `http` on a loopback host, the only `http` the client accepts. */
export function isPlainLoopback(url: URL): boolean {
  return url.protocol === 'http:' && LOOPBACK_HOSTS.has(url.hostname);
}
