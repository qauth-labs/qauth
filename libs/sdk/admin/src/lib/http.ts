import { type DpopKey, type DpopNonces, dpopProof } from './dpop.js';
import type { FetchLike } from './types.js';

/**
 * One request with a DPoP proof (RFC 9449), sent again once when the server
 * asks for a nonce (§8 at the token endpoint, §9 at a resource). Every
 * request of the client goes through here: no redirect is followed, since
 * the token and the proof would go with it, and each has a time limit.
 */

/** What every request of one client shares. */
export interface HttpContext {
  readonly fetch: FetchLike;
  readonly dpopKey: () => Promise<DpopKey>;
  readonly nonces: DpopNonces;
  /** The time limit of each request, in milliseconds. */
  readonly timeoutMs: number;
}

/** One request. */
export interface ProofRequest {
  readonly method: string;
  readonly url: string;
  readonly headers: Record<string, string>;
  /**
   * The body, made for each attempt: a retry with a nonce needs a new client
   * assertion, since the server spends an assertion's `jti` before it checks
   * the proof.
   */
  readonly body?: () => RequestBody | Promise<RequestBody>;
  /** The access token it presents under the `DPoP` scheme, if any. */
  readonly accessToken?: string;
  readonly signal?: AbortSignal;
}

/** A request's body, and the credentials it holds, such as a client assertion. */
export interface RequestBody {
  readonly text: string;
  readonly secrets?: readonly string[];
}

/** One request as sent: the answer, and the credentials it carried, which no error may repeat. */
export interface SentRequest {
  readonly response: Response;
  readonly secrets: readonly string[];
}

/** Whether `response` asks for a DPoP nonce: the token endpoint's 400, or a resource's 401. */
async function asksForNonce(response: Response): Promise<boolean> {
  if (response.status === 401) {
    const challenge = response.headers.get('www-authenticate') ?? '';
    return /(^|[\s,])error="?use_dpop_nonce"?/i.test(challenge);
  }
  if (response.status !== 400) return false;
  try {
    const body = (await response.clone().json()) as { error?: unknown } | null;
    return body?.error === 'use_dpop_nonce';
  } catch {
    return false;
  }
}

function signalOf(
  timeoutMs: number,
  signal: AbortSignal | undefined
): AbortSignal {
  const timeout = AbortSignal.timeout(timeoutMs);
  return signal === undefined ? timeout : AbortSignal.any([signal, timeout]);
}

/** Send `request` with a proof of the client's key, and once more if the server asks for a nonce. */
export async function sendWithProof(
  context: HttpContext,
  request: ProofRequest
): Promise<SentRequest> {
  const key = await context.dpopKey();
  const secrets: string[] = [];
  if (request.accessToken !== undefined) secrets.push(request.accessToken);
  let nonce = context.nonces.get(request.url);
  for (let attempt = 0; ; attempt += 1) {
    const proof = await dpopProof(key, {
      method: request.method,
      url: request.url,
      ...(request.accessToken === undefined
        ? {}
        : { accessToken: request.accessToken }),
      ...(nonce === undefined ? {} : { nonce }),
    });
    const made = request.body === undefined ? undefined : await request.body();
    const body = made?.text;
    secrets.push(proof, ...(made?.secrets ?? []));
    const headers: Record<string, string> = { ...request.headers, dpop: proof };
    if (request.accessToken !== undefined)
      headers['authorization'] = `DPoP ${request.accessToken}`;
    const response = await context.fetch(request.url, {
      method: request.method,
      headers,
      ...(body === undefined ? {} : { body }),
      // Server to server: no cookie, and never a redirect, which would carry the credentials on.
      credentials: 'omit',
      redirect: 'manual',
      signal: signalOf(context.timeoutMs, request.signal),
    });
    const fresh = context.nonces.remember(request.url, response.headers);
    if (
      attempt === 0 &&
      fresh !== undefined &&
      fresh !== nonce &&
      (await asksForNonce(response))
    ) {
      nonce = fresh;
      await response.body?.cancel();
      continue;
    }
    return { response, secrets };
  }
}
