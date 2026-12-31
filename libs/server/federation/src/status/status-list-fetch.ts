import { gunzipSync } from 'node:zlib';

import {
  MAX_STATUS_LIST_TOKEN_BYTES,
  STATUS_LIST_TOKEN_MEDIA_TYPE,
} from './status-list-spec';

/**
 * The outbound HTTP seam of the status path (draft-14 §6, issue #297), and the
 * reading of what comes back through it.
 *
 * ## A seam, because this library makes no connection
 *
 * Whoever builds the checker supplies the {@link StatusListFetch}. The auth
 * server's goes through the egress client (ADR-019 Decision 8), which this
 * library must not depend on: it checks every address the list's host resolves
 * to and dials only a checked one, so an allowlisted name that resolves to a
 * private address is not fetched. The URI allowlist (`status-list-uri.ts`)
 * decides BEFORE it which URIs are fetched at all.
 *
 * It is also the part that must be faked: an endpoint that is down, one that
 * returns HTML, one that serves a token signed by the wrong key are all
 * properties of the response.
 *
 * ## What an implementation owes
 *
 * One GET with `Accept: application/statuslist+jwt` and `Accept-Encoding: gzip`,
 * under {@link StatusListFetchRequest.timeoutMs} for the whole exchange, reading
 * at most {@link MAX_STATUS_LIST_TOKEN_BYTES} of body, and following NO redirect:
 * the URI passed the operator's allowlist, and a redirect is the cheapest way to
 * leave it. An issuer that moves a list can put the new URI in the credential.
 * The response then goes, as it came, to {@link readStatusListResponse}, which
 * holds every rule about its content.
 */

/** What the orchestrator asks the transport to do. */
export interface StatusListFetchRequest {
  /** The status list URI — already allowlisted by the caller. */
  readonly uri: string;
  /** Abort budget for the whole exchange, in milliseconds. */
  readonly timeoutMs: number;
}

/**
 * The transport's answer.
 *
 * Deliberately poor. HTTP status codes, error messages and timing are NOT
 * surfaced: the caller turns any failure into the same refusal anyway, and a
 * richer result would invite a call site that branches on it — which is how a
 * status endpoint's 404 becomes distinguishable from its 500 in QAuth's own
 * responses.
 *
 * `not-sent` is refused exactly as `failed` is. It says that the reason lies on
 * this side, such as a transport with no room for the request, so the circuit
 * breaker does not hold it against an endpoint that was never asked.
 */
export type StatusListFetchResult =
  | { readonly outcome: 'ok'; readonly token: string }
  | { readonly outcome: 'failed' }
  | { readonly outcome: 'not-sent' };

/** The transport seam. Implementations must never throw. */
export type StatusListFetch = (
  request: StatusListFetchRequest
) => Promise<StatusListFetchResult>;

/**
 * A transport that fetches nothing.
 *
 * What a checker without one gets, so "no transport was wired up" refuses every
 * credential that needs a list, as `NO_STATUS_LIST_TRUST_ANCHORS` does for a
 * deployment without anchors.
 */
export const NO_STATUS_LIST_FETCH: StatusListFetch = async () => ({
  outcome: 'failed',
});

/** A status endpoint's response, as the transport received it. */
export interface StatusListHttpResponse {
  readonly status: number;
  /** Lower-case names. */
  readonly headers: Readonly<Record<string, string | undefined>>;
  /** The bytes of the body, its `Content-Encoding` not undone. */
  readonly body: Uint8Array;
}

/** Whether a `Content-Type` header names the Status List Token media type. */
function isStatusListMediaType(contentType: string | undefined): boolean {
  if (contentType === undefined) return false;
  // Strip parameters (`;charset=...`) and normalise case and whitespace.
  const [type] = contentType.split(';');
  return (type ?? '').trim().toLowerCase() === STATUS_LIST_TOKEN_MEDIA_TYPE;
}

/**
 * Undo the response's `Content-Encoding` under the same byte bound as the read.
 *
 * draft-14 §8.2 says the response SHOULD be gzip-encoded, so the request offers
 * `gzip`, and `gzip` or no coding at all is what is accepted.
 *
 * @returns the decoded body, or `undefined` for any other coding, a stream that
 * is not gzip, or one that would inflate past the bound.
 */
function decodeBody(
  body: Uint8Array,
  contentEncoding: string | undefined
): Uint8Array | undefined {
  const coding = (contentEncoding ?? 'identity').trim().toLowerCase();
  if (coding === 'identity') return body;
  if (coding !== 'gzip') return undefined;
  try {
    return gunzipSync(body, { maxOutputLength: MAX_STATUS_LIST_TOKEN_BYTES });
  } catch {
    return undefined;
  }
}

/**
 * Read a Status List Token out of a status endpoint's response (#297).
 *
 * Accepts a 200 with the Status List Token media type and a body within
 * {@link MAX_STATUS_LIST_TOKEN_BYTES}, before and after gzip is undone. A
 * redirect is not a 200.
 *
 * The `Content-Type` check is not pedantry. Without it, an endpoint that
 * answers with an HTML captive-portal page, an authentication redirect body, or
 * a JSON error object hands that text to the JWS parser, and every subsequent
 * failure is reported as "unverifiable token" — which is true but useless, and
 * hides a misconfiguration behind a security refusal.
 *
 * @param response - the response, its body as it came.
 * @returns the token, or `failed`. Never throws.
 */
export function readStatusListResponse(
  response: StatusListHttpResponse
): StatusListFetchResult {
  const { status, headers, body } = response;
  if (
    status !== 200 ||
    !isStatusListMediaType(headers['content-type']) ||
    body.byteLength > MAX_STATUS_LIST_TOKEN_BYTES
  ) {
    return { outcome: 'failed' };
  }

  const decoded = decodeBody(body, headers['content-encoding']);
  if (decoded === undefined) return { outcome: 'failed' };

  const token = Buffer.from(decoded).toString('utf8').trim();
  return token.length === 0 ? { outcome: 'failed' } : { outcome: 'ok', token };
}
