import { oauthErrorCode } from '../errors.js';
import type { JsonResponse } from '../http.js';
import { type OfferedSteps, readStepView, type StepView } from './steps.js';

/**
 * The answers of the authorization challenge endpoint (ADR-017 Decision 3),
 * read once here for every round (#717). They are told apart by `error`, never
 * by status: a `403` is the next step, a browser, or neither. The status
 * decides one thing only, whether `temporarily_unavailable` is a throttle
 * (`429`) or an outage. `test-vectors/first-party/challenge-response.json`
 * runs through {@link readChallengeAnswer}.
 */

/** An `auth_session` handle: 32 random bytes, base64url. */
const AUTH_SESSION = /^[A-Za-z0-9_-]{43}$/;

/** An authorization code: printable ASCII, bounded. */
const CODE = /^[!-~]{1,2048}$/;

/** What an answer of the endpoint means. */
export type ChallengeAnswer =
  | { readonly kind: 'code'; readonly code: string }
  | {
      readonly kind: 'step';
      readonly authSession: string;
      readonly step: StepView;
    }
  | { readonly kind: 'redirect_to_web' }
  /** The sign-in is over: its handle expired, was used, or ran out of attempts. */
  | { readonly kind: 'session_expired' }
  /** `authSession` is there when this round used the handle up and the sign-in may go on. */
  | {
      readonly kind: 'throttled';
      readonly retryAfter: number;
      readonly authSession?: string;
    }
  /** An outage. A later round's handle is spent or its sign-in over, so there is none to present next. */
  | { readonly kind: 'unavailable'; readonly retryAfter?: number }
  /** Nothing that an authorization challenge endpoint answers, such as a gateway's error page. */
  | { readonly kind: 'unreadable' }
  | {
      readonly kind: 'fault';
      readonly code: 'iss_mismatch' | 'invalid_response' | 'request_refused';
      readonly oauthError?: string;
    };

/** The wait to assume when a throttle names none, in seconds. */
const DEFAULT_RETRY_SECONDS = 5;

/** `Retry-After` in seconds, at most a day; `undefined` when it is absent or a date. */
export function retryAfterOf(headers: Headers): number | undefined {
  const value = headers.get('retry-after')?.trim();
  return value !== undefined && /^[0-9]{1,9}$/.test(value)
    ? Math.min(Number(value), 86_400)
    : undefined;
}

/** What `response` means, for the server whose pinned issuer is `issuer`. */
export function readChallengeAnswer(
  response: JsonResponse,
  issuer: string
): ChallengeAnswer {
  const body =
    typeof response.body === 'object' &&
    response.body !== null &&
    !Array.isArray(response.body)
      ? (response.body as Record<string, unknown>)
      : {};
  const { iss, error, authorization_code: code, auth_session: handle } = body;
  if (error === undefined && code === undefined) return { kind: 'unreadable' };
  // Before anything in the answer is acted on, its code above all: an answer
  // that does not name the pinned issuer is not this server's (RFC 9207).
  if (iss !== issuer) {
    return iss === undefined && code === undefined && response.status >= 500
      ? { kind: 'unreadable' }
      : { kind: 'fault', code: 'iss_mismatch' };
  }
  if (error === undefined) {
    return typeof code === 'string' && CODE.test(code)
      ? { kind: 'code', code }
      : { kind: 'fault', code: 'invalid_response' };
  }
  const authSession =
    typeof handle === 'string' && AUTH_SESSION.test(handle)
      ? handle
      : undefined;
  switch (error) {
    case 'insufficient_authorization': {
      const step = readStepView(body as OfferedSteps);
      return authSession === undefined || step === undefined
        ? { kind: 'fault', code: 'invalid_response' }
        : { kind: 'step', authSession, step };
    }
    case 'redirect_to_web':
      return { kind: 'redirect_to_web' };
    case 'invalid_session':
      return { kind: 'session_expired' };
    case 'server_error':
    case 'temporarily_unavailable': {
      const retryAfter = retryAfterOf(response.headers);
      if (error === 'temporarily_unavailable' && response.status === 429) {
        return {
          kind: 'throttled',
          retryAfter: retryAfter ?? DEFAULT_RETRY_SECONDS,
          ...(authSession === undefined ? {} : { authSession }),
        };
      }
      return {
        kind: 'unavailable',
        ...(retryAfter === undefined ? {} : { retryAfter }),
      };
    }
    default: {
      const oauthError = oauthErrorCode(error);
      return {
        kind: 'fault',
        code: 'request_refused',
        ...(oauthError === undefined ? {} : { oauthError }),
      };
    }
  }
}
