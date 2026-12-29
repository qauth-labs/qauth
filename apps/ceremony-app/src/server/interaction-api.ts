import {
  createInteractionClient,
  type Interaction,
  UnexpectedStatusError,
} from '@qauth-labs/shared-interaction-client';

import { INTERACTION_ID_PATTERN } from '../contract';

/**
 * The ceremony app's one call to the Interaction API (ADR-019 Decision 6):
 * read the current step of an interaction with its id alone. The typed client
 * is `@qauth-labs/shared-interaction-client`, generated from the published
 * contract; this module adds the base URL, a time limit and one result type a
 * page can branch on.
 *
 * The app's server holds no flow cookie (the proxy strips QAuth's cookies from
 * `/ui/*`), no secret and no key, so the read carries none of them, and its
 * answer holds no personal data. It cannot answer a step: the browser posts
 * each answer to the auth server itself, with the step's CSRF value.
 */

/** How long a step read may take before the page says the service is not answering. */
export const STEP_READ_TIMEOUT_MS = 5_000;

/** What a step read gave. */
export type StepRead =
  /** The interaction as its current step shows it. */
  | { readonly kind: 'step'; readonly interaction: Interaction }
  /**
   * No interaction to show: the API answered `410` (expired, ended, unknown,
   * or of another realm), or the id is not an interaction id, which the API
   * would answer the same and the app does not send.
   */
  | {
      readonly kind: 'ended';
      /** The problem's `trace_id`: the id the auth server logged the read under (#708). */
      readonly apiTraceId?: string;
    }
  /** The API answered with a problem it declares: `421`, `429`, `500` or `503`. */
  | {
      readonly kind: 'refused';
      readonly status: number;
      /** The problem's `code`, for the log. */
      readonly code?: string;
      /** The problem's `trace_id`: the id the auth server logged the read under. */
      readonly apiTraceId?: string;
    }
  /** No answer the contract declares: no connection, a time-out, or another status. */
  | { readonly kind: 'unreachable'; readonly reason: string };

/**
 * The base URL of the Interaction API from `INTERACTION_API_URL`: an `http`
 * or `https` origin, such as `http://auth-server:3000` or the realm origin.
 * No path, query or fragment, since the API's paths start at the root, and no
 * user name or password, since the app holds no secret.
 *
 * @throws Error naming the problem; `node-entry.ts` then stops before listening.
 */
export function parseInteractionApiUrl(raw: string | undefined): string {
  const value = raw?.trim() ?? '';
  if (value === '') {
    throw new Error(
      'INTERACTION_API_URL is not set: the ceremony app reads each step from the Interaction API there (e.g. http://auth-server:3000).'
    );
  }
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error('INTERACTION_API_URL is not a URL.');
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new Error('INTERACTION_API_URL must be an http or https URL.');
  }
  if (url.username !== '' || url.password !== '') {
    throw new Error(
      'INTERACTION_API_URL must not carry a user name or password.'
    );
  }
  if (url.pathname !== '/' || url.search !== '' || url.hash !== '') {
    throw new Error(
      'INTERACTION_API_URL must be an origin, with no path, query or fragment (e.g. http://auth-server:3000).'
    );
  }
  return url.origin;
}

export interface StepReaderOptions {
  /** The API's origin, as {@link parseInteractionApiUrl} returns it. */
  readonly baseUrl: string;
  /** The `fetch` to use. Defaults to the global one. */
  readonly fetch?: typeof fetch;
  /** Defaults to {@link STEP_READ_TIMEOUT_MS}. */
  readonly timeoutMs?: number;
}

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/** A reader of the current step, against one base URL. */
export function createStepReader(
  options: StepReaderOptions
): (interactionId: string) => Promise<StepRead> {
  const client = createInteractionClient({
    baseUrl: options.baseUrl,
    ...(options.fetch === undefined ? {} : { fetch: options.fetch }),
  });
  const timeoutMs = options.timeoutMs ?? STEP_READ_TIMEOUT_MS;

  return async (interactionId) => {
    if (!INTERACTION_ID_PATTERN.test(interactionId)) return { kind: 'ended' };
    let result;
    try {
      result = await client.interactionsGet(
        { interactionId },
        { signal: AbortSignal.timeout(timeoutMs) }
      );
    } catch (error) {
      if (error instanceof UnexpectedStatusError) {
        return {
          kind: 'unreachable',
          reason: `undeclared status ${error.status}`,
        };
      }
      const name = error instanceof Error ? error.name : 'Error';
      return {
        kind: 'unreachable',
        reason:
          name === 'TimeoutError' ? 'timed out' : `request failed (${name})`,
      };
    }
    if (result.status === 200) {
      // The client does not check bodies. A page renders from `step`, so an
      // answer without one is no step read.
      if (!isObject(result.data) || typeof result.data['step'] !== 'string') {
        return { kind: 'unreachable', reason: 'a 200 without a step' };
      }
      return { kind: 'step', interaction: result.data };
    }
    const problem: unknown = result.data;
    const code =
      isObject(problem) && typeof problem['code'] === 'string'
        ? problem['code']
        : '';
    const traceId =
      isObject(problem) && typeof problem['trace_id'] === 'string'
        ? problem['trace_id']
        : '';
    if (result.status === 410) {
      return {
        kind: 'ended',
        ...(traceId === '' ? {} : { apiTraceId: traceId }),
      };
    }
    return {
      kind: 'refused',
      status: result.status,
      ...(code === '' ? {} : { code }),
      ...(traceId === '' ? {} : { apiTraceId: traceId }),
    };
  };
}
