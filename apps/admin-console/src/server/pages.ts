import { currentRequest } from './request-context';

/**
 * The root route's data, loaded on the server only: the request's trace id,
 * for the not-found and error pages, and its locale, for the document's
 * `lang` and `dir` and every text. The root route never loads it again in the
 * browser (`shouldReload: false`), so the page keeps the trace id and the
 * locale of the request that rendered it.
 */
export function loadRoot(): {
  readonly traceId: string;
  readonly locale: string;
} {
  const { traceId, locale } = currentRequest();
  return { traceId, locale };
}

/**
 * The signed-out page's data, loaded on the server only: whether the console
 * can sign anyone in, that is, whether its sign-in settings are given.
 */
export function loadSignedOut(): { readonly signInSetUp: boolean } {
  return { signInSetUp: currentRequest().settings !== undefined };
}
