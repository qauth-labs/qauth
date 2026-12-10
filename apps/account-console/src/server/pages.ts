import { currentRequest } from './request-context';

/**
 * The root route's data, loaded on the server only: the request's trace id,
 * for the not-found and error pages. The root route never loads it again in
 * the browser (`shouldReload: false`), so the page keeps the trace id of the
 * request that rendered it.
 */
export function loadRoot(): { readonly traceId: string } {
  return { traceId: currentRequest().traceId };
}
