import { AsyncLocalStorage } from 'node:async_hooks';

import type { Logger } from './log';

/**
 * What the server knows of the request it is answering, for the code that
 * TanStack Start runs on its behalf (route loaders and the render callback):
 * the request's trace id, its locale, the log, and the HTTP status a loader
 * chose for the page.
 *
 * It lives in an AsyncLocalStorage that the request handler
 * (`handler.ts`) opens around each request, because Start creates the router
 * itself and hands the loaders nothing of the request but its URL.
 */
export interface RequestContext {
  /** The id this request is logged under, and the one an error page shows. */
  readonly traceId: string;
  /**
   * The locale the page is shown in: the first language of the request's
   * `Accept-Language` the app has installed, else English
   * (`resolveLocale` of `@qauth-labs/ui/i18n`). No cookie and no query
   * parameter chooses it.
   */
  readonly locale: string;
  /** Where the request's events are logged; each line names `traceId` itself. */
  readonly log: Logger;
  /** The status a loader set for the page, when it is not the router's own. */
  status?: number;
}

const storage = new AsyncLocalStorage<RequestContext>();

/** Run `fn` as the handling of one request. */
export function runInRequest<T>(context: RequestContext, fn: () => T): T {
  return storage.run(context, fn);
}

/**
 * The request being answered.
 *
 * @throws Error outside a request: the ceremony app's pages are rendered only
 *   by `handler.ts`, which opens one.
 */
export function currentRequest(): RequestContext {
  const context = storage.getStore();
  if (context === undefined) throw new Error('no request is being answered');
  return context;
}
