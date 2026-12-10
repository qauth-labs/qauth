import { AsyncLocalStorage } from 'node:async_hooks';

import type { Logger } from './log';

/**
 * What the server knows of the request it is answering, for the code that
 * TanStack Start runs on its behalf (the router's creation and the route
 * loaders): the request's trace id, its locale, the script nonce of its
 * answer, and the log.
 *
 * It lives in an AsyncLocalStorage that the request handler (`handler.ts`)
 * opens around each request, because Start creates the router itself and
 * hands it nothing of the request.
 */
export interface RequestContext {
  /** The id this request is logged under, and the one an error page shows. */
  readonly traceId: string;
  /**
   * The locale the page is shown in: the first language of the request's
   * `Accept-Language` the console has installed, else English
   * (`resolveLocale` of `@qauth-labs/ui/i18n`). No cookie and no query
   * parameter chooses it.
   */
  readonly locale: string;
  /**
   * The nonce of this answer's `script-src` (`headers.ts`): Start writes it on
   * every inline script of the page, and no other answer gets the same one.
   */
  readonly nonce: string;
  /** Where the request's events are logged; each line names `traceId` itself. */
  readonly log: Logger;
}

const storage = new AsyncLocalStorage<RequestContext>();

/** Run `fn` as the handling of one request. */
export function runInRequest<T>(context: RequestContext, fn: () => T): T {
  return storage.run(context, fn);
}

/**
 * The request being answered.
 *
 * @throws Error outside a request: the console's pages are rendered only by
 *   `handler.ts`, which opens one.
 */
export function currentRequest(): RequestContext {
  const context = storage.getStore();
  if (context === undefined) throw new Error('no request is being answered');
  return context;
}
