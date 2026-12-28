import { AsyncLocalStorage } from 'node:async_hooks';

import type { MessageOverrides } from '@qauth-labs/ui/i18n';

import type { Logger } from './log';
import type { StepReadLimit } from './step-read-limit';

/**
 * What the server knows of the request it is answering, for the code that
 * TanStack Start runs on its behalf (route loaders and the render callback):
 * the request's trace id, its locale and the locales installed, its host and the browser's address,
 * the log, the step-read limit, and the HTTP status and headers a loader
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
   * The locale the page is shown in (`resolveLocale` of `@qauth-labs/ui/i18n`):
   * the first language of the request's `Accept-Language` the app has
   * installed, else English. The start page's loader sets it again once the
   * step read names the language the person chose for the interaction
   * (`chosenLocale`, #1365), which comes first when the app has it installed.
   * No cookie and no query parameter chooses it.
   */
  locale: string;
  /**
   * The realm's own texts for the page's messages in `locale` (#1599), which
   * the start page's loader sets from the step read; none on a page that
   * reads no step.
   */
  overrides?: MessageOverrides;
  /** The request's `Accept-Language` header, for the start page's loader to resolve the locale again. */
  readonly acceptLanguage: string | null;
  /** The locales the app has installed: those `locale` is one of, and the language picker offers. */
  readonly locales: readonly string[];
  /**
   * The page's host (`realm.example`, with its port when it has one), as srvx
   * reports it: the `Host` header, or a trusted proxy's `X-Forwarded-Host`.
   * A brand image is shown only from it.
   */
  readonly host: string;
  /** The browser's address, as srvx reports it; none when it does not know it. */
  readonly client?: string;
  /** Where the request's events are logged; each line names `traceId` itself. */
  readonly log: Logger;
  /** Counts a step read of this browser, and says whether it may be made. */
  readonly stepReadLimit: StepReadLimit;
  /** Whether another site opened the page, so `stepReadLimit` is the count of those (`step-read-limit.ts`). */
  readonly fromAnotherSite: boolean;
  /** The status a loader set for the page, when it is not the router's own. */
  status?: number;
  /** Headers a loader set for the page's answer, such as `Retry-After`. */
  headers?: Record<string, string>;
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
