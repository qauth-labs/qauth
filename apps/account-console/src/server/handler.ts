import { randomUUID } from 'node:crypto';

import { installedLocales, resolveLocale } from '@qauth-labs/ui/i18n';

import { errorResponse } from './error-document';
import { newNonce, withHeaders, withSecurityHeaders } from './headers';
import { consoleLogger, type Logger } from './log';
import { runInRequest } from './request-context';

/** Where the client build's files are served: each one named by a hash of its content. */
export const ASSET_PREFIX = '/assets/';

/** The container's health route. */
export const HEALTH_PATH = '/health';

/**
 * Where TanStack Start answers server functions. The console defines none yet,
 * so nothing there reaches Start.
 */
export const SERVER_FN_PREFIX = '/_serverFn';

/** One stretch of a path decoded as Start decodes it: `decodeURI`, escape by escape if that fails. */
function decodeStretch(stretch: string): string {
  try {
    return decodeURI(stretch);
  } catch {
    return stretch.replaceAll(/%[0-9A-F]{2}/gi, (escape) => {
      try {
        return decodeURI(escape);
      } catch {
        return escape;
      }
    });
  }
}

/**
 * Whether TanStack Start would answer `pathname` at its server-function
 * endpoint. Start routes a path only after decoding it (`decodePath` and
 * `getNormalizedURL` of @tanstack/router-core: `decodeURI` on each stretch
 * between the `%25` and `%5C` escapes, which stay as they are, then the
 * result read again as a URL), so `/%5FserverFn/…` reaches `/_serverFn/…`.
 * This decodes the same way, and takes a path whose raw or decoded form
 * starts with `/_serverFn`, or whose decoded form is no path of this origin.
 */
export function reachesServerFunctions(pathname: string): boolean {
  if (pathname.startsWith(SERVER_FN_PREFIX)) return true;
  const decoded = pathname
    .split(/(%25|%5C)/i)
    .map((part, index) => (index % 2 === 1 ? part : decodeStretch(part)))
    .join('')
    .replace(/^\/+/, '/');
  try {
    const url = new URL(decoded, 'http://console.invalid');
    // A decoded path the URL parser reads as another host (a tab, line feed or
    // carriage return dropped from `/%0A/host` leaves `//host`) is no page of
    // the console either.
    return url.host !== 'console.invalid' || url.pathname.startsWith(SERVER_FN_PREFIX);
  } catch {
    // No URL has this path: no page of the console answers it.
    return true;
  }
}

/**
 * The largest request body the console accepts: 1 MiB. It reads none today
 * (its pages answer `GET` and `HEAD`). A body declared larger gets `413` and
 * the connection closes; one with no declared length is never read: a `POST`
 * gets `405`, and a `GET`'s body is discarded unread.
 */
export const MAX_REQUEST_BODY_BYTES = 1024 * 1024;

type MaybePromise<T> = T | Promise<T>;

export interface ConsoleHandlerOptions {
  /** Renders a page: TanStack Start's fetch handler. */
  readonly render: (request: Request) => MaybePromise<Response>;
  /**
   * Serves a file of the client build for a path under `/assets/`, or calls
   * `next` when there is none (srvx's static middleware).
   */
  readonly assets: (request: Request, next: () => MaybePromise<Response>) => MaybePromise<Response>;
  readonly log?: Logger;
  /** Makes each request's trace id. Defaults to a random UUID. */
  readonly newTraceId?: () => string;
  /** Makes each answer's script nonce. Defaults to {@link newNonce}. */
  readonly newNonce?: () => string;
  /**
   * The locales the pages can be shown in. Default: the catalogs libs/ui
   * ships (`installedLocales()`), English alone in 1.0.
   */
  readonly locales?: readonly string[];
}

const plain = (status: number, body: string, headers: Record<string, string> = {}) =>
  new Response(body, {
    status,
    headers: {
      'content-type': 'text/plain; charset=utf-8',
      'cache-control': 'no-store',
      ...headers,
    },
  });

/**
 * The account console's request handler: the rules every request meets, in
 * this order.
 *
 * 1. A body declared larger than 1 MiB gets `413`, before anything reads it
 *    (srvx also stops a body that streams past the limit).
 * 2. Any method but `GET` and `HEAD` gets `405`: the console has no form and
 *    no server function yet.
 * 3. `GET /health` answers `200` for the container's health check.
 * 4. A path under `/assets/` is a file of the client build, served
 *    `immutable` by `assets`; a missing one gets a `404` page with
 *    `no-store`, never a cached miss.
 * 5. A path under `/_serverFn` gets the `404` page, percent-encoded or not:
 *    Start's endpoint for server functions is left unreached.
 * 6. Everything else is a page: `render` answers it, `no-store`. A protected
 *    page redirects to the signed-out page while the request has no session
 *    (`src/session.ts`). A page that fails gets a `500` error page and a log
 *    line.
 *
 * Every answer, whichever rule gave it, carries the security headers of
 * `headers.ts`, with a nonce made for it alone; a rule that throws gives the
 * `500` error page and a log line. Each request runs in its own
 * request context (`request-context.ts`) with that nonce, a fresh trace
 * id, which an error page shows and the log lines carry, and the locale its
 * pages are shown in: the first language of its `Accept-Language` the console
 * has installed, else English.
 */
export function createConsoleHandler(
  options: ConsoleHandlerOptions
): (request: Request) => Promise<Response> {
  const log = options.log ?? consoleLogger;
  const makeTraceId = options.newTraceId ?? randomUUID;
  const makeNonce = options.newNonce ?? newNonce;
  const locales = options.locales ?? installedLocales();

  return (request) => {
    const traceId = makeTraceId();
    const nonce = makeNonce();
    const locale = resolveLocale({
      acceptLanguage: request.headers.get('accept-language'),
      installed: locales,
    });
    return runInRequest({ traceId, locale, nonce, log }, async () => {
      let response: Response;
      try {
        response = await answer(request, traceId, locale);
      } catch (error) {
        // A fault of a rule itself, not of a page: the request still gets the
        // error page, with the headers every answer carries.
        log('error', 'a request failed', {
          traceId,
          error: error instanceof Error ? `${error.name}: ${error.message}` : 'a non-error value',
        });
        response = errorResponse('unavailable', 500, traceId, locale);
      }
      return withSecurityHeaders(response, nonce);
    });
  };

  async function answer(request: Request, traceId: string, locale: string): Promise<Response> {
    const { pathname } = new URL(request.url);

    const declaredLength = Number(request.headers.get('content-length'));
    if (declaredLength > MAX_REQUEST_BODY_BYTES) {
      // `Connection: close` ends the connection after the answer, so the
      // server does not go on reading the body it refused.
      return plain(413, 'Request body too large.', { connection: 'close' });
    }

    if (request.method !== 'GET' && request.method !== 'HEAD') {
      return plain(405, 'Method not allowed.', { allow: 'GET, HEAD', connection: 'close' });
    }

    if (pathname === HEALTH_PATH) return plain(200, 'ok');

    if (pathname.startsWith(ASSET_PREFIX)) {
      return options.assets(request, () => errorResponse('not-found', 404, traceId, locale));
    }

    if (reachesServerFunctions(pathname)) {
      return errorResponse('not-found', 404, traceId, locale);
    }

    let response: Response;
    try {
      response = await options.render(request);
    } catch (error) {
      log('error', 'a page failed to render', {
        traceId,
        path: pathname,
        error: error instanceof Error ? `${error.name}: ${error.message}` : 'a non-error value',
      });
      return errorResponse('unavailable', 500, traceId, locale);
    }
    if (response.status >= 500) {
      log('error', 'a page failed to render', { traceId, path: pathname, status: response.status });
    }
    return withHeaders(response, { 'cache-control': 'no-store' });
  }
}
