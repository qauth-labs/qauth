import { randomUUID } from 'node:crypto';

import { installedLocales, resolveLocale } from '@qauth-labs/ui/i18n';

import { brandStylesheet } from './brand-stylesheet';
import {
  CHALLENGE_FRAME_PATH,
  challengeFrameDocument,
} from './challenge-frame';
import { qauthCookieNames } from './cookies';
import { errorResponse } from './error-document';
import { consoleLogger, type Logger, routeOf } from './log';
import { runInRequest } from './request-context';
import {
  createStepReadLimit,
  openedByAnotherSite,
  type StepReadLimit,
} from './step-read-limit';

/** The ceremony app's path prefix on the realm origin (ADR-019 Decision 5). */
export const UI_PREFIX = '/ui/';

/** Where the client build's files are served: each one named by a hash of its content. */
export const ASSET_PREFIX = '/ui/assets/';

/** The container's health route, outside `/ui/`: the proxy never routes it here. */
export const HEALTH_PATH = '/health';

/**
 * Where TanStack Start answers server functions under the `/ui/` base. The app
 * defines none, so nothing there reaches Start.
 */
export const SERVER_FN_PREFIX = '/ui/_serverFn';

/**
 * The largest request body the app accepts: 1 MiB. It reads none today (its
 * pages answer `GET` and `HEAD`, and every form posts to the auth server). A
 * body declared larger gets `413` and the connection closes; one with no
 * declared length is never read: a `POST` gets `405`, and a `GET`'s body is
 * discarded unread.
 */
export const MAX_REQUEST_BODY_BYTES = 1024 * 1024;

type MaybePromise<T> = T | Promise<T>;

export interface CeremonyHandlerOptions {
  /** Renders a `/ui/*` page: TanStack Start's fetch handler. */
  readonly render: (request: Request) => MaybePromise<Response>;
  /**
   * Serves a file of the client build for a path under `/ui/assets/`, or
   * calls `next` when there is none (srvx's static middleware).
   */
  readonly assets: (
    request: Request,
    next: () => MaybePromise<Response>
  ) => MaybePromise<Response>;
  readonly log?: Logger;
  /** Makes each request's trace id. Defaults to a random UUID. */
  readonly newTraceId?: () => string;
  /**
   * The locales the pages can be shown in. Default: the catalogs libs/ui
   * ships (`installedLocales()`), English alone in 1.0.
   */
  readonly locales?: readonly string[];
  /**
   * The limit on the step reads the app makes for each browser
   * (`step-read-limit.ts`). Default: a limit of this handler's own, 60 reads a
   * minute per browser address.
   */
  readonly stepReadLimit?: StepReadLimit;
  /**
   * The limit on the step reads of the pages another site opened, counted
   * apart. Default: a limit of this handler's own, the same 60 a minute.
   */
  readonly otherSiteReadLimit?: StepReadLimit;
  /**
   * The URL of the hosted bot challenge frame's script
   * (`enhance/challenge-frame.js`), which the frame's document names
   * (`challenge-frame.ts`). Without it, `/ui/challenge/` is a page like any
   * other, and no page has one.
   */
  readonly challengeFrameScript?: string;
}

/** The client's address as srvx reports it: the TCP peer, or a trusted proxy's `X-Forwarded-For`. */
function clientAddress(request: Request): string | undefined {
  const ip = (request as Request & { ip?: unknown }).ip;
  return typeof ip === 'string' ? ip : undefined;
}

const plain = (
  status: number,
  body: string,
  headers: Record<string, string> = {}
) =>
  new Response(body, {
    status,
    headers: {
      'content-type': 'text/plain; charset=utf-8',
      'cache-control': 'no-store',
      ...headers,
    },
  });

/**
 * The ceremony app's request handler: the rules every request meets before a
 * page is rendered, in this order.
 *
 * 1. A request that carries a QAuth cookie (`__Host-qauth_*`) gets a `400`
 *    error page and a log line, and nothing else happens: the proxy strips
 *    those cookies from `/ui/*` (ADR-019 Decision 5), so one arriving here
 *    means the proxy in front of the app does not, and every sign-in fails
 *    at once rather than running with the session in reach of the app.
 * 2. A body declared larger than 1 MiB gets `413`, before anything reads it
 *    (srvx also stops a body that streams past the limit).
 * 3. Any method but `GET` and `HEAD` gets `405`: the app's pages only show,
 *    and every answer is posted to the auth server.
 * 4. `GET /health` answers `200` for the container's health check.
 * 5. A path outside `/ui/` gets `404`: the proxy routes nothing else here.
 * 6. A path under `/ui/assets/` is a file of the client build, served
 *    `immutable` by `assets`; a missing one gets a `404` page with
 *    `no-store`, never a cached miss.
 * 7. A path under `/ui/_serverFn` gets the `404` page: the app has no server
 *    function, and Start's endpoint for them is left unreached.
 * 8. A brand stylesheet's path (`/ui/brand/<light>-<dark>.css`,
 *    `brand-stylesheet.ts`) gets the realm's colours as CSS, made from the
 *    path alone, `no-store` as the proxy sends everything outside
 *    `/ui/assets/`.
 * 9. `/ui/challenge/` is the hosted bot challenge's frame
 *    (`challenge-frame.ts`, #1021): the same document for every request,
 *    made of no step read, answered to a frame's load (`Sec-Fetch-Dest:
 *    iframe`) alone, `no-store`. The reference proxy serves it on the
 *    challenge host only, and refuses the path on a realm host.
 * 10. A page answers a navigation only. A request whose `Sec-Fetch-Dest`
 *    names anything but `document` (an image, a frame, a fetch: what another
 *    site can make a browser send) gets `400` and no page, so it spends none
 *    of the browser's step reads. A browser that sends no `Sec-Fetch-Dest`
 *    is answered as a navigation.
 * 11. Everything else is a page: `render` answers it, `no-store`. Should it
 *    throw, the request gets a `500` error page and a log line.
 *
 * Each request runs in its own request context (`request-context.ts`) with a
 * fresh trace id, which an error page shows and the log lines carry, the
 * locale its pages are shown in (the first language of its `Accept-Language`
 * the app has installed, else English; the step read carries no realm default
 * locale yet, so none is consulted; the start page's loader puts the language
 * the person chose for the interaction first, #1365), its host and the
 * browser's address, and
 * the handler's step-read limit, which the start page's loader consults.
 */
export function createCeremonyHandler(
  options: CeremonyHandlerOptions
): (request: Request) => Promise<Response> {
  const log = options.log ?? consoleLogger;
  const newTraceId = options.newTraceId ?? randomUUID;
  const locales = options.locales ?? installedLocales();
  const stepReadLimit = options.stepReadLimit ?? createStepReadLimit();
  const otherSiteReadLimit =
    options.otherSiteReadLimit ?? createStepReadLimit();

  return (request) => {
    const traceId = newTraceId();
    const acceptLanguage = request.headers.get('accept-language');
    const locale = resolveLocale({ acceptLanguage, installed: locales });
    const { pathname, host } = new URL(request.url);
    const client = clientAddress(request);
    const fromAnotherSite = openedByAnotherSite(request.headers);
    const context = {
      traceId,
      locale,
      acceptLanguage,
      locales,
      host,
      log,
      stepReadLimit: fromAnotherSite ? otherSiteReadLimit : stepReadLimit,
      fromAnotherSite,
      ...(client === undefined ? {} : { client }),
    };
    return runInRequest(context, async () => {
      const cookies = qauthCookieNames(request.headers.get('cookie'));
      if (cookies.length > 0) {
        log(
          'warn',
          'refused a request that carries a QAuth cookie: the proxy does not strip them',
          {
            traceId,
            cookies: cookies.join(','),
            method: request.method,
            route: routeOf(pathname),
            client,
          }
        );
        return errorResponse('qauth-cookie', 400, traceId, locale);
      }

      const declaredLength = Number(request.headers.get('content-length'));
      if (declaredLength > MAX_REQUEST_BODY_BYTES) {
        // `Connection: close` ends the connection after the answer, so the
        // server does not go on reading the body it refused.
        return plain(413, 'Request body too large.', { connection: 'close' });
      }

      if (request.method !== 'GET' && request.method !== 'HEAD') {
        return plain(405, 'Method not allowed.', {
          allow: 'GET, HEAD',
          connection: 'close',
        });
      }

      if (pathname === HEALTH_PATH) return plain(200, 'ok');
      if (!pathname.startsWith(UI_PREFIX)) return plain(404, 'Not found.');

      if (pathname.startsWith(ASSET_PREFIX)) {
        return options.assets(request, () =>
          errorResponse('not-found', 404, traceId, locale)
        );
      }

      if (pathname.startsWith(SERVER_FN_PREFIX)) {
        return errorResponse('not-found', 404, traceId, locale);
      }

      const brandCss = brandStylesheet(pathname);
      if (brandCss !== undefined) {
        return new Response(request.method === 'HEAD' ? null : brandCss, {
          status: 200,
          headers: {
            'content-type': 'text/css; charset=utf-8',
            'cache-control': 'no-store',
          },
        });
      }

      const fetchDest = request.headers.get('sec-fetch-dest');
      if (
        pathname === CHALLENGE_FRAME_PATH &&
        options.challengeFrameScript !== undefined
      ) {
        if (fetchDest !== null && fetchDest !== 'iframe') {
          return plain(400, 'The challenge frame is answered to a frame only.');
        }
        return new Response(
          request.method === 'HEAD'
            ? null
            : challengeFrameDocument(locale, options.challengeFrameScript),
          {
            status: 200,
            headers: {
              'content-type': 'text/html; charset=utf-8',
              'cache-control': 'no-store',
            },
          }
        );
      }
      if (fetchDest !== null && fetchDest !== 'document') {
        return plain(400, 'A page is answered to a navigation only.');
      }

      let response: Response;
      try {
        response = await options.render(request);
      } catch (error) {
        log('error', 'a page failed to render', {
          traceId,
          route: routeOf(pathname),
          error:
            error instanceof Error
              ? `${error.name}: ${error.message}`
              : 'a non-error value',
        });
        return errorResponse('unavailable', 500, traceId, locale);
      }
      response.headers.set('cache-control', 'no-store');
      return response;
    });
  };
}
