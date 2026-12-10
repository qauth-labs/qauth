import { randomUUID } from 'node:crypto';

import { errorResponse } from './error-document';
import { newNonce, withSecurityHeaders } from './headers';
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
 * 5. A path under `/_serverFn` gets the `404` page: Start's endpoint for
 *    server functions is left unreached.
 * 6. Everything else is a page: `render` answers it, `no-store`. A protected
 *    page redirects to the signed-out page while the request has no session
 *    (`src/session.ts`). A page that fails gets a `500` error page and a log
 *    line.
 *
 * Every answer, whichever rule gave it, carries the security headers of
 * `headers.ts`, with a nonce made for it alone. Each request runs in its own
 * request context (`request-context.ts`) with that nonce and a fresh trace
 * id, which an error page shows and the log lines carry.
 */
export function createConsoleHandler(
  options: ConsoleHandlerOptions
): (request: Request) => Promise<Response> {
  const log = options.log ?? consoleLogger;
  const makeTraceId = options.newTraceId ?? randomUUID;
  const makeNonce = options.newNonce ?? newNonce;

  return (request) => {
    const traceId = makeTraceId();
    const nonce = makeNonce();
    return runInRequest({ traceId, nonce, log }, async () => {
      const response = await answer(request, traceId);
      return withSecurityHeaders(response, nonce);
    });
  };

  async function answer(request: Request, traceId: string): Promise<Response> {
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
      return options.assets(request, () => errorResponse('not-found', 404, traceId));
    }

    if (pathname === SERVER_FN_PREFIX || pathname.startsWith(`${SERVER_FN_PREFIX}/`)) {
      return errorResponse('not-found', 404, traceId);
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
      return errorResponse('unavailable', 500, traceId);
    }
    if (response.status >= 500) {
      log('error', 'a page failed to render', { traceId, path: pathname, status: response.status });
    }
    const headers = new Headers(response.headers);
    headers.set('cache-control', 'no-store');
    return new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers,
    });
  }
}
