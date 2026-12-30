/**
 * `@qauth-labs/node/express`: the login and callback handlers for Express,
 * or any framework on Node's `http` request and response (#598). It imports
 * nothing of Express: an Express request and response are Node's, with
 * `originalUrl` added.
 *
 * ```ts
 * const login = qauthLogin({
 *   client,
 *   onLogin: async (result, req, res) => {
 *     // start the app's own session from result.claims and result.tokens
 *   },
 * });
 * app.get('/login', login.start);
 * app.get('/callback', login.callback);
 * ```
 *
 * A failed sign-in goes to `next(error)`: the `LoginError` carries `status`
 * (`400` or `502`), which Express's error handler answers with.
 */
import type { IncomingMessage, ServerResponse } from 'node:http';

import type {
  LoginCallbackResult,
  LoginStartOptions,
  QAuthClient,
} from './lib/client.js';
import { webRequest } from './lib/web-request.js';

/** An Express request, or Node's own. */
export type ExpressRequest = IncomingMessage & {
  readonly originalUrl?: string;
};

/** Express's `next`. */
export type ExpressNext = (error?: unknown) => void;

/** An Express handler. */
export type ExpressHandler = (
  req: ExpressRequest,
  res: ServerResponse,
  next: ExpressNext
) => void;

/** A Web `Request` of an Express request: its path and query on `origin`, and its headers. */
export function toWebRequest(req: ExpressRequest, origin: string): Request {
  return webRequest(req.originalUrl ?? req.url ?? '/', origin, req.headers);
}

/** Options of {@link qauthLogin}. */
export interface QAuthLoginOptions {
  readonly client: QAuthClient;
  /** Options for each `login.start`, such as `prompt`; `returnTo` defaults to the query's. */
  readonly loginOptions?: (
    req: ExpressRequest
  ) => LoginStartOptions | Promise<LoginStartOptions>;
  /**
   * A sign-in finished: start the app's session. The response already
   * removes the login cookie; unless this ends the response itself, the
   * handler then redirects to `result.returnTo`.
   */
  readonly onLogin: (
    result: LoginCallbackResult,
    req: ExpressRequest,
    res: ServerResponse
  ) => unknown;
}

/** The two handlers of {@link qauthLogin}. */
export interface QAuthLoginHandlers {
  /** Mount on the login route: redirects to the authorization server. */
  readonly start: ExpressHandler;
  /** Mount on the path of the client's redirect URI. */
  readonly callback: ExpressHandler;
}

/** Add `value` to the response's `Set-Cookie` headers. */
function appendSetCookie(res: ServerResponse, value: string): void {
  const existing = res.getHeader('set-cookie');
  const list =
    existing === undefined
      ? []
      : Array.isArray(existing)
        ? existing.map(String)
        : [String(existing)];
  res.setHeader('set-cookie', [...list, value]);
}

/** End `res` with a `302` to `location`. */
function redirect(res: ServerResponse, location: string): void {
  res.statusCode = 302;
  res.setHeader('location', location);
  res.setHeader('cache-control', 'no-store');
  res.end();
}

/** The login and callback handlers of `options.client`. */
export function qauthLogin(options: QAuthLoginOptions): QAuthLoginHandlers {
  const { client } = options;
  const origin = new URL(client.redirectUri).origin;

  return {
    start(req, res, next) {
      void (async () => {
        const started = await client.login.start(
          toWebRequest(req, origin),
          await options.loginOptions?.(req)
        );
        appendSetCookie(res, started.cookie);
        redirect(res, started.url);
      })().catch(next);
    },
    callback(req, res, next) {
      void (async () => {
        let result: LoginCallbackResult;
        try {
          result = await client.login.callback(toWebRequest(req, origin));
        } catch (error) {
          if (!res.headersSent)
            appendSetCookie(res, client.login.clearCookie());
          throw error;
        }
        appendSetCookie(res, result.clearCookie);
        await options.onLogin(result, req, res);
        if (!res.headersSent && !res.writableEnded)
          redirect(res, result.returnTo);
      })().catch(next);
    },
  };
}
