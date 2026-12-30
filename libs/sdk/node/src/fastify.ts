/**
 * `@qauth-labs/node/fastify`: the login and callback routes on a Fastify
 * instance (#598). It imports Fastify's types only, so the package's root
 * entry, and this one, load without Fastify installed.
 *
 * ```ts
 * await app.register(qauthLogin, {
 *   client,
 *   onLogin: async (result, request, reply) => {
 *     // start the app's own session from result.claims and result.tokens
 *   },
 * });
 * ```
 */
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';

import type {
  LoginCallbackResult,
  LoginStartOptions,
  QAuthClient,
} from './lib/client.js';
import { LoginError } from './lib/errors.js';
import { webRequest } from './lib/web-request.js';

/** A Web `Request` of a Fastify request: its path and query on `origin`, and its headers. */
export function toWebRequest(request: FastifyRequest, origin: string): Request {
  return webRequest(request.url, origin, request.headers);
}

/** Options of {@link qauthLogin}. */
export interface QAuthLoginOptions {
  readonly client: QAuthClient;
  /** The route that starts a sign-in. Default `/login`. */
  readonly loginPath?: string;
  /** The route of the callback. Default: the path of the client's redirect URI. */
  readonly callbackPath?: string;
  /** Options for each `login.start`, such as `prompt`; `returnTo` defaults to the query's. */
  readonly loginOptions?: (
    request: FastifyRequest
  ) => LoginStartOptions | Promise<LoginStartOptions>;
  /**
   * A sign-in finished: start the app's session. The reply already removes
   * the login cookie, and the route then redirects to `result.returnTo`.
   * To answer otherwise, send the reply here and return it, as in a Fastify
   * async handler (`return reply.redirect('/welcome')`): the route waits for
   * a returned reply to be sent. A reply sent and not returned may still be
   * in an async `onSend` hook, unsent, and the route would answer as well.
   */
  readonly onLogin: (
    result: LoginCallbackResult,
    request: FastifyRequest,
    reply: FastifyReply
  ) => unknown;
  /**
   * Route config given to both routes, such as `{ rateLimit: { max: 10,
   * timeWindow: '1 minute' } }` for `@fastify/rate-limit`. Starting a
   * sign-in needs no credentials: rate-limit these routes, with the app's
   * global limiter or a tighter one here.
   */
  readonly routeConfig?: Readonly<Record<string, unknown>>;
  /** A sign-in failed. Default: `error.status` with `{ "error": error.code }`. */
  readonly onError?: (
    error: LoginError,
    request: FastifyRequest,
    reply: FastifyReply
  ) => unknown;
}

/** The login and callback routes, as a Fastify plugin. */
export async function qauthLogin(
  fastify: FastifyInstance,
  options: QAuthLoginOptions
): Promise<void> {
  const { client } = options;
  const redirectUri = new URL(client.redirectUri);
  const origin = redirectUri.origin;
  const loginPath = options.loginPath ?? '/login';
  const callbackPath = options.callbackPath ?? redirectUri.pathname;

  const refuse = async (
    error: unknown,
    request: FastifyRequest,
    reply: FastifyReply
  ) => {
    if (!(error instanceof LoginError)) throw error;
    if (options.onError !== undefined) {
      await options.onError(error, request, reply);
      return reply;
    }
    return reply
      .code(error.status)
      .header('cache-control', 'no-store')
      .send({ error: error.code });
  };

  const routeOptions = { config: { ...options.routeConfig } };

  fastify.get(loginPath, routeOptions, async (request, reply) => {
    try {
      const started = await client.login.start(
        toWebRequest(request, origin),
        await options.loginOptions?.(request)
      );
      return reply
        .header('set-cookie', started.cookie)
        .header('cache-control', 'no-store')
        .redirect(started.url, 302);
    } catch (error) {
      return refuse(error, request, reply);
    }
  });

  fastify.get(callbackPath, routeOptions, async (request, reply) => {
    let result: LoginCallbackResult;
    try {
      result = await client.login.callback(toWebRequest(request, origin));
    } catch (error) {
      reply.header('set-cookie', client.login.clearCookie());
      return refuse(error, request, reply);
    }
    reply
      .header('set-cookie', result.clearCookie)
      .header('cache-control', 'no-store');
    // A reply is thenable: awaiting one onLogin returned waits until it is sent.
    await options.onLogin(result, request, reply);
    if (reply.sent) return reply;
    return reply.redirect(result.returnTo, 302);
  });
}
