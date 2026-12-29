import {
  createRequestHandler,
  defaultStreamHandler,
} from '@tanstack/react-router/ssr/server';

import { getRouter } from '../router';
import type { AccountActions } from '../server/account-actions';
import type { ConsoleAuth } from '../server/console-auth';
import { createConsoleHandler } from '../server/handler';
import type { LogFields, Logger, LogLevel } from '../server/log';

/** The trace id every request of a test handler gets. */
export const TRACE_ID = '00000000-0000-4000-8000-00000000abcd';

/** The script nonce every answer of a test handler gets. */
export const NONCE = 'dGVzdC1ub25jZS0xMjM0NQ==';

/** The origin the tests' requests are made to. */
export const CONSOLE_ORIGIN = 'https://account.example';

export interface LoggedLine {
  readonly level: LogLevel;
  readonly message: string;
  readonly fields: LogFields;
}

export interface TestApp {
  /** Answer one request, as the server would. */
  readonly fetch: (
    path: string,
    init?: RequestInit,
    ip?: string
  ) => Promise<Response>;
  /** What the app logged, in order. */
  readonly logged: LoggedLine[];
}

/**
 * The account console as its server runs it, for a test: the request handler
 * of `server/handler.ts` around the router's own request handler and Start's
 * streaming renderer, in place of Start's handler, which needs the Start Vite
 * plugin's virtual modules. The router, its routes and their guards are the
 * app's own; `createServerOnlyFn` is the identity outside the plugin, and
 * `createIsomorphicFn` runs its server side. No file is served under
 * `/assets/`. `locales` are the installed locales, the shipped ones by
 * default.
 */
export function createTestApp(
  options: {
    readonly locales?: readonly string[];
    /** The console's sign-in; none by default, so no request is signed in. */
    readonly auth?: (log: Logger) => ConsoleAuth;
    /** The sections' actions; the console's own by default. */
    readonly actions?: AccountActions;
  } = {}
): TestApp {
  const logged: LoggedLine[] = [];
  const log: Logger = (level, message, fields = {}) =>
    logged.push({ level, message, fields });

  const handler = createConsoleHandler({
    render: (request) =>
      createRequestHandler({ createRouter: getRouter, request })(
        defaultStreamHandler
      ),
    assets: (_request, next) => next(),
    log,
    newTraceId: () => TRACE_ID,
    newNonce: () => NONCE,
    locales: options.locales,
    ...(options.auth === undefined ? {} : { auth: options.auth(log) }),
    ...(options.actions === undefined ? {} : { actions: options.actions }),
  });

  return {
    // srvx gives a request its visitor's address as `ip`.
    fetch: (path, init, ip) =>
      handler(
        Object.assign(new Request(new URL(path, CONSOLE_ORIGIN), init), { ip })
      ),
    logged,
  };
}
