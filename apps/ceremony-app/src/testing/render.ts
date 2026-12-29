import { createRequestHandler } from '@tanstack/react-router/ssr/server';
import { vi } from 'vitest';

import { getRouter } from '../router';
import { createCeremonyHandler } from '../server/handler';
import type { LogFields, Logger, LogLevel } from '../server/log';
import { renderServerOnly } from '../server/render';
import type { StepReadLimit } from '../server/step-read-limit';

/** The interaction id of the contract's examples: 43 base64url characters. */
export const INTERACTION_ID = 'aW50ZXJhY3Rpb24taWQtb2YtMzItcmFuZG9tLWJ5dGU';

/** Where the tests' Interaction API is. Nothing listens there: `fetch` is a stub. */
export const API_ORIGIN = 'http://interaction-api.test';

/** The trace id every request of a test handler gets. */
export const TRACE_ID = '00000000-0000-4000-8000-00000000abcd';

/** The origin the tests' requests are made to: the realm's, behind the proxy. */
export const REALM_ORIGIN = 'https://realm.example';

export interface LoggedLine {
  readonly level: LogLevel;
  readonly message: string;
  readonly fields: LogFields;
}

export interface TestApp {
  /**
   * Answer one request, as the server would; `ip` is the browser's address
   * srvx would report (none by default).
   */
  readonly fetch: (
    path: string,
    init?: RequestInit,
    ip?: string
  ) => Promise<Response>;
  /** What the app logged, in order. */
  readonly logged: LoggedLine[];
  /** The requests made to the Interaction API, in order. */
  readonly apiCalls: Request[];
}

/** An answer of the stub Interaction API, by request. */
export type ApiAnswer = (request: Request) => Response | Promise<Response>;

/** The JSON answer of the API, with the content type it sends. */
export function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type':
        status < 300 ? 'application/json' : 'application/problem+json',
    },
  });
}

/**
 * The ceremony app as its server runs it, for a test: the request handler of
 * `server/handler.ts` with the render callback of `server/render.tsx`, but
 * the router's own request handler in place of Start's, which needs the Start
 * Vite plugin's virtual modules. The router, its routes and its loaders are
 * the app's own; `createServerOnlyFn` is the identity outside the plugin.
 *
 * The Interaction API is a stub `fetch` (`answer`) at {@link API_ORIGIN},
 * and no file is served under `/ui/assets/`. `locales` are the installed
 * locales, the shipped ones by default.
 */
export function createTestApp(
  answer: ApiAnswer = () => json(410, {}),
  options: {
    readonly locales?: readonly string[];
    readonly stepReadLimit?: StepReadLimit;
  } = {}
): TestApp {
  const logged: LoggedLine[] = [];
  const apiCalls: Request[] = [];
  const log: Logger = (level, message, fields = {}) =>
    logged.push({ level, message, fields });

  vi.stubEnv('INTERACTION_API_URL', API_ORIGIN);
  vi.stubGlobal(
    'fetch',
    async (input: RequestInfo | URL, init?: RequestInit) => {
      const request = new Request(input, init);
      apiCalls.push(request);
      return answer(request);
    }
  );

  const handler = createCeremonyHandler({
    render: (request) =>
      createRequestHandler({ createRouter: getRouter, request })(
        renderServerOnly
      ),
    assets: (_request, next) => next(),
    log,
    newTraceId: () => TRACE_ID,
    locales: options.locales,
    ...(options.stepReadLimit === undefined
      ? {}
      : { stepReadLimit: options.stepReadLimit }),
  });

  return {
    fetch: (path, init, ip) => {
      const request = new Request(new URL(path, REALM_ORIGIN), init);
      if (ip !== undefined) Object.defineProperty(request, 'ip', { value: ip });
      return handler(request);
    },
    logged,
    apiCalls,
  };
}
