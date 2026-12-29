import { createRouter } from '@tanstack/react-router';
import { createIsomorphicFn } from '@tanstack/react-start';

import { Failed, NotFound } from './routes/__root';
import { routeTree } from './routeTree.gen';
import { currentRequest } from './server/request-context';

/**
 * The script nonce of the answer being rendered (`server/headers.ts`). On the
 * server it is the request's; in the browser the router reads it from the
 * page itself (the `csp-nonce` meta tag Start writes), so the browser build
 * carries none of this.
 */
const answerNonce = createIsomorphicFn()
  .server(() => currentRequest().nonce)
  .client((): string | undefined => undefined);

/**
 * What the router keeps of a route that failed: an error with no message of
 * the route's own. The router writes a failed route's error into the page's
 * state for the browser, so the cause (a session store's, an API's) must not
 * reach it. The server logs the cause first, with the request's trace id.
 */
export class RouteFault extends Error {
  constructor() {
    super('The page could not be loaded.');
    this.name = 'RouteFault';
  }
}

const logRouteFailure = createIsomorphicFn()
  .server((error: unknown) => {
    const { log, traceId } = currentRequest();
    log('error', 'a route failed', {
      traceId,
      error:
        error instanceof Error
          ? `${error.name}: ${error.message}`
          : 'a non-error value',
    });
  })
  .client(() => undefined);

/** Every route's `onError` that sets none of its own: log the cause, pass on a {@link RouteFault}. */
function sealRouteError(error: unknown): never {
  logRouteFailure(error);
  throw new RouteFault();
}

/**
 * The account console's router. `ssr.nonce` puts the answer's nonce on every
 * inline script Start renders (the router's state, the hydration), which the
 * policy allows and nothing else. `scrollRestoration` stays off: nothing
 * needs it, and it would write one more inline script.
 *
 * A route that fails shows the console's error page and one that matches
 * nothing its not-found page, wherever they sit in the tree; the error it
 * threw stays on the server ({@link RouteFault}). A redirect or a not-found
 * a route throws is no failure, and passes as it is.
 */
export function getRouter() {
  const router = createRouter({
    routeTree,
    ssr: { nonce: answerNonce() },
    defaultErrorComponent: Failed,
    defaultNotFoundComponent: NotFound,
  });
  for (const route of Object.values(router.routesById)) {
    route.options.onError ??= sealRouteError;
  }
  return router;
}
