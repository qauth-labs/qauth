import { createRouter } from '@tanstack/react-router';
import { createIsomorphicFn } from '@tanstack/react-start';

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
 * The account console's router. `ssr.nonce` puts the answer's nonce on every
 * inline script Start renders (the router's state, the hydration), which the
 * policy allows and nothing else. `scrollRestoration` stays off: nothing
 * needs it, and it would write one more inline script.
 */
export function getRouter() {
  return createRouter({ routeTree, ssr: { nonce: answerNonce() } });
}
