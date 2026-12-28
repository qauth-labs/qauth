import { createRouter } from '@tanstack/react-router';
import { createIsomorphicFn } from '@tanstack/react-start';

import { routeTree } from './routeTree.gen';
import { answerNonce } from './server/request-nonce';

/**
 * The script nonce of the answer being rendered (`server/headers.ts`): Start
 * writes it on every inline script of the page. In the browser the router reads
 * it from the page itself.
 */
const scriptNonce = createIsomorphicFn()
  .server(() => answerNonce())
  .client((): string | undefined => undefined);

export function getRouter() {
  const router = createRouter({
    routeTree,
    scrollRestoration: true,
    ssr: { nonce: scriptNonce() },
  });

  return router;
}
