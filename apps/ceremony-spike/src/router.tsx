import { createRouter } from '@tanstack/react-router';

import { routeTree } from './routeTree.gen';

/**
 * The spike's router. `scrollRestoration` stays off: it renders an inline
 * script (`ScriptOnce`), which the proxy's policy blocks.
 */
export function getRouter() {
  return createRouter({ routeTree });
}
