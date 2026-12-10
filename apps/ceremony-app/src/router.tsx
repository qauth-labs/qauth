import { createRouter } from '@tanstack/react-router';

import { routeTree } from './routeTree.gen';

/**
 * The ceremony app's router, under `/ui` (ADR-019 Decision 5). Start sets the
 * same base path from Vite's `base`; it is named here too so the router
 * matches the same paths when the tests render it without Start.
 * `scrollRestoration` stays off: it renders an inline script, which the
 * proxy's policy refuses.
 */
export function getRouter() {
  return createRouter({ routeTree, basepath: '/ui' });
}
