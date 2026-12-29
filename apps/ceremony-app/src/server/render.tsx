import {
  defineHandlerCallback,
  getSsrStatus,
  RouterServer,
} from '@tanstack/react-router/ssr/server';
import { renderToString } from 'react-dom/server';

import { routeOf } from './log';
import { currentRequest } from './request-context';

/**
 * The render callback of every page: the page rendered to a string, with no
 * framework script, no inline script and no hydration (ADR-020 §6, "Spike
 * result"). Start's handler (`src/server.tsx`) calls it in production, the
 * router's own handler in the tests (`src/testing/render.ts`).
 *
 * The status, and any header such as `Retry-After`, are the ones a loader set
 * (`server/pages.ts`); otherwise the status is the router's:
 * `404` for a path no route matches, `500` for a loader that threw, which is
 * logged. Every page is `no-store`: it may carry a step's CSRF value later,
 * and the proxy sends `no-store` on it anyway (ADR-019 Decision 5).
 */
export const renderServerOnly = defineHandlerCallback(
  ({ request, router, responseHeaders }) => {
    const html = renderToString(<RouterServer router={router} />);
    const context = currentRequest();
    const status = context.status ?? getSsrStatus(router);
    if (status >= 500 && context.status === undefined) {
      context.log('error', 'a page failed to render', {
        traceId: context.traceId,
        status,
        route: routeOf(new URL(request.url).pathname),
      });
    }
    for (const [name, value] of Object.entries(context.headers ?? {})) {
      responseHeaders.set(name, value);
    }
    responseHeaders.set('content-type', 'text/html; charset=utf-8');
    responseHeaders.set('cache-control', 'no-store');
    return new Response(`<!DOCTYPE html>${html}`, {
      status,
      headers: responseHeaders,
    });
  }
);
