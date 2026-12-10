/// <reference types="vite/client" />
import { createRootRoute, HeadContent, Scripts } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';
import type { ReactNode } from 'react';

import { ConsoleError, errorTitle } from '../components/console-error';
import { CONSOLE_NAME } from '../components/console-shell';
import { loadRoot } from '../server/pages';
import { STYLESHEET_URL } from '../styles/stylesheet';

const rootData = createServerOnlyFn(loadRoot);

export const Route = createRootRoute({
  loader: () => rootData(),
  // Loaded once, on the server: the browser keeps the trace id of the request
  // that rendered the page and never calls the server-only loader.
  shouldReload: false,
  head: ({ matches }) => ({
    meta: [
      { charSet: 'utf-8' },
      { name: 'viewport', content: 'width=device-width, initial-scale=1' },
      { name: 'robots', content: 'noindex' },
      // A child route names its own page; the root alone matched nothing.
      { title: matches.length > 1 ? CONSOLE_NAME : errorTitle('not-found') },
    ],
    links: [{ rel: 'stylesheet', href: STYLESHEET_URL }],
  }),
  // The document around every page, an error page included: the root's own
  // error and not-found pages render inside it too.
  shellComponent: RootDocument,
  notFoundComponent: NotFound,
  errorComponent: Failed,
});

/**
 * The document of every page. It hydrates: `<Scripts />` loads the client
 * build from `/assets/` and writes the router's state, each inline script
 * with the answer's nonce (`router.tsx`).
 */
function RootDocument({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <head>
        <HeadContent />
      </head>
      <body>
        {children}
        <Scripts />
      </body>
    </html>
  );
}

/** The trace id of the request that rendered the page, which the root loaded. */
function useTraceId(): string {
  return Route.useMatch({ select: (match) => match.loaderData?.traceId }) ?? 'unknown';
}

/** The not-found page, for a path no route matches: the router's default too. */
export function NotFound() {
  return <ConsoleError kind="not-found" traceId={useTraceId()} />;
}

/**
 * The error page, for a route whose guard or loader failed: the router's
 * default too, so no route falls back to TanStack's own error block. The
 * error itself is not shown (`router.tsx` keeps it out of the page).
 */
export function Failed() {
  return <ConsoleError kind="unavailable" traceId={useTraceId()} />;
}
