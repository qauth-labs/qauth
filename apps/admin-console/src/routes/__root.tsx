/// <reference types="vite/client" />
import { createRootRoute, HeadContent, Outlet, Scripts } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';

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
  component: RootDocument,
  notFoundComponent: NotFound,
  errorComponent: Failed,
});

/**
 * The document of every page. It hydrates: `<Scripts />` loads the client
 * build from `/assets/` and writes the router's state, each inline script
 * with the answer's nonce (`router.tsx`).
 */
function RootDocument() {
  return (
    <html lang="en">
      <head>
        <HeadContent />
      </head>
      <body>
        <Outlet />
        <Scripts />
      </body>
    </html>
  );
}

function NotFound() {
  const { traceId } = Route.useLoaderData();
  return <ConsoleError kind="not-found" traceId={traceId} />;
}

/** A page whose loader threw: a fault of the app. The request handler logs it. */
function Failed() {
  const { traceId } = Route.useLoaderData();
  return <ConsoleError kind="unavailable" traceId={traceId} />;
}
