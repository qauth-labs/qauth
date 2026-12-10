import { renderToString } from 'react-dom/server';

import { ConsoleError, type ConsoleErrorKind, errorTitle } from '../components/console-error';
import { STYLESHEET_URL } from '../styles/stylesheet';

/**
 * An error page the request handler answers before the router runs: a
 * missing asset, a request for a server function, a page that threw. The same
 * shell as the router's pages (`routes/__root.tsx`), with the app's
 * stylesheet and no script. `no-store`, so no cache keeps it.
 */
export function errorResponse(kind: ConsoleErrorKind, status: number, traceId: string): Response {
  const html = renderToString(
    <html lang="en">
      <head>
        <meta charSet="utf-8" />
        <meta name="viewport" content="width=device-width, initial-scale=1" />
        <meta name="robots" content="noindex" />
        <title>{errorTitle(kind)}</title>
        <link rel="stylesheet" href={STYLESHEET_URL} />
      </head>
      <body>
        <ConsoleError kind={kind} traceId={traceId} />
      </body>
    </html>
  );
  return new Response(`<!DOCTYPE html>${html}`, {
    status,
    headers: {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
    },
  });
}
