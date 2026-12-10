import { renderToString } from 'react-dom/server';

import { CeremonyError, type CeremonyErrorKind, errorTitle } from '../components/ceremony-error';
import { STYLESHEET_URL } from '../styles/stylesheet';

/**
 * An error page the request handler answers before the router runs: a QAuth
 * cookie refused, a missing asset, a path outside `/ui/`. The same document
 * as the router's pages (`routes/__root.tsx`): the app's stylesheet and no
 * script. `no-store`, so no cache keeps it (ADR-019 Decision 5).
 */
export function errorResponse(
  kind: CeremonyErrorKind,
  status: number,
  traceId: string,
  headers: Readonly<Record<string, string>> = {}
): Response {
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
        <CeremonyError kind={kind} traceId={traceId} />
      </body>
    </html>
  );
  return new Response(`<!DOCTYPE html>${html}`, {
    status,
    headers: {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      ...headers,
    },
  });
}
