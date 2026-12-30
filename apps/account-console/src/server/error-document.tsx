import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import { renderToString } from 'react-dom/server';

import {
  ConsoleError,
  type ConsoleErrorKind,
  errorTitle,
} from '../components/console-error';
import { STYLESHEET_URL } from '../styles/stylesheet';

/**
 * An error page the request handler answers before the router runs: a
 * missing asset, a request for a server function, a page that threw. The same
 * shell as the router's pages (`routes/__root.tsx`), with the app's
 * stylesheet and no script, in the request's locale, with its `lang` and
 * `dir`. `no-store`, so no cache keeps it.
 */
export function errorResponse(
  kind: ConsoleErrorKind,
  status: number,
  traceId: string,
  locale: string
): Response {
  const translator = translatorFor(locale);
  const html = renderToString(
    <html lang={translator.locale} dir={translator.dir}>
      <head>
        <meta charSet="utf-8" />
        <meta name="viewport" content="width=device-width, initial-scale=1" />
        <meta name="robots" content="noindex" />
        <title>{errorTitle(translator, kind)}</title>
        <link rel="stylesheet" href={STYLESHEET_URL} />
      </head>
      <body>
        <I18nProvider locale={translator.locale}>
          <ConsoleError kind={kind} traceId={traceId} />
        </I18nProvider>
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
