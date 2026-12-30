import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import { renderToString } from 'react-dom/server';

import {
  CeremonyError,
  type CeremonyErrorKind,
  errorTitle,
} from '../components/ceremony-error';
import { COPY_SCRIPT_URL, THEME_SCRIPT_URL } from '../enhance/scripts';
import { STYLESHEET_URL } from '../styles/stylesheet';

/**
 * An error page the request handler answers before the router runs: a QAuth
 * cookie refused, a missing asset, a path outside `/ui/`. The same document
 * as the router's pages (`routes/__root.tsx`): the app's stylesheet and the
 * dark mode switch's script file, no inline script, the app's default brand,
 * in the request's locale, with its `lang` and `dir`. `no-store`, so no cache
 * keeps it (ADR-019 Decision 5).
 */
export function errorResponse(
  kind: CeremonyErrorKind,
  status: number,
  traceId: string,
  locale: string,
  headers: Readonly<Record<string, string>> = {}
): Response {
  const translator = translatorFor(locale);
  const html = renderToString(
    <html lang={translator.locale} dir={translator.dir} data-theme-switch="">
      <head>
        <meta charSet="utf-8" />
        <meta name="viewport" content="width=device-width, initial-scale=1" />
        <meta name="robots" content="noindex" />
        <title>{errorTitle(translator, kind)}</title>
        <link rel="stylesheet" href={STYLESHEET_URL} />
        <script src={THEME_SCRIPT_URL} />
        <script src={COPY_SCRIPT_URL} defer />
      </head>
      <body>
        <I18nProvider locale={translator.locale}>
          <CeremonyError kind={kind} traceId={traceId} />
        </I18nProvider>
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
