/// <reference types="vite/client" />
import {
  I18nProvider,
  SOURCE_LOCALE,
  textDirection,
} from '@qauth-labs/ui/i18n';
import { createRootRoute, HeadContent, Scripts } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';
import type { ReactNode } from 'react';

import { ConsoleError, errorTitle } from '../components/console-error';
import { headTranslator } from '../components/console-shell';
import { loadRoot } from '../server/pages';
import { STYLESHEET_URL } from '../styles/stylesheet';
import { THEME_SCRIPT_URL } from '../theme/script';

const rootData = createServerOnlyFn(loadRoot);

export const Route = createRootRoute({
  loader: () => rootData(),
  // Loaded once, on the server: the browser keeps the trace id, the locale and
  // the realm's texts of the request that rendered the page and never calls the server-only
  // loader.
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        { charSet: 'utf-8' },
        { name: 'viewport', content: 'width=device-width, initial-scale=1' },
        { name: 'robots', content: 'noindex' },
        // A child route names its own page; the root alone matched nothing.
        {
          title:
            matches.length > 1
              ? translator.t('account.name')
              : errorTitle(translator, 'not-found'),
        },
      ],
      links: [{ rel: 'stylesheet', href: STYLESHEET_URL }],
      // Before the first paint: the person's dark mode choice, if they made one.
      scripts: [{ src: THEME_SCRIPT_URL }],
    };
  },
  // The document around every page, an error page included: the root's own
  // error and not-found pages render inside it too.
  shellComponent: RootDocument,
  notFoundComponent: NotFound,
  errorComponent: Failed,
});

/**
 * The document of every page. It hydrates: `<Scripts />` loads the client
 * build from `/assets/` and writes the router's state, each inline script
 * with the answer's nonce (`router.tsx`). It is written in the request's
 * locale, which its `lang` and `dir` name, with the realm's own texts where
 * it has any. The theme script may set
 * `data-theme` on the root before the page hydrates, which React is told to
 * expect (`suppressHydrationWarning`, for the root element alone).
 */
function RootDocument({ children }: { children: ReactNode }) {
  const locale = useLocale();
  const overrides = Route.useMatch({
    select: (match) => match.loaderData?.overrides,
  });
  return (
    <html lang={locale} dir={textDirection(locale)} suppressHydrationWarning>
      <head>
        <HeadContent />
      </head>
      <body>
        <I18nProvider
          locale={locale}
          {...(overrides === undefined ? {} : { overrides })}
        >
          {children}
        </I18nProvider>
        <Scripts />
      </body>
    </html>
  );
}

/** The locale of the request that rendered the page, which the root loaded. */
function useLocale(): string {
  return (
    Route.useMatch({ select: (match) => match.loaderData?.locale }) ??
    SOURCE_LOCALE
  );
}

/** The trace id of the request that rendered the page, which the root loaded. */
export function useTraceId(): string {
  return (
    Route.useMatch({ select: (match) => match.loaderData?.traceId }) ??
    'unknown'
  );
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
