/// <reference types="vite/client" />
import { I18nProvider, textDirection } from '@qauth-labs/ui/i18n';
import { Asset, createRootRoute, Outlet, useTags } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';

import { CeremonyError, errorTitle } from '../components/ceremony-error';
import { loadRoot, requestTranslator } from '../server/pages';
import { STYLESHEET_URL } from '../styles/stylesheet';

const rootData = createServerOnlyFn(loadRoot);
const translator = createServerOnlyFn(requestTranslator);

export const Route = createRootRoute({
  loader: () => rootData(),
  head: ({ matches }) => ({
    meta: [
      { charSet: 'utf-8' },
      { name: 'viewport', content: 'width=device-width, initial-scale=1' },
      { name: 'robots', content: 'noindex' },
      // A child route names its own page; the root alone matched nothing.
      {
        title:
          matches.length > 1
            ? translator().t('ceremony.title')
            : errorTitle(translator(), 'not-found'),
      },
    ],
    links: [{ rel: 'stylesheet', href: STYLESHEET_URL }],
  }),
  component: RootDocument,
  notFoundComponent: NotFound,
  errorComponent: Failed,
});

/**
 * The document of every page. The ceremony app renders its pages on the
 * server only and never hydrates (ADR-020 §6, "Spike result"): no
 * `<Scripts />`, so no framework script and no inline script, and a page that
 * needs script will name its own file from `/ui/assets/` in its `head`. It is
 * written in the request's locale, which its `lang` and `dir` name.
 */
function RootDocument() {
  const { locale } = Route.useLoaderData();
  return (
    <html lang={locale} dir={textDirection(locale)}>
      <head>
        <ServerOnlyHeadContent />
      </head>
      <body>
        <I18nProvider locale={locale}>
          <Outlet />
        </I18nProvider>
      </body>
    </html>
  );
}

/**
 * `<HeadContent />` without the `modulepreload` links of the client build: a
 * page that never hydrates would only download them for nothing.
 */
function ServerOnlyHeadContent() {
  const tags = useTags().filter(
    (tag) => !(tag.tag === 'link' && tag.attrs?.['rel'] === 'modulepreload')
  );
  return (
    <>
      {tags.map((tag) => (
        <Asset {...tag} key={`tsr-meta-${JSON.stringify(tag)}`} />
      ))}
    </>
  );
}

function NotFound() {
  const { traceId } = Route.useLoaderData();
  return <CeremonyError kind="not-found" traceId={traceId} />;
}

/** A page whose loader threw: a fault of the app. The render callback logs it. */
function Failed() {
  const { traceId } = Route.useLoaderData();
  return <CeremonyError kind="unavailable" traceId={traceId} />;
}
