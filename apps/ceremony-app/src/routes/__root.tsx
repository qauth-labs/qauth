/// <reference types="vite/client" />
import {
  I18nProvider,
  type MessageOverrides,
  textDirection,
} from '@qauth-labs/ui/i18n';
import {
  Asset,
  createRootRoute,
  Outlet,
  useMatches,
  useTags,
} from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';

import { DEFAULT_PAGE_BRAND, type PageBrand } from '../brand';
import { CeremonyError, errorTitle } from '../components/ceremony-error';
import { COPY_SCRIPT_URL, THEME_SCRIPT_URL } from '../enhance/scripts';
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
    // The dark mode switch, a file of the realm origin: in the head, so a
    // stored choice applies before the page is drawn (`enhance/theme.js`).
    // The not-found page, which the root alone draws, also copies its trace
    // id (`enhance/copy.js`, #708).
    scripts:
      matches.length > 1
        ? [{ src: THEME_SCRIPT_URL }]
        : [{ src: THEME_SCRIPT_URL }, { src: COPY_SCRIPT_URL, defer: true }],
  }),
  component: RootDocument,
  notFoundComponent: NotFound,
  errorComponent: Failed,
});

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null;

/**
 * The locale a page's step read chose (`StepPageData.locale`): the person's
 * choice for the interaction first (#1365); and the realm's own texts for it
 * (`StepPageData.overrides`, #1599). Else none, and the page takes the
 * request's locale and QAuth's texts.
 */
function useStepTexts(): {
  readonly locale?: string;
  readonly overrides?: MessageOverrides;
} {
  const matches: readonly { loaderData?: unknown }[] = useMatches();
  for (const match of matches) {
    const data = match.loaderData;
    if (
      isObject(data) &&
      data['kind'] === 'step' &&
      typeof data['locale'] === 'string'
    ) {
      const { locale, overrides } = data;
      return isObject(overrides) ? { locale, overrides } : { locale };
    }
  }
  return {};
}

/** The brand a page's step read gave (`StepPageData.brand`), or the app's defaults. */
function usePageBrand(): PageBrand {
  const matches: readonly { loaderData?: unknown }[] = useMatches();
  for (const match of matches) {
    const data = match.loaderData;
    if (isObject(data) && data['kind'] === 'step' && isObject(data['brand'])) {
      return data['brand'] as unknown as PageBrand;
    }
  }
  return DEFAULT_PAGE_BRAND;
}

/**
 * The document of every page. The ceremony app renders its pages on the
 * server only and never hydrates (ADR-020 §6, "Spike result"): no
 * `<Scripts />`, so no framework script and no inline script; every page names
 * the dark mode switch's file from `/ui/assets/` in its head, and a page that
 * needs more script names its own the same way. It is written in the
 * request's locale, or on a step page in the one its step read chose, which
 * its `lang` and `dir` name.
 *
 * Dark mode follows the system and can be switched by hand
 * (`data-theme-switch`, which `enhance/theme.js` reads); a realm that turned
 * it off gets `data-theme="light"`, so the page stays light whatever the
 * system prefers (ADR-020 §5 criterion 10).
 */
function RootDocument() {
  const root = Route.useLoaderData();
  const step = useStepTexts();
  const locale = step.locale ?? root.locale;
  const brand = usePageBrand();
  return (
    <html
      lang={locale}
      dir={textDirection(locale)}
      {...(brand.darkMode
        ? { 'data-theme-switch': '' }
        : { 'data-theme': 'light' })}
    >
      <head>
        <ServerOnlyHeadContent />
      </head>
      <body>
        <I18nProvider
          locale={locale}
          {...(step.overrides === undefined
            ? {}
            : { overrides: step.overrides })}
        >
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
