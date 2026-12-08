/// <reference types="vite/client" />
import {
  Asset,
  createRootRoute,
  HeadContent,
  Outlet,
  Scripts,
  useTags,
} from '@tanstack/react-router';
import { useEffect } from 'react';

import { CeremonyPage } from '../components/ceremony-page';
import { hydrates } from '../hydration';
import appCss from './root.css?url';

export const Route = createRootRoute({
  head: () => ({
    meta: [
      { charSet: 'utf-8' },
      { name: 'viewport', content: 'width=device-width, initial-scale=1' },
      { name: 'robots', content: 'noindex' },
      { title: 'Sign in — QAuth (stack spike)' },
    ],
    links: [{ rel: 'stylesheet', href: appCss }],
  }),
  component: RootComponent,
  notFoundComponent: () => (
    <CeremonyPage title="Page not found">
      <p>There is no ceremony page here.</p>
    </CeremonyPage>
  ),
});

/**
 * The document. With hydration on it renders TanStack Start's `<Scripts />`,
 * as every Start app does; with it off, no framework script at all (see
 * `server.tsx` for the dehydrated state), and a page that needs script names
 * its own file from `/ui/assets/` in its `head`.
 */
function RootComponent() {
  const hydrate = hydrates();
  return (
    <html lang="en">
      <head>{hydrate ? <HeadContent /> : <ServerOnlyHeadContent />}</head>
      <body>
        <Outlet />
        {hydrate ? (
          <>
            <HydrationMark />
            <Scripts />
          </>
        ) : null}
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

/** Marks the document once React has hydrated it, for the checks to wait on. */
function HydrationMark() {
  useEffect(() => {
    document.documentElement.dataset['hydrated'] = 'true';
  }, []);
  return null;
}
