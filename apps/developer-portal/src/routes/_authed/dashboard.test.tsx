import { RouterContextProvider } from '@tanstack/react-router';
import { renderToString } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';

vi.mock('@tanstack/react-router', async (importOriginal) => {
  const actual =
    await importOriginal<typeof import('@tanstack/react-router')>();
  return {
    ...actual,
    // An anchor that keeps `to`, so a test reads where each link goes.
    Link: ({ to, children }: { to: string; children: React.ReactNode }) => (
      <a href={to}>{children}</a>
    ),
  };
});

import { Route } from './dashboard';

const PageComponent = Route.options.component as NonNullable<
  typeof Route.options.component
>;

// Route.id is a getter backed by Route._id, which is normally populated by the
// route tree generator via Route.init(). Set _id directly so that
// Route.useRouteContext() passes from: '/_authed/dashboard' to useMatch in tests.
(Route as unknown as { _id: string })._id = '/_authed/dashboard';

const testUser = { sub: 'u1', email: 'dev@example.com', email_verified: true };

// Minimal fake router for SSR-mode rendering via RouterContextProvider.
// Route.useRouteContext() → useMatch({ from: '/_authed/dashboard' }) →
// router.stores.getMatchStore(from).get() when router.isServer === true (as of 1.170.41).
const dashboardMatch = {
  id: '/_authed/dashboard',
  routeId: '/_authed/dashboard',
  search: {},
  context: { user: testUser },
};
const fakeRouter = {
  isServer: true,
  options: {},
  stores: {
    getMatchStore: () => ({ get: () => dashboardMatch }),
    matchStores: new Map(),
  },
} as unknown as Parameters<typeof RouterContextProvider>[0]['router'];

describe('DashboardPage component', () => {
  it('greets the user by email', () => {
    const html = renderToString(
      <RouterContextProvider router={fakeRouter}>
        <PageComponent />
      </RouterContextProvider>
    );
    expect(html).toContain('dev@example.com');
    expect(html).toContain('Welcome');
  });

  it('leads to each tool of the portal from its own card (#1512)', () => {
    const html = renderToString(
      <RouterContextProvider router={fakeRouter}>
        <PageComponent />
      </RouterContextProvider>
    );
    const titles = [...html.matchAll(/<h3[^>]*>([^<]*)<\/h3>/g)].map(
      ([, title]) => title
    );
    const links = [...html.matchAll(/<a href="([^"]*)">([^<]*)<\/a>/g)].map(
      ([, href, text]) => [href, text]
    );
    expect(titles).toEqual([
      'OAuth Clients',
      'API Keys',
      'Resource Servers',
      'CIMD Validator',
      'Token Inspector',
    ]);
    expect(links).toEqual([
      ['/clients', 'Manage clients'],
      // A client's keys are on the client's own page (#98).
      ['/clients', 'Pick a client'],
      ['/resource-servers', 'Manage resource servers'],
      ['/cimd', 'Validate a document'],
      ['/token-inspector', 'Inspect a token'],
    ]);
  });
});
