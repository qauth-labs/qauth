import { RouterContextProvider } from '@tanstack/react-router';
import { renderToString } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';

const { mockRedirect } = vi.hoisted(() => ({
  mockRedirect: vi.fn((opts: { to: string }) => {
    const err = new Error(`Redirect to ${opts.to}`) as Error & { to: string };
    err.to = opts.to;
    throw err;
  }),
}));

vi.mock('../server/actions/current-user', () => ({
  currentUserFn: vi.fn(),
}));

vi.mock('../server/actions/search', () => ({ searchFn: vi.fn() }));

vi.mock('@tanstack/react-router', async (importOriginal) => {
  const actual =
    await importOriginal<typeof import('@tanstack/react-router')>();
  return {
    ...actual,
    redirect: mockRedirect,
    // Route.useRouteContext() goes through the internal ./useRouter.js which reads React context
    // — that is provided by RouterContextProvider below.
    Outlet: () => null,
    // The header holds navigation links. A real `Link` calls
    // `router.buildLocation()`, which `fakeRouter` below deliberately does not
    // implement — it is the minimum needed for `useRouteContext`. Render an
    // anchor that KEEPS `to`, so the nav assertions below are still checking
    // where each link points rather than only that some text appeared.
    Link: ({ to, children }: { to: string; children: React.ReactNode }) => (
      <a href={to}>{children}</a>
    ),
  };
});

import { currentUserFn } from '../server/actions/current-user';
import { Route } from './_authed';

const PageComponent = Route.options.component as NonNullable<
  typeof Route.options.component
>;

// Route.id is a getter backed by Route._id, which is normally populated by the
// route tree generator via Route.init(). Set _id directly so that
// Route.useRouteContext() passes from: '/_authed' to useMatch in tests.
(Route as unknown as { _id: string })._id = '/_authed';

const testUser = { sub: 'u1', email: 'dev@example.com', email_verified: true };

// Minimal fake router for SSR-mode rendering via RouterContextProvider.
// Route.useRouteContext() → useMatch({ from: '/_authed' }) →
// router.stores.getMatchStore(from).get() when router.isServer === true (as of 1.170.41).
const authedMatch = {
  id: '/_authed',
  routeId: '/_authed',
  search: {},
  context: { user: testUser },
};
const fakeRouter = {
  isServer: true,
  options: {},
  stores: {
    getMatchStore: () => ({ get: () => authedMatch }),
    matchStores: new Map(),
  },
} as unknown as Parameters<typeof RouterContextProvider>[0]['router'];

describe('_authed beforeLoad guard', () => {
  it('throws a redirect to /login when currentUserFn returns null', async () => {
    vi.mocked(currentUserFn).mockResolvedValue(null);

    const beforeLoad = Route.options.beforeLoad as (
      ctx: unknown
    ) => Promise<unknown>;
    await expect(beforeLoad({})).rejects.toMatchObject({ to: '/login' });
    expect(mockRedirect).toHaveBeenCalledWith({ to: '/login' });
  });

  it('returns the user context when currentUserFn returns a user', async () => {
    vi.mocked(currentUserFn).mockResolvedValue({ user: testUser });

    const beforeLoad = Route.options.beforeLoad as (
      ctx: unknown
    ) => Promise<unknown>;
    const result = (await beforeLoad({})) as { user: typeof testUser };

    expect(result).toEqual({ user: testUser });
  });
});

describe('AuthedLayout component', () => {
  it('renders the portal header with user email and logout button', () => {
    const html = renderToString(
      <RouterContextProvider router={fakeRouter}>
        <PageComponent />
      </RouterContextProvider>
    );
    expect(html).toContain('QAuth Developer Portal');
    expect(html).toContain('dev@example.com');
    expect(html).toContain('Log out');
  });

  it('signs out with a form post to the server route, not from browser code (#710)', () => {
    const html = renderToString(
      <RouterContextProvider router={fakeRouter}>
        <PageComponent />
      </RouterContextProvider>
    );
    expect(html).toContain('action="/auth/logout"');
    expect(html).toContain('method="post"');
  });

  it('links to every tool of the portal, and to no page of consents (#1512)', () => {
    // The account console lists and revokes a person's connected apps (#691),
    // so the portal's own page of them is gone.
    const html = renderToString(
      <RouterContextProvider router={fakeRouter}>
        <PageComponent />
      </RouterContextProvider>
    );
    const nav = html.slice(html.indexOf('<nav'), html.indexOf('</nav>'));
    expect(
      [...nav.matchAll(/href="([^"]+)"/g)].map(([, href]) => href)
    ).toEqual([
      '/clients',
      '/cimd',
      '/resource-servers',
      '/token-inspector',
      '/flow-test',
    ]);
    expect(html).not.toContain('Authorized apps');
  });

  it('renders the search box, whose trigger is a link to the search page, and the token inspector link (#607)', () => {
    // The trigger is an anchor, so the search works without JavaScript; the
    // palette itself opens only in the browser.
    const html = renderToString(
      <RouterContextProvider router={fakeRouter}>
        <PageComponent />
      </RouterContextProvider>
    );
    expect(html).toMatch(
      /<a [^>]*href="\/search"[^>]*>\s*<span>Search<\/span>/
    );
    expect(html).toContain('aria-keyshortcuts="Control+K Meta+K"');
    expect(html).toContain('href="/token-inspector"');
    expect(html).toContain('Token inspector');
    // Closed, it holds no dialog.
    expect(html).not.toContain('role="dialog"');
  });
});
