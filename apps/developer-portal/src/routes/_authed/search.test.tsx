import { RouterContextProvider } from '@tanstack/react-router';
import { renderToString } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';

vi.mock('../../server/actions/search', () => ({ searchFn: vi.fn() }));

vi.mock('@tanstack/react-router', async (importOriginal) => {
  const actual =
    await importOriginal<typeof import('@tanstack/react-router')>();
  return {
    ...actual,
    useRouter: vi.fn(() => ({ navigate: vi.fn() })),
    Link: ({ to, children }: { to: string; children: React.ReactNode }) => (
      <a href={to}>{children}</a>
    ),
  };
});

import { type SearchAnswer, searchFn } from '../../server/actions/search';
import type { Result } from '../../server/auth-server-client';
import { Route, type SearchPageSearch } from './search';

const PageComponent = Route.options.component as NonNullable<
  typeof Route.options.component
>;

// Route.useSearch() reads the match of the route's id; the route tree sets it.
(Route as unknown as { _id: string })._id = '/_authed/search';

const TOKEN = 'eyJhbGciOiJFUzM4NCJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl';

/** Renders the page on the server with its query and loader data, as the router would. */
function renderAt(
  search: SearchPageSearch,
  loaderData: Result<SearchAnswer> | null
): string {
  const match = {
    id: Route.id,
    routeId: Route.id,
    search,
    context: {},
    loaderData,
  };
  const router = {
    isServer: true,
    options: {},
    stores: {
      getMatchStore: () => ({ get: () => match }),
      matchStores: new Map(),
    },
  } as unknown as Parameters<typeof RouterContextProvider>[0]['router'];
  return renderToString(
    <RouterContextProvider router={router}>
      <PageComponent />
    </RouterContextProvider>
  );
}

const ANSWER: SearchAnswer = {
  clients: [
    {
      id: 'row-1',
      client_id: 'reports-3f9a1c',
      name: 'Reports dashboard',
      enabled: true,
    },
  ],
  sessions: [
    {
      sid: '0190c1b0-0000-7000-8000-000000000001',
      state: 'live',
      expiresAt: '2026-12-15T07:30:00.000Z',
      clientIds: ['reports-3f9a1c'],
    },
  ],
  tokens: [{ jti: 'jti-1', client_id: 'reports-3f9a1c', revoked: true }],
  clientPages: { 'reports-3f9a1c': 'row-1' },
};

describe('the search page (#607)', () => {
  it('opens with its form, and searches nothing without a query', async () => {
    const html = renderAt({}, null);
    expect(html).toContain('name="q"');
    expect(html).toContain('action="/search"');
    expect(html).toContain('method="get"');
    expect(html).not.toContain('role="alert"');
    expect(html).not.toContain('Nothing of yours');

    const loader = Route.options.loader as (ctx: {
      deps: { q: string | undefined };
    }) => Promise<unknown>;
    await expect(loader({ deps: { q: undefined } })).resolves.toBeNull();
    expect(searchFn).not.toHaveBeenCalled();
  });

  it('searches on the server for the query, so the page needs no script', async () => {
    vi.mocked(searchFn).mockResolvedValue({ ok: true, data: ANSWER });

    const loader = Route.options.loader as (ctx: {
      deps: { q: string };
    }) => Promise<unknown>;
    await expect(loader({ deps: { q: 'reports' } })).resolves.toEqual({
      ok: true,
      data: ANSWER,
    });
    expect(searchFn).toHaveBeenCalledWith({
      data: { q: 'reports', limit: 20 },
    });
  });

  it('sends a developer without a session to sign in', async () => {
    vi.mocked(searchFn).mockResolvedValue({
      ok: false,
      error: { code: 'UNAUTHENTICATED', message: 'Unauthorized', status: 401 },
    });

    const loader = Route.options.loader as (ctx: {
      deps: { q: string };
    }) => Promise<unknown>;
    await expect(loader({ deps: { q: 'reports' } })).rejects.toMatchObject({
      options: { to: '/login' },
    });
  });

  it('shows the groups in order, each row leading to its client, and the query in the field', () => {
    const html = renderAt({ q: 'reports' }, { ok: true, data: ANSWER });
    const clients = html.indexOf('Clients (1)');
    const sessions = html.indexOf('Sessions (1)');
    const tokens = html.indexOf('Revoked tokens (1)');
    expect(clients).toBeGreaterThan(-1);
    expect(sessions).toBeGreaterThan(clients);
    expect(tokens).toBeGreaterThan(sessions);
    expect(html).toContain('href="/clients/row-1"');
    expect(html).toContain('Reports dashboard');
    expect(html).toContain('0190c1b0-0000-7000-8000-000000000001');
    expect(html).toContain('Revoked access token issued to reports-3f9a1c');
    expect(html).toContain('value="reports"');
  });

  it('says so when nothing matches, and leaves out a group that is empty', () => {
    const none = renderAt(
      { q: 'zzz' },
      {
        ok: true,
        data: { clients: [], sessions: [], tokens: [], clientPages: {} },
      }
    );
    expect(none).toContain('Nothing of yours matches “zzz”.');

    const onlyClients = renderAt(
      { q: 'reports' },
      { ok: true, data: { ...ANSWER, sessions: [], tokens: [] } }
    );
    expect(onlyClients).toContain('Clients (1)');
    expect(onlyClients).not.toContain('Sessions (');
    expect(onlyClients).not.toContain('Revoked tokens (');
  });

  it('points a token to the token inspector, and searches and shows nothing of it', () => {
    const html = renderAt({ token: true }, null);
    expect(html).toContain('That looks like a token.');
    expect(html).toContain('href="/token-inspector"');
    expect(html).not.toContain('value="eyJ');
    expect(html).not.toContain('Nothing of yours');
  });

  it('tells a rate-limited developer to wait, and a sign-in without the scope to sign in again', () => {
    expect(
      renderAt(
        { q: 'reports' },
        {
          ok: false,
          error: {
            code: 'RATE_LIMITED',
            message: 'Too Many Requests',
            status: 429,
          },
        }
      )
    ).toContain('Too many requests. Please wait a moment and try again.');
    const forbidden = renderAt(
      { q: 'reports' },
      {
        ok: false,
        error: { code: 'FORBIDDEN', message: 'Forbidden', status: 403 },
      }
    );
    expect(forbidden).toContain('Your sign-in does not allow searching.');
    expect(forbidden).not.toContain('Static API keys');
  });

  it('reads only a query it would search for, and never keeps a token', () => {
    const validateSearch = Route.options.validateSearch as (
      raw: Record<string, unknown>
    ) => SearchPageSearch;
    expect(validateSearch({ q: ' reports ' })).toEqual({ q: 'reports' });
    expect(validateSearch({ q: '' })).toEqual({});
    expect(validateSearch({ q: 'x'.repeat(300) })).toEqual({});
    expect(validateSearch({ other: 'reports' })).toEqual({});
    expect(validateSearch({ q: TOKEN })).toEqual({ token: true });
    // A token too long to be a query is still no query.
    expect(validateSearch({ q: `${TOKEN}${'x'.repeat(400)}` })).toEqual({
      token: true,
    });
  });

  it('overwrites a dropped query, which the router would otherwise keep from the address', () => {
    const validateSearch = Route.options.validateSearch as (
      raw: Record<string, unknown>
    ) => SearchPageSearch;
    for (const q of ['', TOKEN, 'x'.repeat(300)]) {
      const search = validateSearch({ q });
      expect(Object.hasOwn(search, 'q')).toBe(true);
      expect(search.q).toBeUndefined();
    }
  });
});
