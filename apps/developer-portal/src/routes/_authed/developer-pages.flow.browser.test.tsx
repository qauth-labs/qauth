import { flowWalks } from '@qauth-labs/shared-testing/flow-walk-browser';
import type { ComponentType, ReactNode } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { commands, page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import { ClientSessionsSection } from '../../components/client-sessions-section';
import { PortalSearch } from '../../components/portal-search';
import { tokenOf } from '../../components/search-query';
import { validateCimdFn } from '../../server/actions/cimd';
import {
  listClientRefreshFamiliesFn,
  listClientSessionsFn,
} from '../../server/actions/client-sessions';
import { createResourceServerFn } from '../../server/actions/resource-servers';
import { searchFn } from '../../server/actions/search';
import { inspectTokenFn } from '../../server/actions/token-inspector';
import type { OAuthClient } from '../../server/auth-server-client';
import { Route as CimdRoute } from './cimd';
import { Route as NewResourceServerRoute } from './resource-servers.new';
import { Route as SearchRoute } from './search';
import { Route as TokenInspectorRoute } from './token-inspector';

/**
 * The walks of what the portal's pages do before they call the developer API, and after it answered:
 * `cimd-validation`, `portal-search`, `token-inspection`, `resource-server-registration` and
 * `client-sessions` of graphs/flows/developer. The pages are the real ones in a browser; the portal's server
 * functions are stubs that answer what the graph says the API answers. That the API does so is walked on the
 * real server (apps/auth-server/src/app/developer-api.flow.integration.test.ts).
 */

const { navigate } = vi.hoisted(() => ({ navigate: vi.fn() }));

vi.mock('../../server/actions/cimd', () => ({ validateCimdFn: vi.fn() }));
vi.mock('../../server/actions/search', () => ({ searchFn: vi.fn() }));
vi.mock('../../server/actions/token-inspector', () => ({
  inspectTokenFn: vi.fn(),
}));
vi.mock('../../server/actions/resource-servers', () => ({
  createResourceServerFn: vi.fn(),
}));
vi.mock('../../server/actions/client-sessions', () => ({
  listClientRefreshFamiliesFn: vi.fn(),
  revokeClientRefreshFamilyFn: vi.fn(),
  listClientSessionsFn: vi.fn(),
  endClientSessionFn: vi.fn(),
  revokeAllClientAccessFn: vi.fn(),
}));

vi.mock('@tanstack/react-router', async (importOriginal) => {
  const actual =
    await importOriginal<typeof import('@tanstack/react-router')>();
  return {
    ...actual,
    useRouter: () => ({ navigate }),
    Link: ({ to, children }: { to: string; children: ReactNode }) => (
      <a href={to}>{children}</a>
    ),
  };
});

/** A made-up token of a JWT's shape, put together here so that no scan takes it for a real one. */
const TOKEN = ['{"alg":"ES256"}', '{"sub":"user-1"}', 'signature']
  .map((part) => btoa(part).replaceAll('=', ''))
  .join('.');

beforeEach(() => vi.resetAllMocks());

/** The parts of a route that make its page of an address. */
interface PageRoute {
  readonly options: {
    readonly validateSearch?: unknown;
    readonly loaderDeps?: unknown;
    readonly loader?: unknown;
    readonly component?: unknown;
  };
}

/**
 * Opens `route` as the router does: the query is read, the loader runs, the page shows. Each navigation to
 * the page opens it again with the new query.
 *
 * @returns the queries the page was opened with, as the route reads them
 */
async function openPage(route: PageRoute): Promise<unknown[]> {
  const options = route.options as {
    validateSearch: (raw: object) => object;
    loaderDeps: (context: { search: object }) => object;
    loader: (context: { deps: object }) => Promise<unknown>;
    component: ComponentType;
  };
  const Page = options.component;
  const hooks = route as unknown as {
    useSearch: () => unknown;
    useLoaderData: () => unknown;
  };
  const opened: unknown[] = [];
  const load = async (raw: object) => {
    // The router keeps a key of the address that `validateSearch` does not return.
    const search = { ...raw, ...options.validateSearch(raw) };
    const data = await options.loader({ deps: options.loaderDeps({ search }) });
    opened.push(search);
    vi.spyOn(hooks, 'useSearch').mockReturnValue(search);
    vi.spyOn(hooks, 'useLoaderData').mockReturnValue(data);
  };
  await load({});
  const screen = await render(<Page />);
  navigate.mockImplementation(async ({ search }: { search: object }) => {
    await load(search);
    await screen.rerender(<Page />);
  });
  return opened;
}

const button = (name: string) =>
  page.getByRole('button', { name, exact: true });
const text = () => document.body.textContent ?? '';

// outside replay: the flow has no screens in its graph, so a replay calls the API and opens no page
describe('developer.cimd-validation, on the page', () => {
  const { walk } = flowWalks('developer/cimd-validation', commands);

  it('validates the URL of the form, and the same one again', () =>
    walk(
      { events: ['SUBMIT', 'SUBMIT'], ends: 'showingFindings' },
      async (path) => {
        vi.mocked(validateCimdFn).mockResolvedValue({
          ok: true,
          data: { verdict: 'accepted', findings: [] },
        } as never);
        await openPage(CimdRoute);
        const url = 'https://client.example.com/oauth/client.json';
        await userEvent.fill(
          page.getByRole('textbox', { name: 'Document URL' }),
          url
        );
        const submits = path.transitions.filter((t) => t.includes('|SUBMIT|'));
        for (const [i] of submits.entries()) {
          await userEvent.click(button('Validate'));
          await expect
            .poll(() => vi.mocked(validateCimdFn).mock.calls.length)
            .toBe(i + 1);
          await expect
            .element(page.getByText('This realm would accept the client.'))
            .toBeVisible();
        }
        expect(validateCimdFn).toHaveBeenLastCalledWith({ data: { url } });
      }
    ));
});

// outside replay: the flow has no screens in its graph, so a replay calls the API and opens no page
describe('developer.portal-search, on the page and in the header', () => {
  const { walk } = flowWalks('developer/portal-search', commands);
  const QUERY = { plain: 'orbit', token: TOKEN, unusable: '   ' };

  /** What the portal's search answers: the developer's own client, when one matches. */
  const answerOf = (match: unknown) =>
    vi.mocked(searchFn).mockResolvedValue({
      ok: true,
      data: {
        clients:
          match === 'own'
            ? [
                {
                  id: 'client-uuid',
                  client_id: 'orbit-app',
                  name: 'Orbit dashboard',
                  enabled: true,
                },
              ]
            : [],
        sessions: [],
        tokens: [],
        clientPages: {},
      },
    } as never);

  it.each([
    [{ match: 'own' }, 'showingGroups', 'Orbit dashboard'],
    [{ match: 'none' }, 'showingNothing', 'Nothing of yours matches'],
    [{ query: 'token' }, 'tokenPointed', 'That looks like a token.'],
    [{ query: 'unusable' }, 'page', undefined],
  ])('searches twice from the page: %j', (given, ends, shows) =>
    walk({ given, events: ['SUBMIT', 'SUBMIT'], ends }, async (path) => {
      answerOf(path.given['match']);
      const opened = await openPage(SearchRoute);
      const typed = QUERY[path.given['query'] as keyof typeof QUERY];
      for (const times of [1, 2]) {
        await userEvent.fill(
          page.getByRole('searchbox', { name: 'Search for' }),
          typed
        );
        await userEvent.click(button('Search'));
        await expect.poll(() => opened.length).toBe(times + 1);
        if (shows !== undefined) await expect.poll(text).toContain(shows);
        expect(searchFn).toHaveBeenCalledTimes(
          path.given['query'] === 'plain' ? times : 0
        );
      }
      expect(JSON.stringify(opened)).not.toContain(TOKEN);
      if (shows === undefined)
        await expect
          .element(page.getByRole('heading', { name: 'Results' }))
          .not.toBeInTheDocument();
    })
  );

  it.each([
    [{ match: 'own' }, 'showingGroups', 'Orbit dashboard'],
    [{ query: 'token' }, 'tokenPointed', 'Open the token inspector'],
  ])('searches from the header: %j', (given, ends, shows) =>
    walk({ given, events: ['TYPE'], ends }, async (path) => {
      answerOf(path.given['match']);
      await render(<PortalSearch />);
      await userEvent.keyboard('{Control>}k{/Control}');
      await userEvent.fill(
        page.getByRole('searchbox'),
        QUERY[path.given['query'] as keyof typeof QUERY]
      );
      await expect.poll(text).toContain(shows);
      expect(searchFn).toHaveBeenCalledTimes(
        path.given['query'] === 'plain' ? 1 : 0
      );
    })
  );
});

// outside replay: the flow has no screens in its graph, so a replay calls the API and opens no page
describe('developer.token-inspection, on the page', () => {
  const { walk } = flowWalks('developer/token-inspection', commands);
  const INSPECTED = {
    kind: 'inspected',
    inspection: {
      tokenType: 'access_token',
      key: { kid: 'key-1', algorithm: 'ES256', state: 'active' },
      subject: 'user-1',
      client_id: 'orbit-app',
      audience: [],
      scopes: ['openid'],
      jti: null,
      sid: null,
      issuedAt: null,
      expiresAt: null,
      expired: false,
      revocation: { token: false, session: null, key: false },
    },
  };

  it.each([
    [{}, 'showingInspection', 'orbit-app'],
    [{ body: 'invalid' }, 'showingFailed', 'The token could not be inspected.'],
  ])('inspects two tokens: %j', (given, ends, shows) =>
    walk({ given, events: ['SUBMIT', 'SUBMIT'], ends }, async (path) => {
      // The server function's own validator, which refuses a token that is too long.
      vi.mocked(inspectTokenFn).mockImplementation((async ({
        data,
      }: {
        data: { token: string };
      }) => {
        if (tokenOf(data.token) === undefined) throw new Error('Invalid input');
        return INSPECTED;
      }) as never);
      const Page = TokenInspectorRoute.options.component as ComponentType;
      await render(<Page />);
      const field = page.getByRole('textbox');
      const pasted =
        path.given['body'] === 'valid' ? TOKEN : 'a'.repeat(16_385);
      for (const times of [1, 2]) {
        await userEvent.fill(field, pasted);
        await userEvent.click(button('Inspect'));
        await expect
          .poll(() => vi.mocked(inspectTokenFn).mock.calls.length)
          .toBe(times);
        await expect.poll(text).toContain(shows);
        await expect.element(field).toHaveValue('');
      }
    })
  );
});

// outside replay: the flow has no screens in its graph, so a replay calls the API and opens no page
describe('developer.resource-server-registration, on the page', () => {
  const { walk } = flowWalks(
    'developer/resource-server-registration',
    commands
  );
  /** What the API answers a registration, which the portal's server function reads. */
  const CREATED = {
    status: 201,
    headers: {
      Location: '/developer/v1-rc.1/resource-servers/rs-1',
      ETag: '"1"',
      'Cache-Control': 'no-store',
    },
    body: {
      id: 'rs-1',
      resource: 'https://notes.example.com',
      status: 'pending',
    },
  };

  it.each([
    [{ form: 'unreadable' }, ['SUBMIT'], 'formRefused'],
    [{ form: 'unreadable' }, ['SUBMIT', 'CORRECT'], 'form'],
    [{}, ['SUBMIT'], 'created.pending'],
  ])('sends only a form it can read: %j, %j', (given, events, ends) =>
    walk({ given, events, ends }, async (path) => {
      vi.mocked(createResourceServerFn).mockResolvedValue({
        ok: true,
        data: CREATED.body,
      } as never);
      const Page = NewResourceServerRoute.options.component as ComponentType;
      await render(<Page />);
      const field = (name: string) =>
        page.getByRole('textbox', { name, exact: true });
      await userEvent.fill(field('Server URL'), 'https://notes.example.com');
      await userEvent.fill(field('Name'), 'Notes');
      await userEvent.fill(
        field('Scopes'),
        path.given['form'] === 'readable'
          ? 'notes:read Read your notes'
          : 'notes:read'
      );
      await userEvent.click(button('Register'));

      if (path.given['form'] === 'unreadable') {
        await expect.poll(text).toContain('Line 1: give the scope, a space');
        await expect.element(field('Name')).toHaveValue('Notes');
        if (events.includes('CORRECT'))
          await userEvent.fill(field('Scopes'), 'notes:read Read your notes');
        expect(createResourceServerFn).not.toHaveBeenCalled();
        return undefined;
      }
      await expect
        .poll(() => navigate.mock.lastCall)
        .toEqual([
          {
            to: '/resource-servers/$resourceServerId',
            params: { resourceServerId: CREATED.body.id },
          },
        ]);
      return CREATED;
    })
  );
});

// outside replay: the flow has no screens in its graph, so a replay calls the API and opens no page
describe('developer.client-sessions, on the page', () => {
  const { walk } = flowWalks('developer/client-sessions', commands);
  const ADA = { id: 'user-1', displayName: 'Ada Lovelace' };

  it.each([
    ['REVOKE_FAMILY', 'Revoke the refresh token of Ada Lovelace'],
    ['END_SESSION', 'End the session of Ada Lovelace'],
    ['REVOKE_ALL', 'Revoke all access…'],
  ])('ends nothing when %s is cancelled', (event, opens) =>
    walk({ events: [event, 'CANCEL'], ends: 'clientPage' }, async () => {
      const actions = await import('../../server/actions/client-sessions');
      vi.mocked(listClientRefreshFamiliesFn).mockResolvedValue({
        ok: true,
        data: {
          items: [
            {
              familyId: 'family-1',
              user: ADA,
              scopes: ['openid'],
              createdAt: 1_700_000_000_000,
              lastUsedAt: null,
              expiresAt: 1_700_100_000_000,
            },
          ],
          nextCursor: null,
        },
      } as never);
      vi.mocked(listClientSessionsFn).mockResolvedValue({
        ok: true,
        data: {
          items: [
            {
              sessionId: 'session-1',
              user: ADA,
              signedInAt: 1_700_000_000_000,
              firstSeenAt: 1_700_000_000_000,
              expiresAt: 1_700_100_000_000,
            },
          ],
          nextCursor: null,
        },
      } as never);
      await render(
        <ClientSessionsSection
          client={
            {
              id: 'client-uuid',
              clientId: 'app-123',
              name: 'My App',
            } as OAuthClient
          }
          onUnauthenticated={vi.fn()}
        />
      );
      const dialog = page.getByRole('alertdialog');
      await userEvent.click(button(opens));
      await expect.element(dialog).toBeVisible();
      await userEvent.click(dialog.getByRole('button', { name: 'Cancel' }));
      await expect.element(dialog).not.toBeInTheDocument();
      await expect.element(button(opens)).toBeVisible();
      expect(actions.revokeClientRefreshFamilyFn).not.toHaveBeenCalled();
      expect(actions.endClientSessionFn).not.toHaveBeenCalled();
      expect(actions.revokeAllClientAccessFn).not.toHaveBeenCalled();
    })
  );
});
