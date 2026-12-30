import { RouterContextProvider } from '@tanstack/react-router';
import { renderToString } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';

vi.mock('../../server/actions/clients', () => ({
  createClientFn: vi.fn(),
}));

vi.mock('../../server/actions/portal-issuer', () => ({
  portalIssuerFn: vi.fn(),
}));

vi.mock('@tanstack/react-router', async (importOriginal) => {
  const actual =
    await importOriginal<typeof import('@tanstack/react-router')>();
  return {
    ...actual,
    useRouter: vi.fn(() => ({ navigate: vi.fn() })),
    Link: ({ children }: { children: React.ReactNode }) => (
      <span>{children}</span>
    ),
  };
});

import type { NewClientSearch } from '../../components/add-app';
import { Route } from './clients.new';

const PageComponent = Route.options.component as NonNullable<
  typeof Route.options.component
>;

// Route.useSearch() reads the match of the route's id; the route tree sets it.
(Route as unknown as { _id: string })._id = '/_authed/clients/new';

/** Renders the page on the server, its query `search`, as the router would. */
function renderAt(search: NewClientSearch): string {
  const match = {
    id: Route.id,
    routeId: Route.id,
    search,
    context: {},
    loaderData: { issuer: 'https://auth.example.org/realms/dev' },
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

describe('NewClientPage', () => {
  it('opens the add-app wizard at its first question', () => {
    const html = renderAt({});
    expect(html).toContain('Add an app');
    expect(html).toContain('What are you building?');
    expect(html).toContain('href="/clients/new?form=advanced"');
    expect(html).toContain('Back to clients');
  });

  it('opens at an answer’s details from ?type=', () => {
    const html = renderAt({ type: 'spa' });
    expect(html).toContain('Tell us about your app');
    expect(html).toContain('Consider a backend for frontend');
  });

  it('names the realm’s issuer in the code it shows', () => {
    // An MCP server's answer shows the resource server's snippet at once.
    const html = renderAt({ type: 'mcp-server' });
    expect(html).toContain('https://auth.example.org/realms/dev');
    expect(html).not.toContain('https://auth.example.com');
  });

  it('leads an MCP server to the resource server registration (#605)', () => {
    const html = renderAt({ type: 'mcp-server' });
    expect(html).toContain('href="/resource-servers/new"');
    expect(html).toContain('Register a resource server');
    expect(html).not.toContain(
      'You cannot register a resource server on this page yet'
    );
  });

  it('keeps the full form for a developer who knows what they want', () => {
    const html = renderAt({ form: 'advanced' });
    expect(html).toContain('New OAuth client');
    expect(html).toContain('Create client');
    expect(html).not.toContain('What are you building?');
  });

  it('reads only a known answer or the full form from the query', () => {
    const validateSearch = Route.options.validateSearch as (
      raw: Record<string, unknown>
    ) => NewClientSearch;
    expect(validateSearch({ type: 'agent' })).toEqual({ type: 'agent' });
    expect(validateSearch({ form: 'advanced', type: 'agent' })).toEqual({
      form: 'advanced',
    });
    expect(validateSearch({ type: 'saml' })).toEqual({});
    expect(validateSearch({ form: 'simple' })).toEqual({});
  });
});
