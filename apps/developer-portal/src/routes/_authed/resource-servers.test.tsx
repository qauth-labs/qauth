import { renderToString } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';

vi.mock('../../server/actions/resource-servers', () => ({
  listResourceServersFn: vi.fn(),
  getResourceServerFn: vi.fn(),
  createResourceServerFn: vi.fn(),
}));

vi.mock('../../server/actions/portal-issuer', () => ({
  portalIssuerFn: vi.fn(async () => ({
    issuer: 'https://auth.example.org/realms/dev',
  })),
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

import {
  getResourceServerFn,
  listResourceServersFn,
} from '../../server/actions/resource-servers';
import type { ResourceServer, Result } from '../../server/auth-server-client';
import { Route as DetailRoute } from './resource-servers.$resourceServerId';
import { Route as ListRoute } from './resource-servers.index';
import { Route as NewRoute } from './resource-servers.new';

const ISSUER = 'https://auth.example.org/realms/dev';

const PENDING: ResourceServer = {
  id: '0190b9f2-6a1e-7c3d-9a40-2b7d5e1f0b01',
  resource: 'https://mcp.example.com/notes',
  name: 'Notes MCP server',
  scopes: [
    { scope: 'notes:read', text: { en: 'Read your notes' }, sensitive: false },
    {
      scope: 'notes:write',
      text: { en: 'Change your notes' },
      sensitive: true,
    },
  ],
  status: 'pending',
  createdAt: 1,
  updatedAt: 1,
};

function render(route: { options: { component?: unknown } }): string {
  const Page = route.options.component as () => React.ReactElement;
  return renderToString(<Page />);
}

/** The HTML of a text as React writes it: quotes escaped. */
function escaped(text: string): string {
  return text
    .replaceAll('&', '&amp;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#x27;');
}

describe('the resource server list (#605)', () => {
  it('shows each of the developer’s servers with where it stands', () => {
    vi.spyOn(ListRoute, 'useLoaderData').mockReturnValue({
      ok: true,
      data: {
        resourceServers: [
          PENDING,
          { ...PENDING, id: 'b', name: null, status: 'approved' },
        ],
      },
    } as never);
    const html = render(ListRoute);
    expect(html).toContain('Resource servers');
    expect(html).toContain('Notes MCP server');
    expect(html).toContain('Pending approval');
    expect(html).toContain('Approved');
    expect(html).toContain('https://mcp.example.com/notes');
    expect(html).toContain('Register a resource server');
  });

  it('says what to do with none, and what went wrong with an error', () => {
    vi.spyOn(ListRoute, 'useLoaderData').mockReturnValue({
      ok: true,
      data: { resourceServers: [] },
    } as never);
    expect(render(ListRoute)).toContain(
      'You have not registered a resource server yet.'
    );

    vi.spyOn(ListRoute, 'useLoaderData').mockReturnValue({
      ok: false,
      error: { code: 'NETWORK_ERROR', message: 'down', status: 0 },
    } as never);
    expect(render(ListRoute)).toContain('Could not reach the server.');
  });

  it('sends a signed-out developer to sign in', async () => {
    vi.mocked(listResourceServersFn).mockResolvedValue({
      ok: false,
      error: { code: 'UNAUTHENTICATED', message: 'expired', status: 401 },
    } as never);
    const loader = ListRoute.options.loader as () => Promise<unknown>;
    await expect(loader()).rejects.toMatchObject({ options: { to: '/login' } });
  });
});

describe('a resource server’s page (#605)', () => {
  function renderDetail(
    result: Result<ResourceServer>,
    issuer: string | null = ISSUER
  ): string {
    vi.spyOn(DetailRoute, 'useLoaderData').mockReturnValue({
      result,
      issuer,
    } as never);
    return render(DetailRoute);
  }

  it('shows a pending server, its scopes, its metadata and its guard’s configuration', () => {
    const html = renderDetail({ ok: true, data: PENDING });
    expect(html).toContain('Notes MCP server');
    expect(html).toContain('Pending approval');
    expect(html).toContain('its scopes are not granted for it');
    expect(html).toContain('notes:write');
    expect(html).toContain('Change your notes (sensitive)');
    // The metadata URL and document resource-guard serves for this configuration.
    expect(html).toContain(
      'https://mcp.example.com/.well-known/oauth-protected-resource/notes'
    );
    expect(html).toContain(
      escaped(`"authorization_servers": [\n    "${ISSUER}"\n  ]`)
    );
    expect(html).toContain(
      escaped(`"resource": "https://mcp.example.com/notes"`)
    );
    // And the configuration that serves it.
    expect(html).toContain(
      escaped(`resource: 'https://mcp.example.com/notes'`)
    );
    expect(html).toContain(
      escaped(`scopesSupported: ['notes:read', 'notes:write']`)
    );
    expect(html).toContain('npm install @qauth-labs/resource-guard');
  });

  it('says so when the realm’s issuer is not known, and still shows the configuration', () => {
    const html = renderDetail(
      { ok: true, data: { ...PENDING, status: 'approved' } },
      null
    );
    expect(html).toContain('Approved');
    expect(html).toContain('The realm’s issuer is not known here.');
    expect(html).not.toContain('Metadata document');
    expect(html).toContain(
      escaped(`resource: 'https://mcp.example.com/notes'`)
    );
  });

  it('answers another developer’s server as one it cannot show', () => {
    const html = renderDetail({
      ok: false,
      error: { code: 'NOT_FOUND', message: 'Not Found', status: 404 },
    });
    expect(html).toContain(
      'This resource server was not found, or it is not yours.'
    );
    expect(html).not.toContain('Protected resource metadata');
  });

  it('reads the server and the realm’s issuer as it loads', async () => {
    vi.mocked(getResourceServerFn).mockResolvedValue({
      ok: true,
      data: PENDING,
    });
    const loader = DetailRoute.options.loader as (ctx: {
      params: { resourceServerId: string };
    }) => Promise<unknown>;
    await expect(
      loader({ params: { resourceServerId: PENDING.id } })
    ).resolves.toEqual({
      result: { ok: true, data: PENDING },
      issuer: ISSUER,
    });
    expect(getResourceServerFn).toHaveBeenCalledWith({
      data: { id: PENDING.id },
    });
  });
});

describe('the registration form (#605)', () => {
  it('asks for the server’s URL, a name and its scopes', () => {
    const html = render(NewRoute);
    expect(html).toContain('Register a resource server');
    expect(html).toContain('name="resource"');
    expect(html).toContain('name="name"');
    expect(html).toContain('name="scopes"');
  });
});
