import { RouterContextProvider } from '@tanstack/react-router';
import { renderToString } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';

vi.mock('../../server/actions/cimd', () => ({ validateCimdFn: vi.fn() }));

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

import { validateCimdFn } from '../../server/actions/cimd';
import type { CimdValidation, Result } from '../../server/auth-server-client';
import { type CimdSearch, Route } from './cimd';

const PageComponent = Route.options.component as NonNullable<
  typeof Route.options.component
>;

// Route.useSearch() reads the match of the route's id; the route tree sets it.
(Route as unknown as { _id: string })._id = '/_authed/cimd';

const URL_ = 'https://app.example.com/oauth/client.json';

/** Renders the page on the server with its query and loader data, as the router would. */
function renderAt(
  search: CimdSearch,
  loaderData: Result<CimdValidation> | null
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

const REFUSED: CimdValidation = {
  verdict: 'refused',
  findings: [
    {
      code: 'redirect_uri_http_not_loopback',
      severity: 'error',
      field: 'redirect_uris[0]',
      message:
        'The redirect URI uses plain http to a host that is not a loopback address.',
      hint: 'Use https, or plain http only to 127.0.0.1, [::1] or localhost (RFC 8252 §7.3).',
    },
    {
      code: 'post_logout_redirect_uris_ignored',
      severity: 'warning',
      field: 'post_logout_redirect_uris[0]',
      message: 'QAuth ignores post_logout_redirect_uris.',
      hint: 'Use https URIs.',
    },
    {
      code: 'scope_ignored',
      severity: 'info',
      field: 'scope',
      message: 'QAuth ignores scope.',
      hint: 'Leave it out.',
    },
  ],
};

describe('the CIMD validator page (#604)', () => {
  it('opens with its form, and validates nothing without a URL', async () => {
    const html = renderAt({}, null);
    expect(html).toContain('Validate a client metadata document');
    expect(html).toContain('name="url"');
    expect(html).toContain('action="/cimd"');
    expect(html).not.toContain('role="alert"');

    const loader = Route.options.loader as (ctx: {
      deps: CimdSearch;
    }) => Promise<unknown>;
    await expect(loader({ deps: {} })).resolves.toBeNull();
    expect(validateCimdFn).not.toHaveBeenCalled();
  });

  it('shows the verdict and the findings grouped by severity, each with its fix', () => {
    const html = renderAt({ url: URL_ }, { ok: true, data: REFUSED });
    expect(html).toContain('This realm would refuse the client.');
    const errors = html.indexOf('Errors (1)');
    const warnings = html.indexOf('Warnings (1)');
    const notes = html.indexOf('Notes (1)');
    expect(errors).toBeGreaterThan(-1);
    expect(warnings).toBeGreaterThan(errors);
    expect(notes).toBeGreaterThan(warnings);
    expect(html).toContain(
      'How to fix: </span>Use https, or plain http only to 127.0.0.1'
    );
    expect(html).toContain('redirect_uris[0]');
    expect(html).toContain('redirect_uri_http_not_loopback');
    // The URL fills the field again.
    expect(html).toContain(`value="${URL_}"`);
  });

  it('says so when a document has no finding', () => {
    const html = renderAt(
      { url: URL_ },
      { ok: true, data: { verdict: 'accepted', findings: [] } }
    );
    expect(html).toContain('This realm would accept the client.');
    expect(html).toContain('No findings');
    expect(html).not.toContain('Errors (');
  });

  it('tells a rate-limited developer to wait, and a sign-in without the scope to sign in again', () => {
    expect(
      renderAt(
        { url: URL_ },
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
      { url: URL_ },
      {
        ok: false,
        error: { code: 'FORBIDDEN', message: 'Forbidden', status: 403 },
      }
    );
    expect(forbidden).toContain(
      'Your sign-in does not allow validating documents.'
    );
    expect(forbidden).not.toContain('Static API keys');
  });

  it('shows the URL of a page another site opened in its form, not validated yet', () => {
    const html = renderAt(
      { url: URL_ },
      {
        ok: false,
        error: {
          code: 'OPENED_FROM_ANOTHER_SITE',
          message:
            'This page was opened from another site. Press Validate to check this URL.',
          status: 403,
        },
      }
    );
    expect(html).toContain('Not validated yet.');
    expect(html).toContain('Press Validate to check this URL.');
    expect(html).toContain(`value="${URL_}"`);
    expect(html).not.toContain('could not be validated');
  });

  it('reads only a URL it would send from the query', () => {
    const validateSearch = Route.options.validateSearch as (
      raw: Record<string, unknown>
    ) => CimdSearch;
    expect(validateSearch({ url: ` ${URL_} ` })).toEqual({ url: URL_ });
    expect(validateSearch({ url: '' })).toEqual({});
    expect(validateSearch({ url: 'x'.repeat(5000) })).toEqual({});
    expect(validateSearch({ other: URL_ })).toEqual({});
  });
});
