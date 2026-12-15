import { renderToString } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';

vi.mock('../server/actions/current-user', () => ({
  currentUserFn: vi.fn(),
}));

vi.mock('../server/actions/sign-in-state', () => ({
  signInStateFn: vi.fn(),
}));

const { mockRedirect } = vi.hoisted(() => ({
  mockRedirect: vi.fn((opts: { to: string }) => {
    const err = new Error(`Redirect to ${opts.to}`) as Error & { to: string };
    err.to = opts.to;
    throw err;
  }),
}));

vi.mock('@tanstack/react-router', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@tanstack/react-router')>();
  return {
    ...actual,
    redirect: mockRedirect,
    Link: ({ to, children }: { to: string; children: React.ReactNode }) => (
      <a href={to}>{children}</a>
    ),
  };
});

import { currentUserFn } from '../server/actions/current-user';
import { Route, SignInPanel } from './login';

describe('login beforeLoad guard', () => {
  it('throws a redirect to /dashboard when user is already authenticated', async () => {
    vi.mocked(currentUserFn).mockResolvedValue({
      user: { sub: 'u1', email: 'dev@example.com', email_verified: true },
    });

    const beforeLoad = Route.options.beforeLoad as (ctx: unknown) => Promise<unknown>;
    await expect(beforeLoad({})).rejects.toMatchObject({ to: '/dashboard' });
    expect(mockRedirect).toHaveBeenCalledWith({ to: '/dashboard' });
  });

  it('does not redirect when user is not authenticated', async () => {
    vi.mocked(currentUserFn).mockResolvedValue(null);

    const beforeLoad = Route.options.beforeLoad as (ctx: unknown) => Promise<unknown>;
    await expect(beforeLoad({})).resolves.toBeUndefined();
  });
});

describe('login validateSearch', () => {
  const validateSearch = Route.options.validateSearch as (
    raw: Record<string, unknown>
  ) => Record<string, unknown>;

  it('reads ?failed as a sign-in that did not finish', () => {
    expect(validateSearch({ failed: true })).toEqual({ failed: true });
    expect(validateSearch({ failed: 'true' })).toEqual({ failed: true });
  });

  it('takes nothing else from the query', () => {
    expect(validateSearch({})).toEqual({});
    expect(validateSearch({ returnTo: 'https://evil.example' })).toEqual({});
  });
});

describe('the sign-in panel (#710)', () => {
  it('starts the sign-in at the realm through the server, with no password field', () => {
    const html = renderToString(<SignInPanel setUp failed={false} />);
    expect(html).toContain('action="/auth/login"');
    expect(html).toContain('method="get"');
    expect(html).toContain('name="returnTo" value="/dashboard"');
    expect(html).toContain('Sign in');
    // The portal takes no password: the realm's sign-in page does.
    expect(html).not.toContain('type="password"');
    expect(html).not.toContain('type="email"');
  });

  it('keeps the Create account link until the realm hosts its own sign-up', () => {
    const html = renderToString(<SignInPanel setUp failed={false} />);
    expect(html).toContain('href="/register"');
    expect(html).toContain('Create account');
  });

  it('says when a sign-in did not finish', () => {
    expect(renderToString(<SignInPanel setUp failed />)).toContain('did not finish');
    expect(renderToString(<SignInPanel setUp failed={false} />)).not.toContain('did not finish');
  });

  it('offers no sign-in, and says why, when sign-in is not set up', () => {
    const html = renderToString(<SignInPanel setUp={false} failed={false} />);
    expect(html).toContain('not set up');
    expect(html).not.toContain('action="/auth/login"');
    expect(html).toContain('href="/register"');
  });
});
