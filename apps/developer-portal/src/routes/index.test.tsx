import { describe, expect, it, vi } from 'vitest';

vi.mock('../server/actions/current-user', () => ({
  currentUserFn: vi.fn(),
}));

const { mockRedirect } = vi.hoisted(() => ({
  mockRedirect: vi.fn((opts: { to: string }) => {
    const err = new Error(`Redirect to ${opts.to}`) as Error & { to: string };
    err.to = opts.to;
    return err;
  }),
}));

vi.mock('@tanstack/react-router', async (importOriginal) => {
  const actual =
    await importOriginal<typeof import('@tanstack/react-router')>();
  return {
    ...actual,
    redirect: mockRedirect,
  };
});

import { currentUserFn } from '../server/actions/current-user';
import { Route } from './index';

const beforeLoad = Route.options.beforeLoad as (
  ctx: unknown
) => Promise<unknown>;

describe('the root page (#1512)', () => {
  it('sends a developer with a session to the dashboard', async () => {
    vi.mocked(currentUserFn).mockResolvedValue({
      user: { sub: 'u1', email: 'dev@example.com', email_verified: true },
    });
    await expect(beforeLoad({})).rejects.toMatchObject({ to: '/dashboard' });
  });

  it('sends anyone else to the sign-in page', async () => {
    vi.mocked(currentUserFn).mockResolvedValue(null);
    await expect(beforeLoad({})).rejects.toMatchObject({ to: '/login' });
  });

  it('draws no page of its own', () => {
    expect(Route.options.component).toBeUndefined();
  });
});
