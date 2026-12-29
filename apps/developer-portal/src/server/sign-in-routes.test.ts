import { afterEach, describe, expect, it, vi } from 'vitest';

describe('the sign-in routes without sign-in settings (#710)', () => {
  afterEach(() => {
    vi.unstubAllEnvs();
    vi.resetModules();
  });

  it('answer 404, and the sign-in page is told sign-in is not set up', async () => {
    vi.stubEnv('PORTAL_ISSUER', '');
    vi.stubEnv('PORTAL_CLIENT_KEY_FILE', '');
    vi.stubEnv('PORTAL_URL', '');
    const { answerSignInRoute, signInIsSetUp, signUpIsOffered } =
      await import('./sign-in-routes');

    for (const route of ['login', 'callback', 'logout'] as const) {
      const answer = await answerSignInRoute(
        route,
        new Request('https://portal.example.com/')
      );
      expect(answer.status).toBe(404);
    }
    // #711: an old link to the sign-up page lands on the sign-in page, which says why.
    const signUp = await answerSignInRoute(
      'signUp',
      new Request('https://portal.example.com/register')
    );
    expect(signUp.status).toBe(303);
    expect(signUp.headers.get('location')).toBe('/login');
    expect(signInIsSetUp()).toBe(false);
    expect(await signUpIsOffered()).toBe(false);
  });

  it('refuse to run on settings given in part', async () => {
    vi.stubEnv('PORTAL_ISSUER', 'https://auth.example.com');
    vi.stubEnv('PORTAL_CLIENT_KEY_FILE', '');
    vi.stubEnv('PORTAL_URL', '');
    const { signInIsSetUp } = await import('./sign-in-routes');
    expect(() => signInIsSetUp()).toThrow('PORTAL_URL is not set.');
  });
});
