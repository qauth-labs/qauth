import { portalAuth, SIGNED_OUT_PATH } from './portal-auth';

/**
 * The answers of the portal's sign-in routes (#710), for the server routes
 * under `src/routes/auth/`: `/auth/login` and `/auth/callback` take `GET`,
 * `/auth/logout` takes the sign-out form's `POST`. Without sign-in settings
 * the portal signs nobody in, and each answers 404. `/register` (`signUp`,
 * #711) takes `GET` too; it leads to the sign-in page then, which says why.
 */
export type SignInRoute = 'login' | 'callback' | 'logout' | 'signUp';

export async function answerSignInRoute(
  route: SignInRoute,
  request: Request
): Promise<Response> {
  const auth = portalAuth();
  if (auth === undefined) {
    if (route === 'signUp') {
      return new Response(null, {
        status: 303,
        headers: { location: SIGNED_OUT_PATH, 'cache-control': 'no-store' },
      });
    }
    return new Response('Sign-in is not set up on this portal.', {
      status: 404,
      headers: {
        'content-type': 'text/plain; charset=utf-8',
        'cache-control': 'no-store',
      },
    });
  }
  return auth[route](request);
}

/** Whether the portal has its sign-in settings: the sign-in page says so when it has not. */
export function signInIsSetUp(): boolean {
  return portalAuth() !== undefined;
}

/**
 * Whether the sign-in page offers "Create account" (#711): only with sign-in
 * set up and while the realm offers sign-up. A realm that cannot be read
 * offers none.
 */
export async function signUpIsOffered(): Promise<boolean> {
  return (await portalAuth()?.signUpOffered()) ?? false;
}
