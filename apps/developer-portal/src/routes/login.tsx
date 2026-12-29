import { Button } from '@qauth-labs/ui';
import { createFileRoute, redirect } from '@tanstack/react-router';

import { currentUserFn } from '../server/actions/current-user';
import { signInStateFn } from '../server/actions/sign-in-state';

/**
 * The sign-in page, `/login` (#710): where every signed-in page sends a
 * browser that has no session, where a sign-out ends, and where a sign-in that
 * did not finish lands (`?failed=true`). Its one control starts the sign-in on
 * the realm's sign-in page (`GET /auth/login`): the portal takes no password
 * itself. It is a form, not a link, because it leads to a route of the
 * server, not a page. The "Create account" link leads to the realm's hosted
 * sign-up through `GET /register` (#711), and shows only while the realm
 * offers sign-up. A portal whose sign-in is not set up
 * says so instead, and offers no sign-in.
 */
export const Route = createFileRoute('/login')({
  validateSearch: (search: Record<string, unknown>): { failed?: true } =>
    search['failed'] === undefined ? {} : { failed: true },
  beforeLoad: async () => {
    const result = await currentUserFn();
    if (result !== null) {
      throw redirect({ to: '/dashboard' });
    }
  },
  loader: () => signInStateFn(),
  component: LoginPage,
});

/** The page a sign-in ends on when the sign-in page starts it. */
export const SIGN_IN_RETURN_TO = '/dashboard';

function LoginPage() {
  const { failed } = Route.useSearch();
  const { setUp, signUp } = Route.useLoaderData();
  return <SignInPanel setUp={setUp} signUp={signUp} failed={failed === true} />;
}

/** The sign-in page's panel, apart from the route so a test renders it alone. */
export function SignInPanel({
  setUp,
  signUp,
  failed,
}: {
  setUp: boolean;
  signUp: boolean;
  failed: boolean;
}) {
  return (
    <main className="bg-background flex min-h-screen items-center justify-center px-4">
      <div className="rounded-surface border-border bg-card w-full max-w-md space-y-6 border p-8">
        <h1 className="text-foreground text-3xl leading-tight">
          Sign in to the developer portal
        </h1>

        {!setUp ? (
          <p role="status" className="text-muted-foreground text-sm">
            Sign-in is not set up on this portal yet. Its operator gives it its
            sign-in settings.
          </p>
        ) : (
          <>
            {failed ? (
              <p role="alert" className="text-destructive text-sm">
                The sign-in did not finish. Try again.
              </p>
            ) : null}

            <p className="text-muted-foreground text-sm">
              You sign in on your QAuth sign-in page, then come back here.
            </p>

            <form method="get" action="/auth/login">
              <input type="hidden" name="returnTo" value={SIGN_IN_RETURN_TO} />
              <Button type="submit" className="w-full">
                Sign in
              </Button>
            </form>
          </>
        )}

        {setUp && signUp ? (
          <p className="text-muted-foreground text-center text-sm">
            Don&apos;t have an account?{' '}
            {/* A plain link: `/register` is a route of the server, not a page of the router. */}
            <a
              href="/register"
              className="text-primary-text underline-offset-4 hover:underline"
            >
              Create account
            </a>
          </p>
        ) : null}
      </div>
    </main>
  );
}
