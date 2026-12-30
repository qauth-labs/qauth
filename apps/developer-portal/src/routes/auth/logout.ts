import { createFileRoute } from '@tanstack/react-router';

/**
 * `POST /auth/logout` (#710): the sign-out form of the portal's header. The
 * refresh token is revoked at the realm, the session dropped and the cookie
 * cleared, and the browser is sent to the realm's end-session endpoint.
 * Server-only.
 */
export const Route = createFileRoute('/auth/logout')({
  server: {
    handlers: {
      POST: async ({ request }) => {
        const { answerSignInRoute } =
          await import('../../server/sign-in-routes');
        return answerSignInRoute('logout', request);
      },
    },
  },
});
