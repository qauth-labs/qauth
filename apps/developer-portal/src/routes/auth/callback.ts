import { createFileRoute } from '@tanstack/react-router';

/**
 * `GET /auth/callback` (#710): the realm's answer to a sign-in. The code is
 * redeemed on the server and the session started; the browser gets the
 * session cookie and is sent on. Server-only.
 */
export const Route = createFileRoute('/auth/callback')({
  server: {
    handlers: {
      GET: async ({ request }) => {
        const { answerSignInRoute } =
          await import('../../server/sign-in-routes');
        return answerSignInRoute('callback', request);
      },
    },
  },
});
