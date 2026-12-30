import { createFileRoute } from '@tanstack/react-router';

/**
 * `GET /auth/login` (#710): the start of a sign-in, a redirect to the realm's
 * authorization endpoint. `?returnTo=<path>` names the page it ends on.
 * Server-only: the handler and what it imports stay out of the browser's code.
 */
export const Route = createFileRoute('/auth/login')({
  server: {
    handlers: {
      GET: async ({ request }) => {
        const { answerSignInRoute } =
          await import('../../server/sign-in-routes');
        return answerSignInRoute('login', request);
      },
    },
  },
});
