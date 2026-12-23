import { createFileRoute } from '@tanstack/react-router';

/**
 * `GET /register` (#711): the start of a sign-up, a redirect to the realm's
 * hosted sign-up (`prompt=create` at its authorization endpoint). The portal
 * has no sign-up form of its own. While the realm offers no sign-up, or
 * sign-in is not set up, it leads to the sign-in page, so an old bookmark
 * never ends on an error. Server-only: the handler and what it imports stay
 * out of the browser's code.
 */
export const Route = createFileRoute('/register')({
  server: {
    handlers: {
      GET: async ({ request }) => {
        const { answerSignInRoute } = await import('../server/sign-in-routes');
        return answerSignInRoute('signUp', request);
      },
    },
  },
});
