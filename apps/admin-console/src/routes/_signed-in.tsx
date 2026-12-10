import { createFileRoute, redirect } from '@tanstack/react-router';

import { hasSession } from '../session';

/**
 * Every page of the console that needs a signed-in person sits under this
 * route. With no session it sends the browser to the signed-out page, on the
 * server and in the browser: the route fails closed.
 */
export const Route = createFileRoute('/_signed-in')({
  beforeLoad: () => {
    if (!hasSession()) throw redirect({ to: '/signed-out' });
  },
});
