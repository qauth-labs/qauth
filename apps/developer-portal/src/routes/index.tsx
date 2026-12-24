import { createFileRoute, redirect } from '@tanstack/react-router';

import { currentUserFn } from '../server/actions/current-user';

/**
 * The portal's address, `/` (#1512): no page of its own. A developer with a
 * session goes to the dashboard, and anyone else to the sign-in page.
 */
export const Route = createFileRoute('/')({
  beforeLoad: async () => {
    const result = await currentUserFn();
    throw redirect({ to: result === null ? '/login' : '/dashboard' });
  },
});
