import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';

import { headTranslator, pageTitle } from '../../components/console-shell';
import { EventsPage } from '../../components/events';
import { loadEvents } from '../../server/events';
import { useConsoleView } from '../_signed-in';

const userEvents = createServerOnlyFn(() => loadEvents('user'));

/**
 * The user events page, `/user-events` (#706, ADR-020 §3): what the realm's
 * people did, such as sign-ins, sign-outs and tokens issued, filtered by
 * user, client, IP address, type and days. Oldest first, a page at a time;
 * an event opens in the detail drawer (`?event=<id>`). The page reads and
 * never changes an event (`components/events.tsx`).
 */
export const Route = createFileRoute('/_signed-in/user-events')({
  loader: () => userEvents(),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        {
          title: pageTitle(translator, translator.t('admin.events.user.title')),
        },
      ],
    };
  },
  component: UserEventsPage,
});

function UserEventsPage() {
  const view = useConsoleView();
  const data = Route.useLoaderData();
  return <EventsPage category="user" data={data} view={view} />;
}
