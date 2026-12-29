import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';

import { headTranslator, pageTitle } from '../../components/console-shell';
import { EventsPage } from '../../components/events';
import { loadEvents } from '../../server/events';
import { useConsoleView } from '../_signed-in';

const adminEvents = createServerOnlyFn(() => loadEvents('admin'));

/**
 * The admin events page, `/admin-events` (#706, ADR-020 §3, ADR-019
 * Decision 7): every change an admin made in the realm, filtered by the
 * admin who acted, the target, the type and days, each with its diff, every
 * secret masked, and the approvals it ran on. Oldest first, a page at a
 * time; an event opens in the detail drawer (`?event=<id>`). The admin
 * events are the realm's append-only log: the page reads and never changes
 * or deletes one (`components/events.tsx`).
 */
export const Route = createFileRoute('/_signed-in/admin-events')({
  loader: () => adminEvents(),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        {
          title: pageTitle(
            translator,
            translator.t('admin.events.admin.title')
          ),
        },
      ],
    };
  },
  component: AdminEventsPage,
});

function AdminEventsPage() {
  const view = useConsoleView();
  const data = Route.useLoaderData();
  return <EventsPage category="admin" data={data} view={view} />;
}
