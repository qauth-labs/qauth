import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';

import { headTranslator, pageTitle } from '../../components/console-shell';
import { RealmSessionsPage } from '../../components/realm-sessions';
import { loadRealmSessions } from '../../server/realm-sessions';
import { useConsoleView } from '../_signed-in';

const realmSessions = createServerOnlyFn(loadRealmSessions);

/**
 * The realm sessions page, `/sessions` (#1510, ADR-020 Appendix "Active
 * sessions"): the realm's live sessions, its ended ones (`?state=ended`) with
 * where each back-channel logout stands, the sign-out of the whole realm, and
 * how far one is (`?revocation=<id>`) (`components/realm-sessions.tsx`).
 */
export const Route = createFileRoute('/_signed-in/sessions')({
  loader: () => realmSessions(),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        {
          title: pageTitle(
            translator,
            translator.t('admin.realm-sessions.title')
          ),
        },
      ],
    };
  },
  component: RealmSessionsRoute,
});

function RealmSessionsRoute() {
  const view = useConsoleView();
  const data = Route.useLoaderData();
  return <RealmSessionsPage data={data} view={view} />;
}
