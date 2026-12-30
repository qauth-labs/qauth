import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';

import { headTranslator, pageTitle } from '../../components/console-shell';
import { KeyPage } from '../../components/realm-keys';
import { loadKey } from '../../server/realm-keys';
import { useConsoleView } from '../_signed-in';

const key = createServerOnlyFn(loadKey);

/**
 * A key's page, `/keys/<kid>` (#1510, ADR-019 Decisions 7 and 9): its facts,
 * its rotation before it is due and its emergency retirement, with what the
 * retirement would end (`components/realm-keys.tsx`).
 */
export const Route = createFileRoute('/_signed-in/keys_/$kid')({
  loader: ({ params }) => key(params.kid),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        {
          title: pageTitle(
            translator,
            translator.t('admin.realm-keys.key.title')
          ),
        },
      ],
    };
  },
  component: KeyRoute,
});

function KeyRoute() {
  const view = useConsoleView();
  const data = Route.useLoaderData();
  return <KeyPage data={data} view={view} />;
}
