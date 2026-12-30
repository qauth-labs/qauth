import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';

import { headTranslator, pageTitle } from '../../components/console-shell';
import { KeysPage } from '../../components/realm-keys';
import { loadKeys } from '../../server/realm-keys';
import { useConsoleView } from '../_signed-in';

const keys = createServerOnlyFn(loadKeys);

/**
 * The keys page, `/keys` (#1510, ADR-020 Appendix "Keys"): the realm's keys by
 * purpose, the JWKS it serves and its hybrid-signing state, read only
 * (`components/realm-keys.tsx`). A key opens on its own page.
 */
export const Route = createFileRoute('/_signed-in/keys')({
  loader: () => keys(),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        {
          title: pageTitle(translator, translator.t('admin.realm-keys.title')),
        },
      ],
    };
  },
  component: KeysRoute,
});

function KeysRoute() {
  const view = useConsoleView();
  const data = Route.useLoaderData();
  return <KeysPage data={data} view={view} />;
}
