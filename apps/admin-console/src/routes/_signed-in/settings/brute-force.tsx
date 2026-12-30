import { useTranslator } from '@qauth-labs/ui/i18n';
import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';

import {
  ListFailureNotice,
  ScreenHeading,
} from '../../../components/administration';
import {
  ConsoleShell,
  headTranslator,
  pageTitle,
} from '../../../components/console-shell';
import { BruteForceScreen } from '../../../components/sign-in-settings';
import { loadRealmPolicies } from '../../../server/realm-settings';
import { useConsoleView } from '../../_signed-in';

const realmPolicies = createServerOnlyFn(loadRealmPolicies);

/**
 * The brute-force page, `/settings/brute-force` (#696): the realm's thresholds within the
 * floor and its bot challenge, with the floor, the failure ladder and the provider, read-only.
 */
export const Route = createFileRoute('/_signed-in/settings/brute-force')({
  loader: () => realmPolicies(),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        {
          title: pageTitle(translator, translator.t('admin.brute-force.title')),
        },
      ],
    };
  },
  component: Page,
});

function Page() {
  const { t } = useTranslator();
  const view = useConsoleView();
  const data = Route.useLoaderData();
  return (
    <ConsoleShell view={view} current="settings-brute-force">
      <section
        aria-labelledby="settings-brute-force-heading"
        className="flex flex-col gap-6"
      >
        <ScreenHeading
          id="settings-brute-force-heading"
          heading={t('admin.brute-force.heading')}
          body={t('admin.brute-force.body', { realm: view.selected.name })}
        />
        {data.kind === 'shown' ? (
          <BruteForceScreen data={data} view={view} />
        ) : (
          <ListFailureNotice
            failure={data}
            refused={t('admin.realm-settings.refused')}
          />
        )}
      </section>
    </ConsoleShell>
  );
}
