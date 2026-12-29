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
import { EnvironmentScreen } from '../../../components/sign-in-settings';
import { loadRealmPolicies } from '../../../server/realm-settings';
import { useConsoleView } from '../../_signed-in';

const realmPolicies = createServerOnlyFn(loadRealmPolicies);

/**
 * The environment posture page, `/settings/environment` (#696, ADR-008): the laxest
 * environment profile a client of the realm may get.
 */
export const Route = createFileRoute('/_signed-in/settings/environment')({
  loader: () => realmPolicies(),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        {
          title: pageTitle(translator, translator.t('admin.environment.title')),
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
    <ConsoleShell view={view} current="settings-environment">
      <section
        aria-labelledby="settings-environment-heading"
        className="flex flex-col gap-6"
      >
        <ScreenHeading
          id="settings-environment-heading"
          heading={t('admin.environment.heading')}
          body={t('admin.environment.body', { realm: view.selected.name })}
        />
        {data.kind === 'shown' ? (
          <EnvironmentScreen data={data} view={view} />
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
