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
import { ResourceServersSettingsScreen } from '../../../components/sign-in-settings';
import { loadRealmPolicies } from '../../../server/realm-settings';
import { useConsoleView } from '../../_signed-in';

const realmPolicies = createServerOnlyFn(loadRealmPolicies);

/**
 * The resource server settings page, `/settings/resource-servers` (#705): whether a resource
 * server a developer registers waits for an admin's approval. The queue it fills is
 * `/resource-servers`.
 */
export const Route = createFileRoute('/_signed-in/settings/resource-servers')({
  loader: () => realmPolicies(),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        {
          title: pageTitle(
            translator,
            translator.t('admin.resource-server-settings.title')
          ),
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
    <ConsoleShell view={view} current="settings-resource-servers">
      <section
        aria-labelledby="settings-resource-servers-heading"
        className="flex flex-col gap-6"
      >
        <ScreenHeading
          id="settings-resource-servers-heading"
          heading={t('admin.resource-server-settings.heading')}
          body={t('admin.resource-server-settings.body', {
            realm: view.selected.name,
          })}
        />
        {data.kind === 'shown' ? (
          <ResourceServersSettingsScreen data={data} view={view} />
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
