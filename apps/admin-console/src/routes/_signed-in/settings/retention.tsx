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
import { RetentionScreen } from '../../../components/realm-settings';
import { loadRealmPolicies } from '../../../server/realm-settings';
import { useConsoleView } from '../../_signed-in';

const realmPolicies = createServerOnlyFn(loadRealmPolicies);

/**
 * The event retention page, `/settings/retention` (#695): how many days the realm keeps its user
 * and its admin events. Shortening either is a security operation.
 */
export const Route = createFileRoute('/_signed-in/settings/retention')({
  loader: () => realmPolicies(),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        { title: pageTitle(translator, translator.t('admin.retention.title')) },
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
    <ConsoleShell view={view} current="settings-retention">
      <section
        aria-labelledby="settings-retention-heading"
        className="flex flex-col gap-6"
      >
        <ScreenHeading
          id="settings-retention-heading"
          heading={t('admin.retention.heading')}
          body={t('admin.retention.body', { realm: view.selected.name })}
        />
        {data.kind === 'shown' ? (
          <RetentionScreen data={data} view={view} />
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
