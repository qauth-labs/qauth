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
import { SessionsScreen } from '../../../components/realm-settings';
import { loadRealmPolicies } from '../../../server/realm-settings';
import { useConsoleView } from '../../_signed-in';

const realmPolicies = createServerOnlyFn(loadRealmPolicies);

/**
 * The sessions and tokens page, `/settings/sessions` (#695): how long a browser session lasts,
 * in all and unused, and how long each kind of token is valid. It says that refresh-token
 * rotation is no setting: it is always on.
 */
export const Route = createFileRoute('/_signed-in/settings/sessions')({
  loader: () => realmPolicies(),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        { title: pageTitle(translator, translator.t('admin.sessions.title')) },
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
    <ConsoleShell view={view} current="settings-sessions">
      <section
        aria-labelledby="settings-sessions-heading"
        className="flex flex-col gap-6"
      >
        <ScreenHeading
          id="settings-sessions-heading"
          heading={t('admin.sessions.heading')}
          body={t('admin.sessions.body', { realm: view.selected.name })}
        />
        {data.kind === 'shown' ? (
          <SessionsScreen data={data} view={view} />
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
