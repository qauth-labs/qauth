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
import { LoginScreen } from '../../../components/realm-settings';
import { loadRealmPolicies } from '../../../server/realm-settings';
import { useConsoleView } from '../../_signed-in';

const realmPolicies = createServerOnlyFn(loadRealmPolicies);

/**
 * The login settings page, `/settings/login` (#695): whether people may create their own
 * account, and whether an unverified account's right password is refused.
 */
export const Route = createFileRoute('/_signed-in/settings/login')({
  loader: () => realmPolicies(),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        { title: pageTitle(translator, translator.t('admin.login.title')) },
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
    <ConsoleShell view={view} current="settings-login">
      <section
        aria-labelledby="settings-login-heading"
        className="flex flex-col gap-6"
      >
        <ScreenHeading
          id="settings-login-heading"
          heading={t('admin.login.heading')}
          body={t('admin.login.body', { realm: view.selected.name })}
        />
        {data.kind === 'shown' ? (
          <LoginScreen data={data} view={view} />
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
