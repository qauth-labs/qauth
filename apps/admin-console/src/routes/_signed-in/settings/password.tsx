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
import { PasswordScreen } from '../../../components/sign-in-settings';
import { loadRealmPolicies } from '../../../server/realm-settings';
import { useConsoleView } from '../../_signed-in';

const realmPolicies = createServerOnlyFn(loadRealmPolicies);

/**
 * The password policy page, `/settings/password` (#696): the shortest password, the lowest
 * strength score and the breach list; no composition rule and no expiry.
 */
export const Route = createFileRoute('/_signed-in/settings/password')({
  loader: () => realmPolicies(),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        { title: pageTitle(translator, translator.t('admin.password.title')) },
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
    <ConsoleShell view={view} current="settings-password">
      <section
        aria-labelledby="settings-password-heading"
        className="flex flex-col gap-6"
      >
        <ScreenHeading
          id="settings-password-heading"
          heading={t('admin.password.heading')}
          body={t('admin.password.body', { realm: view.selected.name })}
        />
        {data.kind === 'shown' ? (
          <PasswordScreen data={data} view={view} />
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
