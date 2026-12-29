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
import { SelfRegistrationScreen } from '../../../components/sign-in-settings';
import { loadRealmPolicies } from '../../../server/realm-settings';
import { useConsoleView } from '../../_signed-in';

const realmPolicies = createServerOnlyFn(loadRealmPolicies);

/**
 * The self-registration page, `/settings/self-registration` (#696): dynamic client
 * registration, the scopes it may grant, and the CIMD policy with its allow and deny lists.
 */
export const Route = createFileRoute('/_signed-in/settings/self-registration')({
  loader: () => realmPolicies(),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        {
          title: pageTitle(
            translator,
            translator.t('admin.self-registration.title')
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
    <ConsoleShell view={view} current="settings-self-registration">
      <section
        aria-labelledby="settings-self-registration-heading"
        className="flex flex-col gap-6"
      >
        <ScreenHeading
          id="settings-self-registration-heading"
          heading={t('admin.self-registration.heading')}
          body={t('admin.self-registration.body', {
            realm: view.selected.name,
          })}
        />
        {data.kind === 'shown' ? (
          <SelfRegistrationScreen data={data} view={view} />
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
