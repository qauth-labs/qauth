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
import { SignInScreen } from '../../../components/sign-in-settings';
import { loadRealmPolicies } from '../../../server/realm-settings';
import { useConsoleView } from '../../_signed-in';

const realmPolicies = createServerOnlyFn(loadRealmPolicies);

/**
 * The sign-in methods page, `/settings/sign-in` (#696): the methods the realm allows,
 * passkey-first, the MFA policy and the step-up window, with the passkey and authenticator app
 * values the server fixes, read-only.
 */
export const Route = createFileRoute('/_signed-in/settings/sign-in')({
  loader: () => realmPolicies(),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        { title: pageTitle(translator, translator.t('admin.sign-in.title')) },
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
    <ConsoleShell view={view} current="settings-sign-in">
      <section
        aria-labelledby="settings-sign-in-heading"
        className="flex flex-col gap-6"
      >
        <ScreenHeading
          id="settings-sign-in-heading"
          heading={t('admin.sign-in.heading')}
          body={t('admin.sign-in.body', { realm: view.selected.name })}
        />
        {data.kind === 'shown' ? (
          <SignInScreen data={data} view={view} />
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
