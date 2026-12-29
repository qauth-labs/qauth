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
import { EmailScreen } from '../../../components/realm-settings';
import { loadRealmPolicies } from '../../../server/realm-settings';
import { useConsoleView } from '../../_signed-in';

const realmPolicies = createServerOnlyFn(loadRealmPolicies);

/**
 * The email page, `/settings/email` (#695): the realm mail's transport, sender and SMTP
 * server. Every change of it is a security operation, which the admin's passkey approves; the
 * SMTP password is write-only, sealed by `secrets.seal` before it is sent.
 */
export const Route = createFileRoute('/_signed-in/settings/email')({
  loader: () => realmPolicies(),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        { title: pageTitle(translator, translator.t('admin.email.title')) },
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
    <ConsoleShell view={view} current="settings-email">
      <section
        aria-labelledby="settings-email-heading"
        className="flex flex-col gap-6"
      >
        <ScreenHeading
          id="settings-email-heading"
          heading={t('admin.email.heading')}
          body={t('admin.email.body', { realm: view.selected.name })}
        />
        {data.kind === 'shown' ? (
          <EmailScreen data={data} view={view} />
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
