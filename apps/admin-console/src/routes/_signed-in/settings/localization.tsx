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
import { LocalizationScreen } from '../../../components/localization-settings';
import { loadRealmPolicies } from '../../../server/realm-settings';
import { useConsoleView } from '../../_signed-in';

const realmPolicies = createServerOnlyFn(loadRealmPolicies);

/**
 * The localization page, `/settings/localization` (#695): the realm's own text for messages of
 * its sign-in pages and account console, by locale and message key. Every change is a write.
 */
export const Route = createFileRoute('/_signed-in/settings/localization')({
  loader: () => realmPolicies(),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        {
          title: pageTitle(
            translator,
            translator.t('admin.localization.title')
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
    <ConsoleShell view={view} current="settings-localization">
      <section
        aria-labelledby="settings-localization-heading"
        className="flex flex-col gap-6"
      >
        <ScreenHeading
          id="settings-localization-heading"
          heading={t('admin.localization.heading')}
          body={t('admin.localization.body', { realm: view.selected.name })}
        />
        {data.kind === 'shown' ? (
          <LocalizationScreen data={data} view={view} />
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
